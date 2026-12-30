package awsiid

import (
	"bytes"
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/ec2"
	ec2types "github.com/aws/aws-sdk-go-v2/service/ec2/types"
	"github.com/aws/aws-sdk-go-v2/service/iam"
	iamtypes "github.com/aws/aws-sdk-go-v2/service/iam/types"
	"github.com/aws/aws-sdk-go-v2/service/organizations"
	"github.com/fullsailor/pkcs7"
	"github.com/hashicorp/go-hclog"
	"github.com/spiffe/go-spiffe/v2/spiffeid"
	nodeattestorv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/plugin/server/nodeattestor/v1"
	configv1 "github.com/spiffe/spire-plugin-sdk/proto/spire/service/common/config/v1"
	"github.com/spiffe/spire/pkg/common/agentpathtemplate"
	"github.com/spiffe/spire/pkg/common/catalog"
	caws "github.com/spiffe/spire/pkg/common/plugin/aws"
	"github.com/spiffe/spire/pkg/common/pluginconf"
	"github.com/spiffe/spire/pkg/common/plugindecode"
	nodeattestorbase "github.com/spiffe/spire/pkg/server/plugin/nodeattestor/base"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

var (
	awsTimeout      = 20 * time.Second
	instanceFilters = []ec2types.Filter{
		{
			Name: aws.String("instance-state-name"),
			Values: []string{
				"pending",
				"running",
			},
		},
	}

	defaultPartition = "aws"
	// No constant was found in the sdk, using the list of partitions defined on
	// the page https://docs.aws.amazon.com/IAM/latest/UserGuide/reference-arns.html
	partitions = []string{
		defaultPartition,
		"aws-cn",
		"aws-us-gov",
		"aws-eusc",
	}

	// regionPrefixPartitions maps the region name prefixes of the partitions other than the default one, as in the
	// SDK's partition metadata (internal/endpoints/awsrulesfn/partitions.json).
	regionPrefixPartitions = []struct {
		prefix    string
		partition string
	}{
		{"cn-", "aws-cn"},
		{"us-gov-", "aws-us-gov"},
		{"eusc-", "aws-eusc"},
	}
)

const (
	maxSecondsBetweenDeviceAttachments int64 = 60
	// accessKeyIDVarName env var name for AWS access key ID
	accessKeyIDVarName = "AWS_ACCESS_KEY_ID"
	// secretAccessKeyVarName env car name for AWS secret access key
	secretAccessKeyVarName   = "AWS_SECRET_ACCESS_KEY" //nolint: gosec // false positive
	accountIDSelectorPrefix  = "account_id"
	azSelectorPrefix         = "az"
	imageIDSelectorPrefix    = "image:id"
	instanceIDSelectorPrefix = "instance:id"
	regionSelectorPrefix     = "region"
	sgIDSelectorPrefix       = "sg:id"
	sgNameSelectorPrefix     = "sg:name"
	tagSelectorPrefix        = "tag"
	iamRoleSelectorPrefix    = "iamrole"
)

// BuiltIn creates a new built-in plugin
func BuiltIn() catalog.BuiltIn {
	return builtin(New())
}

func builtin(p *IIDAttestorPlugin) catalog.BuiltIn {
	return catalog.MakeBuiltIn(caws.PluginName,
		nodeattestorv1.NodeAttestorPluginServer(p),
		configv1.ConfigServiceServer(p),
	)
}

// IIDAttestorPlugin implements node attestation for agents running in aws.
type IIDAttestorPlugin struct {
	nodeattestorbase.Base
	nodeattestorv1.UnsafeNodeAttestorServer
	configv1.UnsafeConfigServer

	config  *IIDAttestorConfig
	mtx     sync.RWMutex
	clients *clientsCache

	orgValidation *orgValidator
	eksValidation *eksValidator

	// test hooks
	hooks struct {
		getAWSCACertificate func(string, PublicKeyType) (*x509.Certificate, error)
		getenv              func(string) string
	}

	log hclog.Logger
}

// IIDAttestorConfig holds hcl configuration for IID attestor plugin
type IIDAttestorConfig struct {
	SessionConfig                   `hcl:",squash" yaml:",inline"`
	SkipBlockDevice                 bool     `hcl:"skip_block_device" yaml:"skip_block_device"`
	DisableInstanceProfileSelectors bool     `hcl:"disable_instance_profile_selectors" yaml:"disable_instance_profile_selectors"`
	LocalValidAcctIDs               []string `hcl:"account_ids_for_local_validation" yaml:"account_ids_for_local_validation"`
	AgentPathTemplate               string   `hcl:"agent_path_template" yaml:"agent_path_template"`
	// AssumeRole and Partition duplicate the SessionConfig keys, which HCL
	// decodes into both fields; YAML forbids duplicate keys, so they are
	// copied from SessionConfig instead.
	AssumeRole                   string               `hcl:"assume_role" yaml:"-"`
	Partition                    string               `hcl:"partition" yaml:"-"`
	ValidateOrgAccountID         *orgValidationConfig `hcl:"verify_organization" yaml:"verify_organization"`
	ValidateEKSClusterMembership *eksValidationConfig `hcl:"validate_eks_cluster_membership" yaml:"validate_eks_cluster_membership"`
	// Partitions configures the credentials for the nodes of each AWS partition, keyed by partition name.
	Partitions          map[string]*SessionConfig `hcl:"partitions" yaml:"partitions"`
	pathTemplate        *agentpathtemplate.Template
	trustDomain         spiffeid.TrustDomain
	getAWSCACertificate func(string, PublicKeyType) (*x509.Certificate, error)
}

func (p *IIDAttestorPlugin) buildConfig(coreConfig catalog.CoreConfig, text string, format catalog.ConfigFormat, status *pluginconf.Status) *IIDAttestorConfig {
	newConfig := new(IIDAttestorConfig)
	if err := plugindecode.DecodeConfig(text, format, newConfig); err != nil {
		status.ReportErrorf("unable to decode configuration: %v", err)
		return nil
	}
	if format == catalog.ConfigFormatYAML {
		newConfig.AssumeRole = newConfig.SessionConfig.AssumeRole
		newConfig.Partition = newConfig.SessionConfig.Partition
	}

	// Function to get the AWS CA certificate. We do this lazily on configure so deployments
	// not using this plugin don't pay for parsing it on startup. This
	// operation should not fail, but we check the return value just in case.
	newConfig.getAWSCACertificate = p.hooks.getAWSCACertificate

	if len(newConfig.Partitions) > 0 {
		validatePartitionsConfig(newConfig, status)
	} else if err := newConfig.Validate(p.hooks.getenv(accessKeyIDVarName), p.hooks.getenv(secretAccessKeyVarName)); err != nil {
		status.ReportError(err.Error())
	}

	newConfig.trustDomain = coreConfig.TrustDomain

	newConfig.pathTemplate = defaultAgentPathTemplate
	if len(newConfig.AgentPathTemplate) > 0 {
		tmpl, err := agentpathtemplate.Parse(newConfig.AgentPathTemplate)
		if err != nil {
			status.ReportErrorf("failed to parse agent svid template: %q", newConfig.AgentPathTemplate)
		} else {
			newConfig.pathTemplate = tmpl
		}
	}

	if newConfig.Partition == "" {
		newConfig.Partition = defaultPartition
	}

	if len(newConfig.Partitions) == 0 && !isValidAWSPartition(newConfig.Partition) {
		status.ReportErrorf("invalid partition %q, must be one of: %v", newConfig.Partition, partitions)
	}

	// Check if Feature flag for account belongs to organization is enabled.
	if newConfig.ValidateOrgAccountID != nil {
		err := validateOrganizationConfig(newConfig)
		if err != nil {
			status.ReportError(err.Error())
		}
	}

	return newConfig
}

// New creates a new IIDAttestorPlugin.
func New() *IIDAttestorPlugin {
	p := &IIDAttestorPlugin{}
	p.orgValidation = newOrganizationValidationBase(&orgValidationConfig{})
	p.eksValidation = newEKSValidationBase(&eksValidationConfig{})
	p.clients = newClientsCache(defaultNewClientCallback)
	p.hooks.getAWSCACertificate = getAWSCACertificate
	p.hooks.getenv = os.Getenv
	return p
}

// Attest implements the server side logic for the aws iid node attestation plugin.
func (p *IIDAttestorPlugin) Attest(stream nodeattestorv1.NodeAttestor_AttestServer) error {
	req, err := stream.Recv()
	if err != nil {
		return err
	}

	payload := req.GetPayload()
	if payload == nil {
		return status.Error(codes.InvalidArgument, "missing attestation payload")
	}

	c, err := p.getConfig()
	if err != nil {
		return err
	}

	attestationData, err := unmarshalAndValidateIdentityDocument(payload, c.getAWSCACertificate)
	if err != nil {
		return err
	}

	// Reject nodes of a partition without configuration before calling any AWS API.
	if _, err := p.clients.sessionConfig(attestationData.Region); err != nil {
		return err
	}

	// Feature account belongs to organization
	// Get the account id of the node from attestation and then check if respective account belongs to organization
	if c.ValidateOrgAccountID != nil {
		ctxValidateOrg, cancel := context.WithTimeout(stream.Context(), awsTimeout)
		defer cancel()

		// In file mode the account list is sourced from disk, so no AWS
		// Organizations client is required.
		var orgClient organizations.ListAccountsAPIClient
		if !c.ValidateOrgAccountID.useAccountListFile() {
			orgClient, err = p.clients.getClient(ctxValidateOrg, c.ValidateOrgAccountID.AccountRegion, c.ValidateOrgAccountID.AccountID)
			if err != nil {
				return status.Errorf(codes.Internal, "failed to get org client: %v", err)
			}
		}

		valid, err := p.orgValidation.IsMemberAccount(ctxValidateOrg, orgClient, attestationData.AccountID)
		if err != nil {
			return status.Errorf(codes.Internal, "failed aws ec2 attestation, issue while verifying if nodes account id: %v belong to org: %v", attestationData.AccountID, err)
		}

		if !valid {
			return status.Errorf(codes.Internal, "failed aws ec2 attestation, nodes account id: %v is not part of configured organization or doesn't have ACTIVE status", attestationData.AccountID)
		}
	}

	inTrustAcctList := slices.Contains(c.LocalValidAcctIDs, attestationData.AccountID)

	// Feature node belongs to EKS cluster
	if c.ValidateEKSClusterMembership != nil {
		ctxValidateEKS, cancel := context.WithTimeout(stream.Context(), awsTimeout)
		defer cancel()

		awsClient, err := p.clients.getClient(ctxValidateEKS, attestationData.Region, attestationData.AccountID)
		if err != nil {
			return status.Errorf(codes.Internal, "failed to get client: %v", err)
		}

		valid, err := p.eksValidation.IsNodeInCluster(ctxValidateEKS, awsClient, awsClient, attestationData.InstanceID)
		if err != nil {
			return status.Errorf(codes.Internal, "failed aws eks attestation, issue while verifying if nodes id: %v belong to cluster: %v", attestationData.InstanceID, err)
		}

		if !valid {
			return status.Errorf(codes.Internal, "failed aws eks attestation, nodes id: %v is not part of configured EKS cluster", attestationData.InstanceID)
		}
	}

	ctx, cancel := context.WithTimeout(stream.Context(), awsTimeout)
	defer cancel()

	awsClient, err := p.clients.getClient(ctx, attestationData.Region, attestationData.AccountID)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to get client: %v", err)
	}

	instancesDesc, err := awsClient.DescribeInstances(ctx, &ec2.DescribeInstancesInput{
		InstanceIds: []string{attestationData.InstanceID},
		Filters:     instanceFilters,
	})

	if err != nil {
		return status.Errorf(codes.Internal, "failed to describe instance: %v", err)
	}

	// Ideally we wouldn't do this work at all if the agent has already attested
	// e.g. do it after the call to `p.AssessTOFU`, however, we may need
	// the instance to construct tags used in the agent ID.
	//
	// This overhead will only affect agents attempting to re-attest which
	// should be a very small portion of the overall server workload. This
	// is a potential DoS vector.
	shouldCheckBlockDevice := !inTrustAcctList && !c.SkipBlockDevice
	var instance ec2types.Instance
	var tags = make(instanceTags)
	if strings.Contains(c.AgentPathTemplate, ".Tags") || shouldCheckBlockDevice {
		var err error
		instance, err = p.getEC2Instance(instancesDesc)
		if err != nil {
			return err
		}

		tags = tagsFromInstance(instance)
	}

	if shouldCheckBlockDevice {
		if err = p.checkBlockDevice(instance); err != nil {
			return status.Errorf(codes.Internal, "failed aws ec2 attestation: %v", err)
		}
	}

	agentID, err := makeAgentID(c.trustDomain, c.pathTemplate, attestationData, tags)
	if err != nil {
		return status.Errorf(codes.Internal, "failed to create spiffe ID: %v", err)
	}

	if err := p.AssessTOFU(stream.Context(), agentID.String(), p.log); err != nil {
		return err
	}

	selectorValues, err := p.resolveSelectors(stream.Context(), instancesDesc, attestationData, awsClient)
	if err != nil {
		return err
	}

	return stream.Send(&nodeattestorv1.AttestResponse{
		Response: &nodeattestorv1.AttestResponse_AgentAttributes{
			AgentAttributes: &nodeattestorv1.AgentAttributes{
				CanReattest:    false,
				SpiffeId:       agentID.String(),
				SelectorValues: selectorValues,
			},
		},
	})
}

// Configure configures the IIDAttestorPlugin.
func (p *IIDAttestorPlugin) Configure(_ context.Context, req *configv1.ConfigureRequest) (*configv1.ConfigureResponse, error) {
	newConfig, _, err := pluginconf.Build(req, p.buildConfig)
	if err != nil {
		return nil, err
	}

	p.mtx.Lock()
	defer p.mtx.Unlock()
	p.config = newConfig

	if newConfig.ValidateOrgAccountID == nil {
		// unconfigure existing clients
		p.clients.configure(p.config.SessionConfig, p.config.Partitions, orgValidationConfig{})
	} else {
		p.clients.configure(p.config.SessionConfig, p.config.Partitions, *p.config.ValidateOrgAccountID)
		// Setup required config, for validation and for bootstrapping org client
		if err := p.orgValidation.configure(p.config.ValidateOrgAccountID); err != nil {
			return nil, err
		}
	}

	if newConfig.ValidateEKSClusterMembership != nil {
		if err := p.eksValidation.configure(newConfig.ValidateEKSClusterMembership); err != nil {
			return nil, err
		}
	}

	return &configv1.ConfigureResponse{}, nil
}

func (p *IIDAttestorPlugin) Validate(_ context.Context, req *configv1.ValidateRequest) (*configv1.ValidateResponse, error) {
	_, notes, err := pluginconf.Build(req, p.buildConfig)

	return &configv1.ValidateResponse{
		Valid: err == nil,
		Notes: notes,
	}, nil
}

// SetLogger sets this plugin's logger
func (p *IIDAttestorPlugin) SetLogger(log hclog.Logger) {
	p.log = log
	p.orgValidation.setLogger(log)
	p.eksValidation.setLogger(log)
}

func (p *IIDAttestorPlugin) checkBlockDevice(instance ec2types.Instance) error {
	ifaceZeroIndex := slices.IndexFunc(
		instance.NetworkInterfaces,
		func(net ec2types.InstanceNetworkInterface) bool {
			return *net.Attachment.DeviceIndex == 0
		},
	)
	if ifaceZeroIndex == -1 {
		return errors.New("the EC2 instance network interface with device index 0 is inaccessible")
	}

	ifaceZeroAttachTime := instance.NetworkInterfaces[ifaceZeroIndex].Attachment.AttachTime

	// skip anti-tampering mechanism when RootDeviceType is instance-store
	// specifically, if device type is persistent, and the device was attached past
	// a threshold time after instance boot, fail attestation
	if instance.RootDeviceType != ec2types.DeviceTypeInstanceStore {
		rootDeviceIndex := -1
		for i, bdm := range instance.BlockDeviceMappings {
			if *bdm.DeviceName == *instance.RootDeviceName {
				rootDeviceIndex = i
				break
			}
		}

		if rootDeviceIndex == -1 {
			return fmt.Errorf("failed to locate the root device block mapping with name %q", *instance.RootDeviceName)
		}

		rootDeviceAttachTime := instance.BlockDeviceMappings[rootDeviceIndex].Ebs.AttachTime

		attachTimeDisparitySeconds := int64(math.Abs(float64(ifaceZeroAttachTime.Unix() - rootDeviceAttachTime.Unix())))

		if attachTimeDisparitySeconds > maxSecondsBetweenDeviceAttachments {
			return fmt.Errorf("failed checking the disparity device attach times, root BlockDeviceMapping and NetworkInterface[0] attach times differ by %d seconds", attachTimeDisparitySeconds)
		}
	}

	return nil
}

func (p *IIDAttestorPlugin) getConfig() (*IIDAttestorConfig, error) {
	p.mtx.RLock()
	defer p.mtx.RUnlock()
	if p.config == nil {
		return nil, status.Error(codes.FailedPrecondition, "not configured")
	}
	return p.config, nil
}

func (p *IIDAttestorPlugin) getEC2Instance(instancesDesc *ec2.DescribeInstancesOutput) (ec2types.Instance, error) {
	if len(instancesDesc.Reservations) < 1 {
		return ec2types.Instance{}, status.Error(codes.Internal, "failed to query AWS via describe-instances: returned no reservations")
	}

	if len(instancesDesc.Reservations[0].Instances) < 1 {
		return ec2types.Instance{}, status.Error(codes.Internal, "failed to query AWS via describe-instances: returned no instances")
	}

	return instancesDesc.Reservations[0].Instances[0], nil
}

func tagsFromInstance(instance ec2types.Instance) instanceTags {
	tags := make(instanceTags, len(instance.Tags))
	for _, tag := range instance.Tags {
		if tag.Key != nil && tag.Value != nil {
			tags[*tag.Key] = *tag.Value
		}
	}
	return tags
}

func unmarshalAndValidateIdentityDocument(data []byte, getAWSCACertificate func(string, PublicKeyType) (*x509.Certificate, error)) (imds.InstanceIdentityDocument, error) {
	var attestationData caws.IIDAttestationData
	if err := json.Unmarshal(data, &attestationData); err != nil {
		return imds.InstanceIdentityDocument{}, status.Errorf(codes.InvalidArgument, "failed to unmarshal the attestation data: %v", err)
	}

	var doc imds.InstanceIdentityDocument
	if err := json.Unmarshal([]byte(attestationData.Document), &doc); err != nil {
		return imds.InstanceIdentityDocument{}, status.Errorf(codes.InvalidArgument, "failed to unmarshal the IID: %v", err)
	}

	var signature string
	var publicKeyType PublicKeyType

	// Use the RSA-2048 signature if present, otherwise use the RSA-1024 signature
	// This enables the support of new and old SPIRE agents, maintaining backwards compatibility.
	if attestationData.SignatureRSA2048 != "" {
		signature = attestationData.SignatureRSA2048
		publicKeyType = RSA2048
	} else {
		signature = attestationData.Signature
		publicKeyType = RSA1024
	}

	if signature == "" {
		return imds.InstanceIdentityDocument{}, status.Errorf(codes.InvalidArgument, "instance identity cryptographic signature is required")
	}

	caCert, err := getAWSCACertificate(doc.Region, publicKeyType)
	if err != nil {
		return imds.InstanceIdentityDocument{}, status.Errorf(codes.Internal, "failed to load the AWS CA certificate for region %q: %v", doc.Region, err)
	}

	switch publicKeyType {
	case RSA1024:
		if err := verifyRSASignature(caCert.PublicKey.(*rsa.PublicKey), attestationData.Document, signature); err != nil {
			return imds.InstanceIdentityDocument{}, status.Error(codes.InvalidArgument, err.Error())
		}
	case RSA2048:
		pkcs7Sig, err := decodeAndParsePKCS7Signature(signature, caCert)
		if err != nil {
			return imds.InstanceIdentityDocument{}, status.Error(codes.InvalidArgument, err.Error())
		}

		if err := pkcs7Sig.Verify(); err != nil {
			return imds.InstanceIdentityDocument{}, status.Errorf(codes.InvalidArgument, "failed verification of instance identity cryptographic signature: %v", err)
		}

		// Verify the PKCS7 content matches the Document field
		// to prevent substitution attacks where an attacker
		// provides a legitimate PKCS7 signature from their
		// own instance alongside a forged identity document.
		if !bytes.Equal(pkcs7Sig.Content, []byte(attestationData.Document)) {
			return imds.InstanceIdentityDocument{}, status.Error(codes.InvalidArgument, "instance identity document does not match the verified PKCS7 content")
		}
	}

	return doc, nil
}

func verifyRSASignature(pubKey *rsa.PublicKey, doc string, signature string) error {
	docHash := sha256.Sum256([]byte(doc))

	sigBytes, err := base64.StdEncoding.DecodeString(signature)
	if err != nil {
		return status.Errorf(codes.InvalidArgument, "failed to decode the IID signature: %v", err)
	}

	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, docHash[:], sigBytes); err != nil {
		return status.Errorf(codes.InvalidArgument, "failed to verify the cryptographic signature: %v", err)
	}

	return nil
}

func decodeAndParsePKCS7Signature(signature string, caCert *x509.Certificate) (*pkcs7.PKCS7, error) {
	signaturePEM := addPKCS7HeaderAndFooter(signature)
	signatureBlock, _ := pem.Decode([]byte(signaturePEM))
	if signatureBlock == nil {
		return nil, errors.New("failed to decode the instance identity cryptographic signature")
	}

	pkcs7Sig, err := pkcs7.Parse(signatureBlock.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse the instance identity cryptographic signature: %w", err)
	}

	// add the CA certificate to the PKCS7 signature to verify it
	pkcs7Sig.Certificates = []*x509.Certificate{caCert}
	return pkcs7Sig, nil
}

// AWS returns the PKCS7 signature without the header and footer. This function adds them to be able to parse
// the signature as a PEM block.
func addPKCS7HeaderAndFooter(signature string) string {
	var sb strings.Builder
	sb.WriteString("-----BEGIN PKCS7-----\n")
	sb.WriteString(signature)
	sb.WriteString("\n-----END PKCS7-----\n")
	return sb.String()
}

func (p *IIDAttestorPlugin) resolveSelectors(parent context.Context, instancesDesc *ec2.DescribeInstancesOutput, iiDoc imds.InstanceIdentityDocument, client Client) ([]string, error) {
	selectorSet := map[string]bool{}
	addSelectors := func(values []string) {
		for _, value := range values {
			selectorSet[value] = true
		}
	}
	c, err := p.getConfig()
	if err != nil {
		return nil, err
	}

	for _, reservation := range instancesDesc.Reservations {
		for _, instance := range reservation.Instances {
			addSelectors(resolveTags(instance.Tags))
			addSelectors(resolveSecurityGroups(instance.SecurityGroups))
			if !c.DisableInstanceProfileSelectors && instance.IamInstanceProfile != nil && instance.IamInstanceProfile.Arn != nil {
				instanceProfileName, err := instanceProfileNameFromArn(*instance.IamInstanceProfile.Arn)
				if err != nil {
					return nil, err
				}
				ctx, cancel := context.WithTimeout(parent, awsTimeout)
				defer cancel()
				output, err := client.GetInstanceProfile(ctx, &iam.GetInstanceProfileInput{
					InstanceProfileName: aws.String(instanceProfileName),
				})
				if err != nil {
					return nil, status.Errorf(codes.Internal, "failed to get instance profile: %v", err)
				}
				addSelectors(resolveInstanceProfile(output.InstanceProfile))
			}
		}
	}

	resolveIIDocSelectors(selectorSet, iiDoc)

	// build and sort selectors
	selectors := []string{}
	for value := range selectorSet {
		selectors = append(selectors, value)
	}
	sort.Strings(selectors)

	return selectors, nil
}

func resolveIIDocSelectors(selectorSet map[string]bool, iiDoc imds.InstanceIdentityDocument) {
	selectorSet[fmt.Sprintf("%s:%s", accountIDSelectorPrefix, iiDoc.AccountID)] = true
	selectorSet[fmt.Sprintf("%s:%s", imageIDSelectorPrefix, iiDoc.ImageID)] = true
	selectorSet[fmt.Sprintf("%s:%s", instanceIDSelectorPrefix, iiDoc.InstanceID)] = true
	selectorSet[fmt.Sprintf("%s:%s", regionSelectorPrefix, iiDoc.Region)] = true
	selectorSet[fmt.Sprintf("%s:%s", azSelectorPrefix, iiDoc.AvailabilityZone)] = true
}

func resolveTags(tags []ec2types.Tag) []string {
	values := make([]string, 0, len(tags))
	for _, tag := range tags {
		values = append(values, fmt.Sprintf("%s:%s:%s", tagSelectorPrefix, aws.ToString(tag.Key), aws.ToString(tag.Value)))
	}
	return values
}

func resolveSecurityGroups(sgs []ec2types.GroupIdentifier) []string {
	values := make([]string, 0, len(sgs)*2)
	for _, sg := range sgs {
		values = append(values,
			fmt.Sprintf("%s:%s", sgIDSelectorPrefix, aws.ToString(sg.GroupId)),
			fmt.Sprintf("%s:%s", sgNameSelectorPrefix, aws.ToString(sg.GroupName)),
		)
	}
	return values
}

func resolveInstanceProfile(instanceProfile *iamtypes.InstanceProfile) []string {
	if instanceProfile == nil {
		return nil
	}
	values := make([]string, 0, len(instanceProfile.Roles))
	for _, role := range instanceProfile.Roles {
		if role.Arn != nil {
			values = append(values, fmt.Sprintf("%s:%s", iamRoleSelectorPrefix, aws.ToString(role.Arn)))
		}
	}
	return values
}

var reInstanceProfileARNResource = regexp.MustCompile(`instance-profile[/:](.+)`)

func instanceProfileNameFromArn(profileArn string) (string, error) {
	a, err := arn.Parse(profileArn)
	if err != nil {
		return "", status.Errorf(codes.Internal, "failed to parse %v", err)
	}
	m := reInstanceProfileARNResource.FindStringSubmatch(a.Resource)
	if m == nil {
		return "", status.Errorf(codes.Internal, "arn is not for an instance profile")
	}

	name := strings.Split(m[1], "/")
	// only the last element is the profile name
	return name[len(name)-1], nil
}

func isValidAWSPartition(partition string) bool {
	return slices.Contains(partitions, partition)
}

// partitionForRegion returns the AWS partition of the region.
func partitionForRegion(region string) string {
	for _, p := range regionPrefixPartitions {
		if strings.HasPrefix(region, p.prefix) {
			return p.partition
		}
	}
	return defaultPartition
}

// validatePartitionsConfig validates the partitions block. The credentials for each partition are set inside its
// entry, so they cannot also be set at the top level.
func validatePartitionsConfig(config *IIDAttestorConfig, st *pluginconf.Status) {
	topLevel := []struct {
		name  string
		value string
	}{
		{"access_key_id", config.AccessKeyID},
		{"secret_access_key", config.SecretAccessKey},
		{"assume_role", config.SessionConfig.AssumeRole},
		{"partition", config.SessionConfig.Partition},
		{"web_identity_role_arn", config.WebIdentityRoleARN},
		{"web_identity_token_file", config.WebIdentityTokenFile},
	}
	for _, field := range topLevel {
		if field.value != "" {
			st.ReportErrorf("%q cannot be set together with \"partitions\", set it inside each partition instead", field.name)
		}
	}

	for name, partitionConfig := range config.Partitions {
		if !isValidAWSPartition(name) {
			st.ReportErrorf("invalid partition %q in \"partitions\", must be one of: %v", name, partitions)
			continue
		}
		if partitionConfig == nil {
			partitionConfig = new(SessionConfig)
			config.Partitions[name] = partitionConfig
		}
		if partitionConfig.Partition != "" && partitionConfig.Partition != name {
			st.ReportErrorf("partition %q in \"partitions\" sets a different partition: %q", name, partitionConfig.Partition)
			continue
		}
		partitionConfig.Partition = name
		if err := partitionConfig.Validate("", ""); err != nil {
			st.ReportErrorf("partition %q: %v", name, status.Convert(err).Message())
		}
	}
}

func validateOrganizationConfig(config *IIDAttestorConfig) error {
	cfg := config.ValidateOrgAccountID

	if cfg.useAccountListFile() {
		// File mode: the account list is sourced from disk, so the AWS
		// Organizations API fields are not used and must not be set.
		if cfg.AccountID != "" || cfg.AccountRole != "" {
			return status.Errorf(codes.InvalidArgument, "%q is mutually exclusive with %q and %q in the block: %q", orgAccountListFile, orgAccountID, orgAccountRole, "verify_organization")
		}

		// Fail at configure time if the file is missing or malformed.
		if _, err := parseAccountListFile(cfg.AccountListFile); err != nil {
			return status.Errorf(codes.InvalidArgument, "invalid %q in the block: %q: %v", orgAccountListFile, "verify_organization", err)
		}
	} else {
		if cfg.AccountID == "" || cfg.AccountRole == "" {
			return status.Errorf(codes.InvalidArgument, "please ensure that %q & %q are present inside block or remove the block: %q for feature node attestation using account id verification", orgAccountID, orgAccountRole, "verify_organization")
		}

		if cfg.AccountRegion == "" {
			cfg.AccountRegion = orgDefaultAccRegion
		}

		// The Organizations API is called with the credentials of the region's partition.
		if len(config.Partitions) > 0 {
			if _, ok := config.Partitions[partitionForRegion(cfg.AccountRegion)]; !ok {
				return status.Errorf(codes.InvalidArgument, "%q %q is in partition %q, which has no entry in %q", orgAccRegion, cfg.AccountRegion, partitionForRegion(cfg.AccountRegion), "partitions")
			}
		}
	}

	// check TTL if specified
	ttl := orgAccountDefaultListDuration
	checkTTL := cfg.AccountListTTL
	if checkTTL != "" {
		t, err := time.ParseDuration(checkTTL)
		if err != nil {
			return status.Errorf(codes.InvalidArgument, "please ensure that %q if configured, it should be in duration and is suffixed with required 'm' for time duration in minute ex. '5m'. Otherwise, remove the: %q, in the block: %q. Default TTL will be: %q", orgAccountListTTL, orgAccountListTTL, "verify_organization", orgAccountDefaultListTTL)
		}

		if t.Minutes() < orgAccountMinTTL.Minutes() {
			return status.Errorf(codes.InvalidArgument, "please ensure that %q if configured, it should be greater than or equal to %q. Otherwise remove the: %q, in the block: %q. Default TTL will be: %q", orgAccountListTTL, orgAccountMinListTTL, orgAccountListTTL, "verify_organization", orgAccountDefaultListTTL)
		}

		ttl = t
	}

	// Assign default ttl if ttl doesnt exist.
	cfg.AccountListTTL = ttl.String()

	return nil
}
