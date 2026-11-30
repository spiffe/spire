// Package workloadx509 serves the experimental workload CSR issuance API.
package workloadx509

import (
	"bytes"
	"context"
	"crypto/x509"

	"github.com/spiffe/go-spiffe/v2/spiffeid"
	"github.com/spiffe/go-spiffe/v2/svid/x509svid"
	"github.com/spiffe/spire/pkg/agent/api/rpccontext"
	workloadx509v1 "github.com/spiffe/spire/proto/private/agent/workloadx509/v1"
	"github.com/spiffe/spire/proto/spire/common"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

const maxCSRSize = 16 * 1024

type attestor interface {
	Attest(context.Context) ([]*common.Selector, error)
}

type manager interface {
	MatchingRegistrationEntries([]*common.Selector) []*common.RegistrationEntry
	IssueWorkloadX509SVID(ctx context.Context, entryID string, csr []byte) (chain []byte, expiresAt int64, err error)
}

type rateLimiter interface {
	RateLimit(string, []*common.Selector) error
}

type Handler struct {
	workloadx509v1.UnimplementedWorkloadX509Server
	attestor attestor
	manager  manager
	limiter  rateLimiter
}

func New(attestor attestor, manager manager, limiter rateLimiter) *Handler {
	return &Handler{attestor: attestor, manager: manager, limiter: limiter}
}

func (h *Handler) IssueX509SVID(
	ctx context.Context,
	req *workloadx509v1.IssueX509SVIDRequest,
) (*workloadx509v1.IssueX509SVIDResponse, error) {
	id, err := spiffeid.FromString(req.GetSpiffeId())
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "valid SPIFFE ID required")
	}
	csrDER := req.GetCsr()
	if len(csrDER) == 0 || len(csrDER) > maxCSRSize {
		return nil, status.Error(codes.InvalidArgument, "CSR must be between 1 and 16384 bytes")
	}

	selectors, err := h.attestor.Attest(ctx)
	if err != nil {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		return nil, status.Error(codes.Unavailable, "workload attestation failed")
	}
	if err := h.limiter.RateLimit(workloadx509v1.WorkloadX509_IssueX509SVID_FullMethodName, selectors); err != nil {
		return nil, err
	}

	var entryID string
	for _, entry := range h.manager.MatchingRegistrationEntries(selectors) {
		if entry.GetSpiffeId() != id.String() {
			continue
		}
		if entryID != "" && entryID != entry.GetEntryId() {
			return nil, status.Error(codes.FailedPrecondition, "multiple registration entries match the requested SPIFFE ID")
		}
		entryID = entry.GetEntryId()
	}
	if entryID == "" {
		return nil, status.Error(codes.PermissionDenied, "no matching registration entry for requested SPIFFE ID")
	}

	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "malformed CSR")
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, status.Error(codes.InvalidArgument, "invalid CSR signature")
	}
	publicKey, err := x509.MarshalPKIXPublicKey(csr.PublicKey)
	if err != nil {
		return nil, status.Error(codes.InvalidArgument, "unsupported CSR public key")
	}

	chain, expiresAt, err := h.manager.IssueWorkloadX509SVID(ctx, entryID, csrDER)
	if err != nil {
		if ctx.Err() != nil {
			return nil, status.FromContextError(ctx.Err()).Err()
		}
		rpccontext.Logger(ctx).WithError(err).Warn("Could not issue workload X.509-SVID from CSR")
		return nil, status.Error(codes.Unavailable, "could not issue X.509-SVID")
	}

	certs, err := x509.ParseCertificates(chain)
	if err != nil || len(certs) == 0 {
		return nil, status.Error(codes.Internal, "invalid certificate chain returned by SPIRE Server")
	}
	leaf := certs[0]
	issuedID, err := x509svid.IDFromCert(leaf)
	if err != nil || issuedID != id {
		return nil, status.Error(codes.Internal, "issued certificate does not match the requested SPIFFE ID")
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, publicKey) || leaf.NotAfter.Unix() != expiresAt {
		return nil, status.Error(codes.Internal, "issued certificate does not match the CSR key or reported expiry")
	}
	return &workloadx509v1.IssueX509SVIDResponse{X509Svid: chain, ExpiresAt: expiresAt}, nil
}
