# UpstreamAuthority AWS PCA plugin integration suite

## Description

This suite runs the `aws_pca` UpstreamAuthority plugin against the
[AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/), a
local emulator of the AWS APIs, so it needs neither an AWS account nor
credentials. The plugin is pointed at the emulator through its `endpoint`
setting, and the AWS SDK finds the CA certificate and the credentials of the
emulator through the standard `AWS_CA_BUNDLE` and
`AWS_SHARED_CREDENTIALS_FILE` environment variables.

The suite creates a root CA in AWS Private CA and asserts the following:

* SPIRE server gets its intermediate CA from AWS Private CA, using the
  signing algorithm of the CA and the template configured in
  `ca_signing_template_arn`
* The trust bundle is the certificate of the root CA
* X509-SVIDs chain up to the root CA through the intermediate CA
* Rotating the X509 authority requests a new intermediate CA, which signs the
  X509-SVIDs minted after the rotation

See the [key-manager-awskms](../key-manager-awskms/README.md) suite for how
the emulator is built and reached.
