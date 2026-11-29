# KeyManager AWS KMS plugin integration suite

## Description

This suite runs the `aws_kms` KeyManager plugin against the
[AWS Emulator](https://docs.aws.amazon.com/emulator/latest/userguide/), a
local emulator of the AWS APIs, so it needs neither an AWS account nor
credentials. The plugin is not modified or configured in a special way to talk
to the emulator: the AWS SDK is pointed at it through the standard
`AWS_ENDPOINT_URL`, `AWS_CA_BUNDLE` and `AWS_SHARED_CREDENTIALS_FILE`
environment variables.

The suite covers both key discovery modes of the plugin.

Legacy alias-based discovery (`enable_tag_based_key_discovery = false`):

* SPIRE server creates its keys in KMS and signs X509-SVIDs and JWT-SVIDs with them
* The keys are found through their aliases and do not have the SPIRE tags
* The keys are recovered after a SPIRE server restart
* Rotating the X509 authority creates an alias for a new key, and then updates
  the alias of a replaced key, which is scheduled for deletion
* The rotated keys are recovered after a SPIRE server restart

Migration from alias-based to tag-based discovery:

* Enabling `enable_tag_based_key_discovery` on a server with existing keys
  tags those keys and keeps the trust bundle unchanged

Tag-based discovery (`enable_tag_based_key_discovery = true`) on a new server:

* SPIRE server creates its keys with the SPIRE tags and the tags configured in
  `key_tags`, using the key policy configured in `key_policy_file`
* The keys are found through the Resource Groups Tagging API and are recovered
  after a SPIRE server restart
* The keys of a rotated X509 authority are tagged and recovered after a restart

The two servers use different key types, so that signing is exercised with
EC P-256, EC P-384 and RSA 2048 keys.

## The AWS Emulator

AWS does not publish a container image of the emulator, so the suite builds
one from the Dockerfile of the AWS Emulator user guide, which installs a
pinned version of the LTS package. The Dockerfile and the helpers that build
and start the emulator are shared with the other suites that use it, in
`test/integration/setup/aws-emulator`.

The emulator only serves HTTPS, with a certificate that is generated at
startup and is only valid for `127.0.0.1` and `localhost`. The SPIRE servers
therefore share the network namespace of the emulator container, and read the
CA certificate and the credentials from a volume shared with it.
