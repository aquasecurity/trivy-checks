# METADATA
# title: A KMS key is not configured to auto-rotate.
# description: |
#   You should configure your KMS keys to auto rotate to maintain security and defend against compromise.
# scope: package
# schemas:
#   - input: schema["cloud"]
# related_resources:
#   - https://docs.aws.amazon.com/kms/latest/developerguide/rotate-keys.html
# custom:
#   id: AWS-0065
#   long_id: aws-kms-auto-rotate-keys
#   aliases:
#     - AVD-AWS-0065
#     - auto-rotate-keys
#     - aws-kms-auto-rotate-keys
#   provider: aws
#   service: kms
#   severity: MEDIUM
#   recommended_action: Configure KMS key to auto rotate
#   input:
#     selector:
#       - type: cloud
#         subtypes:
#           - service: kms
#             provider: aws
#   examples: checks/cloud/aws/kms/auto_rotate_keys.yaml
package builtin.aws.kms.aws0065

import rego.v1

import data.lib.cloud.metadata
import data.lib.cloud.value

deny contains res if {
	some key in input.aws.kms.keys
	rotation_supported(key)
	rotation_disabled(key)
	res := result.new(
		"Key does not have rotation enabled.",
		metadata.obj_by_path(key, ["rotationenabled"]),
	)
}

# Automatic rotation is only supported for symmetric keys with
# ENCRYPT_DECRYPT usage and KMS-generated key material (origin AWS_KMS).
# Missing fields take the CloudFormation / Terraform defaults.
rotation_supported(key) if {
	encrypt_decrypt_usage(key)
	symmetric_default_spec(key)
	aws_kms_origin(key)
}

encrypt_decrypt_usage(key) if value.is_equal(key.usage, "ENCRYPT_DECRYPT")

encrypt_decrypt_usage(key) if not key.usage

symmetric_default_spec(key) if value.is_equal(key.keyspec, "SYMMETRIC_DEFAULT")

symmetric_default_spec(key) if not key.keyspec

aws_kms_origin(key) if value.is_equal(key.origin, "AWS_KMS")

aws_kms_origin(key) if not key.origin

rotation_disabled(key) if value.is_false(key.rotationenabled)

rotation_disabled(key) if not key.rotationenabled
