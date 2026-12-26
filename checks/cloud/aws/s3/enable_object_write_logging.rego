# METADATA
# title: S3 object-level API operations such as GetObject, DeleteObject, and PutObject are called data events. By default, CloudTrail trails don't log data events and so it is recommended to enable Object-level logging for S3 buckets.
# description: |
#   Enabling object-level logging will help you meet data compliance requirements within your organization, perform comprehensive security analysis, monitor specific patterns of user behavior in your AWS account or take immediate actions on any object-level API activity within your S3 Buckets using Amazon CloudWatch Events.
# scope: package
# schemas:
#   - input: schema["cloud"]
# related_resources:
#   - https://docs.aws.amazon.com/AmazonS3/latest/userguide/enable-cloudtrail-logging-for-s3.html
# custom:
#   id: AWS-0171
#   long_id: aws-s3-enable-object-write-logging
#   aliases:
#     - AVD-AWS-0171
#     - enable-object-write-logging
#     - aws-s3-enable-object-write-logging
#   provider: aws
#   service: s3
#   severity: LOW
#   recommended_action: Enable object-level write logging for S3 buckets on an active CloudTrail trail (enable_logging = true).
#   frameworks:
#     cis-aws-1.4:
#       - "3.10"
#   input:
#     selector:
#       - type: cloud
#         subtypes:
#           - service: s3
#             provider: aws
#   examples: checks/cloud/aws/s3/enable_object_write_logging.yaml
package builtin.aws.s3.aws0171

import rego.v1

deny contains res if {
	some bucket in input.aws.s3.buckets
	not has_write_logging(bucket)
	res := result.new(
		"Bucket does not have object-level write logging enabled",
		bucket,
	)
}

has_write_logging(bucket) if {
	some trail in input.aws.cloudtrail.trails
	trail.islogging.value

	some selector in trail.eventselectors
	selector.readwritetype.value != "ReadOnly"

	some dataresource in selector.dataresources
	dataresource.type.value == "AWS::S3::Object"

	some partial in dataresource.values
	partial.value in {"arn:aws:s3", "arn:aws:s3:::", sprintf("arn:aws:s3:::%s/", [bucket.name.value])}
}
