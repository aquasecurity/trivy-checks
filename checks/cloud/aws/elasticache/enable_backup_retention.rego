# METADATA
# title: Redis and Valkey clusters should have backup retention turned on
# description: |
#   Redis and Valkey clusters, including replication groups, should have a snapshot retention time to ensure that they are backed up and can be restored if required.
# scope: package
# schemas:
#   - input: schema["cloud"]
# related_resources:
#   - https://docs.aws.amazon.com/AmazonElastiCache/latest/red-ug/backups-automatic.html
# custom:
#   id: AWS-0050
#   long_id: aws-elasticache-enable-backup-retention
#   aliases:
#     - AVD-AWS-0050
#     - enable-backup-retention
#     - aws-elasticache-enable-backup-retention
#   provider: aws
#   service: elasticache
#   severity: MEDIUM
#   minimum_trivy_version: 0.78.0
#   recommended_action: Configure snapshot retention for the cluster or replication group
#   input:
#     selector:
#       - type: cloud
#         subtypes:
#           - service: elasticache
#             provider: aws
#   examples: checks/cloud/aws/elasticache/enable_backup_retention.yaml
package builtin.aws.elasticache.aws0050

import rego.v1

import data.lib.cloud.value

deny contains res if {
	some cluster in input.aws.elasticache.clusters

	# snapshot_retention_limit is supported for redis only
	cluster.engine.value == "redis"

	# snapshot_retention_limit is not supported on cache.t1.micro cache nodes
	value.is_not_equal(cluster.nodetype, "cache.t1.micro")
	value.is_equal(cluster.snapshotretentionlimit, 0)
	res := result.new("Cluster snapshot retention is not enabled.", cluster.snapshotretentionlimit)
}

deny contains res if {
	some group in input.aws.elasticache.replicationgroups
	value.is_equal(group.snapshotretentionlimit, 0)
	res := result.new("Replication group snapshot retention is not enabled.", group.snapshotretentionlimit)
}
