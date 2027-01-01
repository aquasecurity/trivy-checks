
Configure snapshot retention for the cluster or replication group

```hcl
resource "aws_elasticache_cluster" "good_example" {
  engine                   = "redis"
  node_type                = "cache.m4.large"
  snapshot_retention_limit = 5
}
```
```hcl
resource "aws_elasticache_cluster" "good_example" {
  engine    = "memcached"
  node_type = "cache.m4.large"
}
```
```hcl
resource "aws_elasticache_cluster" "good_example" {
  engine    = "redis"
  node_type = "cache.t1.micro"
}
```
```hcl
resource "aws_elasticache_replication_group" "good_example" {
  replication_group_id     = "example"
  description              = "example"
  engine                   = "valkey"
  node_type                = "cache.t4g.small"
  num_cache_clusters       = 1
  snapshot_retention_limit = 5
}
```

#### Remediation Links
 - https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/elasticache_cluster#snapshot_retention_limit

 - https://registry.terraform.io/providers/hashicorp/aws/latest/docs/resources/elasticache_replication_group#snapshot_retention_limit

