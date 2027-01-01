
Configure snapshot retention for the cluster or replication group

```yaml
Resources:
  GoodExample:
    Type: AWS::ElastiCache::CacheCluster
    Properties:
      CacheNodeType: cache.m3.medium
      Engine: redis
      SnapshotRetentionLimit: 7
```
```yaml
Resources:
  GoodExample:
    Type: AWS::ElastiCache::CacheCluster
    Properties:
      Engine: redis
      CacheNodeType: cache.t1.micro
```
```yaml
Resources:
  GoodExample:
    Type: AWS::ElastiCache::CacheCluster
    Properties:
      Engine: memcached
```
```yaml
Resources:
  GoodExample:
    Type: AWS::ElastiCache::ReplicationGroup
    Properties:
      ReplicationGroupDescription: example
      Engine: valkey
      CacheNodeType: cache.t4g.small
      NumCacheClusters: 1
      SnapshotRetentionLimit: 7
```


