# Fills the stand-in AWS account (Moto) once: two servers, two databases, a cache and a cluster.
import time, boto3
kw = dict(endpoint_url="http://localhost:5000", region_name="eu-west-1", aws_access_key_id="x", aws_secret_access_key="x")
c = lambda s: boto3.client(s, **kw)
for _ in range(60):
    try: c("sts").get_caller_identity(); break
    except Exception: time.sleep(0.5)
ec2, rds = c("ec2"), c("rds")
if rds.describe_db_instances()["DBInstances"]: raise SystemExit("stand-in AWS account already filled")
tags = lambda **t: [{"Key": k, "Value": v} for k, v in t.items()]
ami = ec2.describe_images()["Images"][0]["ImageId"]
for name, env in (("web-1", "prod"), ("batch-1", "staging")):
    ec2.run_instances(ImageId=ami, MinCount=1, MaxCount=1, TagSpecifications=[{"ResourceType": "instance", "Tags": tags(Name=name, env=env)}])
for name, engine, env in (("orders", "postgres", "prod"), ("billing", "mysql", "staging")):
    rds.create_db_instance(DBInstanceIdentifier=name, Engine=engine, DBInstanceClass="db.t3.micro", AllocatedStorage=20,
                           MasterUsername="master", MasterUserPassword="local-only-pw", EnableIAMDatabaseAuthentication=True, Tags=tags(env=env))
c("elasticache").create_replication_group(ReplicationGroupId="sessions", ReplicationGroupDescription="made up", Engine="redis",
                           TransitEncryptionEnabled=True, Tags=tags(env="prod"))
subnets = [s["SubnetId"] for s in ec2.describe_subnets()["Subnets"]][:2]
c("eks").create_cluster(name="platform", version="1.33", roleArn="arn:aws:iam::123456789012:role/eks",
                        resourcesVpcConfig={"subnetIds": subnets}, tags={"env": "prod"})
print("stand-in AWS account 123456789012 filled")
