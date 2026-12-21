# Placeholder resources

Examples of resources that need something the dev stack doesn't have: RDS, Redshift, Atlas,
DocumentDB, Amazon MQ, MSK, a bastion. The addresses are made up, so nobody can connect to them.

`deploy/compose/setup.sh` doesn't load this folder: everything it adds is a real container, or
something found in the stand-in cloud accounts. The policy tests read it, and the demos that apply
all of `examples/policy` use some of these names to show a refusal.
