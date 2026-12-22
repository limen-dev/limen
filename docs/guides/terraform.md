# Terraform and OpenTofu

Register a database or server in Limen from the same module that creates it. The pipeline signs in as a [bot](bots.md), with no admin rights and no stored secret.

> **Unverified:** the [provider](https://github.com/limen-dev/terraform-provider-limen) isn't released, and has only run against a stand-in. To deploy Limen itself with Terraform, see [deploy](deploy.md).

```hcl
resource "limen_resource" "orders_db" {
  name    = "payments-orders-db"
  profile = "payments-postgres"
  spec = {
    postgres = { endpoint = "${aws_db_instance.orders.address}:5432" }
  }
  labels = { env = "staging" }
}
```

## 1. Say what the pipeline may write

A person writes a **profile**, which fixes the sensitive settings, and a **grant** for the bot:

```yaml
kind: policy_writer
version: v1
metadata: { name: payments-terraform }
spec:
  bot: payments-terraform
  namespace: payments
  names: ["payments-*"]
  kinds: [resource, policy_test]
  profiles: [payments-postgres]
```

A pipeline can't widen its own grant. Both documents are in the [policy reference](../policy.md#delegated-writes-resource_profile-and-policy_writer).

## 2. Configure the provider

```hcl
terraform {
  required_providers {
    limen = { source = "limen-dev/limen", version = "~> 0.1" }
  }
}

provider "limen" {
  address        = "limen.example.com:443"
  default_source = "terraform/payments-prod"   # a different one for each state
  bot            = { method = "github_actions", name = "payments-terraform" }
  # ca_file      = "${path.module}/limen-ca.pem"   # for a private CA
}
```

On GitHub, the job needs `id-token: write`. On your laptop, leave out `bot` to use your own `limen login`.

## Good to know

- **Pull requests can't sign in.** Plan them with `LIMEN_OFFLINE=true`, and plan online on the protected branch.
- **A plan is a real check.** It shows who gains access, and fails if Limen would refuse the change.
- **Nothing is overwritten.** A document that Git, the console or another state owns is refused, with the owner's name.
- **New standing access waits for a person.** See [changes held for approval](management-api.md#changes-held-for-approval). `approval_timeout` makes apply wait.
- It manages resources, roles, role mappings and policy tests. Everything else is read only.
- It needs Terraform 1.5 or OpenTofu 1.6.
