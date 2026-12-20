locals {
  # Four keys, one per purpose: P-256 signing keys (docs/guides/ca-keys.md).
  ca_keys = {
    internal_ca = "mTLS between components"
    user_ca     = "user X.509 certificates"
    ssh_user_ca = "SSH user certificates, trusted by targets"
    ssh_host_ca = "SSH host certificates, trusted by the CLI"
  }
  # The setting names one version, and a new version would be a new CA.
  ca_key_versions = { for k, v in google_kms_crypto_key.ca : k => "${v.id}/cryptoKeyVersions/1" }

  join_tokens = merge(
    { for k in var.proxy_groups : "proxy-${k}" => { kind = "proxy", group = k } },
    { for k in var.worker_groups : "worker-${k}" => { kind = "worker", group = k } },
  )

  # What a component may be called: a static token approves this pattern.
  name_prefix = coalesce(var.name_prefix, var.name)

  # kind:token:group=<key>;limen.io/name=<prefix>-*, comma separated (LIMEN_STATIC_JOIN_TOKENS).
  static_join_tokens = join(",", [
    for k, t in local.join_tokens : "${t.kind}:${random_password.join_token[k].result}:group=${t.group};limen.io/name=${local.name_prefix}-*"
  ])

  database_url = "postgres://${google_sql_user.limen.name}:${random_password.database.result}@${google_sql_database_instance.limen.private_ip_address}:5432/${google_sql_database.limen.name}?sslmode=require"

  # By name, so for_each never depends on a secret value.
  secrets = merge(
    { database-url = local.database_url },
    length(local.join_tokens) > 0 ? { static-join-tokens = local.static_join_tokens } : {},
    { for k, _ in local.join_tokens : "join-token-${k}" => random_password.join_token[k].result },
  )
  secret_names = toset(concat(
    ["database-url"],
    length(local.join_tokens) > 0 ? ["static-join-tokens"] : [],
    [for k in keys(local.join_tokens) : "join-token-${k}"],
  ))
}
