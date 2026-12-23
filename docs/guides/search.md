# OpenSearch and Elasticsearch

`limen search connect` gives `curl` and any Elasticsearch or OpenSearch client a local URL that needs no credentials.

> **Unverified:** tested with Elasticsearch 8.15 and OpenSearch 2.17, not with Amazon OpenSearch Service or Elastic Cloud.

## Connect

```sh
limen search connect search-staging
# Listening for search-staging as read.
curl http://127.0.0.1:51234/app-orders/_search -H 'content-type: application/json' \
  -d '{"query":{"match_all":{}}}'
```

`--role write` picks the role when you may use several. A refused request answers `403` or `400` with a `limen_security_exception` that says why. More in [local addresses](cli.md#local-addresses).

## Add a cluster

```yaml
kind: resource
version: v1
metadata: { name: catalog-search, labels: { env: staging } }
spec:
  elasticsearch:                    # or opensearch
    endpoint: "es.internal:9200"
  worker_selector: { pool: staging }
```

Give the worker a CA file (`--search-ca-file`) and the logins (`--search-credentials-file`, mode 0400):

```json
{
  "catalog-search": {
    "read":  { "basic": { "username": "read", "password": "..." } },
    "write": { "api_key": "<id>:<key>" }
  }
}
```

A login can also be a `bearer` token, or a client certificate with `client_cert_file` and `client_key_file`. For a public CA, such as Elastic Cloud's, use the system bundle (`/etc/ssl/certs/ca-certificates.crt`). The worker reads both files at start-up, so restart it after a change. For Amazon OpenSearch Service, set `aws: true` instead: see [AWS](cloud-aws.md#other-services).

## Limit what a role can do

```yaml
- resources: { kind: [elasticsearch, opensearch], labels: { env: [staging] } }
  search:
    roles: [read]                          # which login the worker uses
    classes: [read]                        # read | write | admin; default read
    indices: ["app-*", "logs-2026.*"]      # empty: any index that isn't hidden
```

| Class | Covers |
|---|---|
| `read` | Searches, counts, gets, SQL queries, `_cat` listings, cluster health |
| `write` | Indexing, updates, `_bulk`, `_delete_by_query`, `_reindex` |
| `admin` | Everything else, including any API Limen doesn't recognise |

`write` doesn't include `read`. A request that names no index means *all* indices, and needs `*`. Hidden indices (`.security`, `.kibana`) need a pattern that starts with a dot.

**Give each login the narrowest role in the engine too.** Limen checks the names in a request. It can't see where an alias points, and it doesn't filter results.

## What is audited

The user, method, path, indices and status of every request, before it is sent. Paths include document ids. **Bodies and query values are not recorded** unless the resource opts in:

```yaml
audit:
  log_bodies: true     # the first 16 KiB
  log_query: true
  redact_ids: true     # hash document ids in paths
```

Each request carries `X-Opaque-Id: limen:<session id>`, so the engine's slow log matches Limen's trail.

## Limits

- HTTP/1.1 only. For Kibana and OpenSearch Dashboards, use a [web app](web-apps.md).
- Bodies that Limen must read (searches, `_bulk`, `_reindex`) are capped at 32 MiB (`--search-max-body-bytes`). Allow for that in the worker's memory.
- A role limited to some indices can't use SQL queries or point-in-time searches. Use scroll or `search_after`.
- Limen can't check which index a scroll id belongs to. The engine ties it to the login that opened it, which people with the same role share.
- Refused for everyone: date-math index names, cross-cluster search and remote `_reindex`.
