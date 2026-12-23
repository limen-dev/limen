<img src="../../assets/logo-mark.svg" alt="Limen" width="64">

# deploy/grafana

The Limen audit dashboard and alert rules (ADR-0014). They query the audit events the control plane writes to S3 (ADR-0009). Production uses Athena over the Glue table from `deploy/terraform/modules/audit`. The dev stack uses Trino over the same files: Athena's engine is Trino, so the SQL is identical. On Google Cloud they use BigQuery, with that SQL translated, and on Azure Synapse serverless SQL, with its own T-SQL.

| Path | What |
|---|---|
| `generate.py` | The one definition of every panel and alert. |
| `dashboards/<target>/` | Generated dashboards for `athena`, `trino`, `bigquery` and `synapse`. |
| `alerting/<target>/` | Generated Grafana alert rules (file provisioning). |
| `synapse.sql` | The view the Synapse dashboards read. Run it once. |
| `queries.json` | Every query with the Grafana macros filled in, for running by hand or in the demo. |

The generated files are committed. After changing `generate.py`, run `python3 deploy/grafana/generate.py`. CI fails if the output is stale. A new panel needs T-SQL in `TSQL` too. `generate.py --queries bigquery` (or `synapse`) prints every query with the macros filled in.

## Panels

The **Resource type** selector at the top picks which types the per-type panels show (all by default).

- Logins and denials over time
- Active sessions
- Access by resource type, and connections per resource type over time
- Resource types in use (sessions, people, resources, last connection)
- Who accessed what (user, resource, login, last access)
- Failed and denied attempts, with the reason
- Shadow denies by rule: what each shadow deny rule would have refused (ADR-0046)
- Top users
- Privileged commands (root logins, `sudo`, `su`, `chown`, and similar)
- Ingestion lag per producer
- Missing events: gaps in each producer's sequence numbers (should always be 0)
- Policy changes

Delivery is at least once, so every count uses `count(DISTINCT event_id)` rather than counting rows. Each query also filters on the `dt` partition, so Athena only scans the days in the selected range.

## Alerts

| Rule | Fires when |
|---|---|
| Spike in denied access | More than 20 `auth.denied` events in 10 minutes |
| Audit events missing | Any producer's sequence has a gap |
| Audit ingestion stalled | No event has arrived in over an hour |

Add contact points in Grafana to route them. The Datadog equivalents, plus metric-based monitors, are in `deploy/terraform/modules/datadog`.

## Local (Trino)

`deploy/compose/setup.sh --stacks observability` starts Limen with Trino and Grafana, everything provisioned. Grafana is at http://localhost:3000; anonymous users get viewer access, and the admin login is `admin` / `limen-dev-only`. New events appear within about a minute: the control plane flushes to S3 every 10 s, and `trino-init` syncs partitions every 60 s.

## Production (Athena)

*Unverified against real AWS.* Install `grafana-athena-datasource` (tested version: 3.3.9). Then provision it with the outputs of the audit module and the `reader_policy_json` permissions on Grafana's task role:

```yaml
apiVersion: 1
datasources:
  - name: Limen audit (Athena)
    uid: limen-athena          # the generated dashboards refer to this uid
    type: grafana-athena-datasource
    jsonData:
      authType: default        # the ECS task role
      defaultRegion: eu-west-1
      catalog: AwsDataCatalog
      database: limen_prod_audit   # module output glue_database
      workgroup: limen-prod-audit  # module output athena_workgroup
```

Mount `dashboards/athena` as a dashboard provider and `alerting/athena` under `provisioning/alerting`.

## Production on Google Cloud (BigQuery)

*Unverified against real BigQuery.* The `gcp-foundation` module creates the table, and a service account that can read the events but not the recordings. Install `grafana-bigquery-datasource` and let Grafana act as that account:

```yaml
apiVersion: 1
datasources:
  - name: Limen audit (BigQuery)
    uid: limen-bigquery
    type: grafana-bigquery-datasource
    jsonData:
      authenticationType: gce          # Grafana runs as module output grafana_service_account
      defaultProject: acme-prod
      processingLocation: europe-west1
```

The queries name the table `limen_audit.events`, the module's dataset when `name = "limen"`. For another name, replace it before you mount the files: `sed -i 's/limen_audit\.events/limen_prod_audit.events/g' dashboards/bigquery/*.json alerting/bigquery/*.json`. BigQuery charges by the bytes it reads; every query filters on the day.

## Production on Azure (Synapse serverless SQL)

*Unverified against real Synapse.* Synapse isn't in the Terraform modules. Create a workspace (the serverless pool is built in and charges by the bytes it reads), give its managed identity `Storage Blob Data Reader` on the audit container (`azure-foundation` output `audit_container_resource_id`), put your storage account and Grafana's identity in `synapse.sql`, and run it. Then add a data source of Grafana's built-in type:

```yaml
apiVersion: 1
datasources:
  - name: Limen audit (Synapse)
    uid: limen-synapse
    type: mssql
    url: WORKSPACE-ondemand.sql.azuresynapse.net:1433
    jsonData:
      database: limen_audit
      encrypt: "true"
      authenticationType: Azure AD Authentication   # needs managed identity turned on in Grafana's [azure] settings
      azureCredentials: { authType: msi }
```

The workspace's identity can read the whole container, recordings included; Grafana's login can only query the view of the events.

## Branding

Grafana OSS can't replace its login-page logo. Custom branding (`[white_labeling]`) is a Grafana Enterprise and Grafana Cloud Pro feature. The only OSS options are patching the image's static assets or rewriting responses in a reverse proxy, and both break on upgrade, so we use stock Grafana. The web console (ADR-0017) has its own built-in dashboards, covering the last 30 days from its tables. These Grafana dashboards are the optional extra for full history.
