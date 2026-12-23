-- The audit events as a view in Synapse serverless SQL, for the dashboards in
-- dashboards/synapse. Run it once, as an administrator of the workspace, with
-- ACCOUNT replaced by the audit storage account. See README.md. Unverified
-- against real Synapse.
--
-- Batches are gzipped JSON Lines under events/dt=YYYY-MM-DD/hour=HH/. Columns
-- not listed here are in `doc`.

CREATE DATABASE limen_audit COLLATE Latin1_General_100_BIN2_UTF8;
GO
USE limen_audit;
GO
-- Read as the workspace's managed identity, which needs Storage Blob Data
-- Reader on the container. Grafana's login gets no access to the files.
CREATE MASTER KEY;
GO
CREATE DATABASE SCOPED CREDENTIAL limen_reader WITH IDENTITY = 'Managed Identity';
GO
CREATE EXTERNAL DATA SOURCE limen_audit_files
WITH (LOCATION = 'https://ACCOUNT.blob.core.windows.net/audit', CREDENTIAL = limen_reader);
GO
CREATE VIEW dbo.limen_events AS
SELECT
    files.filepath(1) AS dt,
    files.filepath(2) AS hour,
    CAST(left(JSON_VALUE(doc, '$.time'), 23) AS datetime2(3)) AS [time],
    JSON_VALUE(doc, '$.event_id') AS event_id,
    JSON_VALUE(doc, '$.kind') AS kind,
    JSON_VALUE(doc, '$.user') AS [user],
    JSON_VALUE(doc, '$.session_id') AS session_id,
    JSON_VALUE(doc, '$.producer.component') AS component,
    JSON_VALUE(doc, '$.producer.instance_id') AS instance_id,
    CAST(JSON_VALUE(doc, '$.producer.seq') AS bigint) AS seq,
    JSON_VALUE(doc, '$.data.kind') AS data_kind,
    JSON_VALUE(doc, '$.data.resource') AS resource,
    JSON_VALUE(doc, '$.data.login') AS login,
    JSON_VALUE(doc, '$.data.command') AS command,
    JSON_VALUE(doc, '$.data.reason') AS reason,
    JSON_VALUE(doc, '$.data.action') AS action,
    JSON_VALUE(doc, '$.data.actor_type') AS actor_type,
    JSON_VALUE(doc, '$.data.role') AS role,
    JSON_VALUE(doc, '$.data.digest') AS digest,
    JSON_VALUE(doc, '$.data.source_ref') AS source_ref,
    JSON_VALUE(doc, '$.data.rule') AS [rule],
    CAST(JSON_VALUE(doc, '$.data.version') AS bigint) AS version,
    JSON_VALUE(doc, '$.data.ci.repository') AS ci_repository,
    JSON_VALUE(doc, '$.data.ci.project_path') AS ci_project_path,
    JSON_VALUE(doc, '$.data.ci.run_id') AS ci_run_id,
    doc
FROM OPENROWSET(
    BULK 'events/dt=*/hour=*/*.gz',
    DATA_SOURCE = 'limen_audit_files',
    FORMAT = 'CSV',
    -- One column per line: these two characters never appear in JSON.
    FIELDTERMINATOR = '0x0b',
    FIELDQUOTE = '0x0b'
) WITH (doc nvarchar(max)) AS files;
GO
-- Grafana: this view and nothing else. GRAFANA is the name of its Entra
-- identity; run `CREATE LOGIN [GRAFANA] FROM EXTERNAL PROVIDER;` in master first.
CREATE USER [GRAFANA] FROM LOGIN [GRAFANA];
GRANT SELECT ON dbo.limen_events TO [GRAFANA];
GRANT REFERENCES ON DATABASE SCOPED CREDENTIAL::limen_reader TO [GRAFANA];
GO
