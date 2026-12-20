#!/usr/bin/env python3
"""Generate the Limen Grafana dashboards and alert rules (ADR-0014).

One definition, four targets:
  - Athena over the Glue table in AWS
  - Trino over the same JSONL batches in the dev stack (Athena's engine is Trino),
    with the same SQL
  - BigQuery over the same batches in Cloud Storage: that SQL, translated
  - Synapse serverless SQL over them in Azure Blob Storage: T-SQL, written out

    python3 deploy/grafana/generate.py                      # rewrites the generated files
    python3 deploy/grafana/generate.py --queries bigquery   # prints every query, macros filled in

Generated files are committed; CI checks they're up to date.
"""

import json
import pathlib
import re
import sys

HERE = pathlib.Path(__file__).resolve().parent

TARGETS = {
    "athena": {
        "ds": {"type": "grafana-athena-datasource", "uid": "limen-athena"},
        "table": "events",  # the data source sets the Glue database
    },
    "trino": {
        "ds": {"type": "trino-datasource", "uid": "limen-trino"},
        "table": "audit.limen.events_raw",
    },
    "bigquery": {
        "ds": {"type": "grafana-bigquery-datasource", "uid": "limen-bigquery"},
        "table": "limen_audit.events",  # <dataset>.events; see README.md for another name
    },
    "synapse": {
        "ds": {"type": "mssql", "uid": "limen-synapse"},
        "table": "dbo.limen_events",  # the view synapse.sql creates
    },
}

# Time filter on the event time, plus a partition filter so Athena scans only
# the days in range. Both data sources expand the $__ macros.
WHERE = (
    "$__timeFilter(from_iso8601_timestamp(\"time\")) "
    "AND dt BETWEEN format_datetime($__timeFrom(), 'yyyy-MM-dd') AND format_datetime($__timeTo(), 'yyyy-MM-dd')"
)

# The "Resource type" dashboard variable (multi-select, defaults to all). Panels
# that group sessions by type filter with {K}; the variable's own query lists
# the types seen in the last 30 days.
KIND_FILTER = "data.kind IN (${kind:singlequote})"
KIND_VARIABLE_SQL = (
    "SELECT DISTINCT data.kind AS kind FROM {T} WHERE kind = 'session.start' AND data.kind IS NOT NULL "
    "AND dt >= format_datetime(current_timestamp - INTERVAL '30' DAY, 'yyyy-MM-dd') ORDER BY 1"
)

KIND_TITLE = "Resource type variable"

# Events are delivered at least once; count distinct event_id, never rows.
PANELS = [
    {
        "title": "Logins and denials",
        "type": "timeseries",
        "w": 12, "h": 8,
        "format": "time_series",
        "sql": """SELECT date_trunc('minute', from_iso8601_timestamp("time")) AS time, kind AS metric, count(DISTINCT event_id) AS value
FROM {T} WHERE {W} AND kind IN ('auth.login', 'auth.denied')
GROUP BY 1, 2 ORDER BY 1""",
    },
    {
        "title": "Active sessions",
        "type": "stat",
        "w": 4, "h": 8,
        "format": "table",
        "description": "Sessions started in the range without a session.end yet.",
        "sql": """SELECT count(*) AS active FROM (
  SELECT session_id FROM {T} WHERE {W} AND kind IN ('session.start', 'session.end') AND session_id IS NOT NULL
  GROUP BY session_id HAVING count_if(kind = 'session.end') = 0
)""",
    },
    {
        "title": "Sessions by actor",
        "type": "timeseries",
        "w": 12, "h": 8,
        "format": "time_series",
        "description": "People and bots (ADR-0019). Events without an actor_type are people's.",
        "sql": """SELECT date_trunc('hour', from_iso8601_timestamp("time")) AS time, coalesce(data.actor_type, 'user') AS metric, count(DISTINCT session_id) AS value
FROM {T} WHERE {W} AND kind = 'session.start'
GROUP BY 1, 2 ORDER BY 1""",
    },
    {
        "title": "Bot sessions by repository",
        "type": "table",
        "w": 12, "h": 8,
        "format": "table",
        "description": "CI jobs, by the repository or project that ran them, with the latest run.",
        "sql": """SELECT coalesce(data.ci.repository, data.ci.project_path, "user") AS source, "user" AS bot, count(DISTINCT session_id) AS sessions,
  max(from_iso8601_timestamp("time")) AS last_session, max_by(data.ci.run_id, from_iso8601_timestamp("time")) AS last_run
FROM {T} WHERE {W} AND kind = 'session.start' AND data.actor_type = 'bot'
GROUP BY 1, 2 ORDER BY sessions DESC LIMIT 100""",
    },
    {
        "title": "Access by resource type",
        "type": "piechart",
        "w": 8, "h": 8,
        "format": "table",
        "sql": """SELECT data.kind AS kind, count(DISTINCT session_id) AS sessions
FROM {T} WHERE {W} AND kind = 'session.start' AND {K}
GROUP BY 1 ORDER BY 2 DESC""",
    },
    {
        "title": "Connections per resource type",
        "type": "timeseries",
        "w": 16, "h": 8,
        "format": "time_series",
        "description": "Sessions started per hour, one line per resource type. Use the Resource type selector to pick which to show.",
        "sql": """SELECT date_trunc('hour', from_iso8601_timestamp("time")) AS time, data.kind AS metric, count(DISTINCT session_id) AS value
FROM {T} WHERE {W} AND kind = 'session.start' AND {K}
GROUP BY 1, 2 ORDER BY 1""",
    },
    {
        "title": "Resource types in use",
        "type": "table",
        "w": 24, "h": 7,
        "format": "table",
        "description": "Per resource type: sessions, distinct people or bots, distinct resources, and the latest connection.",
        "sql": """SELECT data.kind AS kind, count(DISTINCT session_id) AS sessions, count(DISTINCT "user") AS users,
  count(DISTINCT data.resource) AS resources, max(from_iso8601_timestamp("time")) AS last_connection
FROM {T} WHERE {W} AND kind = 'session.start' AND {K}
GROUP BY 1 ORDER BY sessions DESC""",
    },
    {
        "title": "Who accessed what",
        "type": "table",
        "w": 24, "h": 9,
        "format": "table",
        "sql": """SELECT "user", coalesce(data.actor_type, 'user') AS actor, data.resource AS resource, data.login AS login, count(DISTINCT session_id) AS sessions,
  max(from_iso8601_timestamp("time")) AS last_access
FROM {T} WHERE {W} AND kind = 'session.start'
GROUP BY 1, 2, 3, 4 ORDER BY last_access DESC LIMIT 200""",
    },
    {
        "title": "Failed and denied attempts",
        "type": "table",
        "w": 12, "h": 9,
        "format": "table",
        "sql": """SELECT max(from_iso8601_timestamp("time")) AS last_seen, coalesce("user", '(unknown)') AS "user", data.action AS action,
  data.resource AS resource, data.login AS login, data.reason AS reason, count(DISTINCT event_id) AS attempts
FROM {T} WHERE {W} AND kind = 'auth.denied'
GROUP BY 2, 3, 4, 5, 6 ORDER BY last_seen DESC LIMIT 200""",
    },
    {
        "title": "Shadow denies by rule",
        "type": "table",
        "w": 24, "h": 8,
        "format": "table",
        "description": "Requests that were allowed but a shadow deny rule would have refused (ADR-0046). When a rule's count stays at zero, it is safe to enforce.",
        "sql": """SELECT data.role AS role, data.rule AS rule, data.resource AS resource, count(DISTINCT "user") AS users,
  count(DISTINCT event_id) AS would_have_denied, max(from_iso8601_timestamp("time")) AS last_seen
FROM {T} WHERE {W} AND kind = 'policy.shadow_deny'
GROUP BY 1, 2, 3 ORDER BY would_have_denied DESC LIMIT 200""",
    },
    {
        "title": "Top users",
        "type": "barchart",
        "w": 12, "h": 9,
        "format": "table",
        "sql": """SELECT "user", count(DISTINCT session_id) AS sessions
FROM {T} WHERE {W} AND kind = 'session.start' AND "user" IS NOT NULL AND coalesce(data.actor_type, 'user') = 'user'
GROUP BY 1 ORDER BY 2 DESC LIMIT 15""",
    },
    {
        "title": "Privileged commands",
        "type": "table",
        "w": 24, "h": 9,
        "format": "table",
        "description": "Commands as root, or using sudo, su, or other privilege-changing tools.",
        "sql": """SELECT from_iso8601_timestamp("time") AS time, "user", data.login AS login, data.resource AS resource, data.command AS command, session_id
FROM {T} WHERE {W} AND kind = 'ssh.exec'
  AND (data.login = 'root' OR regexp_like(data.command, '(^|[;&|[:space:]])(sudo|su|doas|pkexec|chmod|chown|passwd|useradd|usermod|visudo)([[:space:]]|$)'))
ORDER BY 1 DESC LIMIT 200""",
    },
    {
        "title": "Ingestion lag by producer",
        "type": "table",
        "w": 12, "h": 8,
        "format": "table",
        "description": "Seconds since each producer's newest event reached the audit store. A growing value means its events aren't arriving.",
        "sql": """SELECT producer.component AS component, producer.instance_id AS instance,
  to_unixtime(current_timestamp) - to_unixtime(max(from_iso8601_timestamp("time"))) AS lag_seconds
FROM {T} WHERE {W}
GROUP BY 1, 2 ORDER BY lag_seconds DESC""",
    },
    {
        "title": "Missing events (sequence gaps)",
        "type": "table",
        "w": 12, "h": 8,
        "format": "table",
        "description": "Each producer numbers its events. Gaps mean lost events and should always be zero (ADR-0009).",
        "sql": """SELECT producer.instance_id AS instance, min(producer.seq) AS first_seq, max(producer.seq) AS last_seq,
  max(producer.seq) - min(producer.seq) + 1 - count(DISTINCT producer.seq) AS missing
FROM {T} WHERE {W}
GROUP BY 1 ORDER BY missing DESC""",
    },
    {
        "title": "Policy changes",
        "type": "table",
        "w": 24, "h": 7,
        "format": "table",
        "sql": """SELECT from_iso8601_timestamp("time") AS time, "user" AS author, data.version AS version, data.digest AS digest, data.source_ref AS source_ref
FROM {T} WHERE {W} AND kind = 'policy.change'
ORDER BY 1 DESC LIMIT 50""",
    },
]

ALERTS = [
    {
        "uid": "limen-denied-spike",
        "title": "Limen: spike in denied access",
        "sql": "SELECT count(DISTINCT event_id) AS value FROM {T} WHERE kind = 'auth.denied' AND from_iso8601_timestamp(\"time\") > current_timestamp - INTERVAL '10' MINUTE AND dt >= format_datetime(current_timestamp - INTERVAL '1' DAY, 'yyyy-MM-dd')",
        "threshold": 20,
        "summary": "More than 20 denied logins or sessions in 10 minutes.",
    },
    {
        "uid": "limen-sequence-gaps",
        "title": "Limen: audit events missing",
        "sql": "SELECT coalesce(sum(missing), 0) AS value FROM (SELECT max(producer.seq) - min(producer.seq) + 1 - count(DISTINCT producer.seq) AS missing FROM {T} WHERE dt >= format_datetime(current_timestamp - INTERVAL '1' DAY, 'yyyy-MM-dd') GROUP BY producer.instance_id)",
        "threshold": 0,
        "summary": "A producer's audit sequence has gaps: events were lost.",
    },
    {
        "uid": "limen-ingestion-stalled",
        "title": "Limen: audit ingestion stalled",
        "sql": "SELECT coalesce(to_unixtime(current_timestamp) - to_unixtime(max(from_iso8601_timestamp(\"time\"))), 0) AS value FROM {T} WHERE dt >= format_datetime(current_timestamp - INTERVAL '1' DAY, 'yyyy-MM-dd')",
        "threshold": 3600,
        "summary": "No audit event has reached the audit store in over an hour.",
    },
]


# ------------------------------------------------------------- other dialects

# Synapse has no regular expressions: each privileged word, after and before a separator.
PRIVILEGED = "(" + " OR ".join(
    f"concat(' ', command, ' ') LIKE concat('%[;&| ', char(9), char(10), ']{w}[ ', char(9), char(10), ']%')"
    for w in ("sudo", "su", "doas", "pkexec", "chmod", "chown", "passwd", "useradd", "usermod", "visudo")
) + ")"

# T-SQL for the view of synapse.sql, by the title of the panel or alert.
TSQL = {
    "Logins and denials": """SELECT {MINUTE} AS [time], kind AS metric, count(DISTINCT event_id) AS value
FROM {T} WHERE {W} AND kind IN ('auth.login', 'auth.denied')
GROUP BY {MINUTE}, kind ORDER BY 1""",
    "Active sessions": """SELECT count(*) AS active FROM (
  SELECT session_id FROM {T} WHERE {W} AND kind IN ('session.start', 'session.end') AND session_id IS NOT NULL
  GROUP BY session_id HAVING sum(CASE WHEN kind = 'session.end' THEN 1 ELSE 0 END) = 0
) AS open_sessions""",
    "Sessions by actor": """SELECT {HOUR} AS [time], coalesce(actor_type, 'user') AS metric, count(DISTINCT session_id) AS value
FROM {T} WHERE {W} AND kind = 'session.start'
GROUP BY {HOUR}, coalesce(actor_type, 'user') ORDER BY 1""",
    "Bot sessions by repository": """SELECT TOP 100 coalesce(ci_repository, ci_project_path, [user]) AS source, [user] AS bot, count(DISTINCT session_id) AS sessions,
  max([time]) AS last_session, substring(max(concat(CONVERT(char(23), [time], 126), ci_run_id)), 24, 200) AS last_run
FROM {T} WHERE {W} AND kind = 'session.start' AND actor_type = 'bot'
GROUP BY coalesce(ci_repository, ci_project_path, [user]), [user] ORDER BY sessions DESC""",
    "Access by resource type": """SELECT data_kind AS kind, count(DISTINCT session_id) AS sessions
FROM {T} WHERE {W} AND kind = 'session.start' AND {K}
GROUP BY data_kind ORDER BY 2 DESC""",
    "Connections per resource type": """SELECT {HOUR} AS [time], data_kind AS metric, count(DISTINCT session_id) AS value
FROM {T} WHERE {W} AND kind = 'session.start' AND {K}
GROUP BY {HOUR}, data_kind ORDER BY 1""",
    "Resource types in use": """SELECT data_kind AS kind, count(DISTINCT session_id) AS sessions, count(DISTINCT [user]) AS users,
  count(DISTINCT resource) AS resources, max([time]) AS last_connection
FROM {T} WHERE {W} AND kind = 'session.start' AND {K}
GROUP BY data_kind ORDER BY sessions DESC""",
    "Who accessed what": """SELECT TOP 200 [user], coalesce(actor_type, 'user') AS actor, resource, login, count(DISTINCT session_id) AS sessions,
  max([time]) AS last_access
FROM {T} WHERE {W} AND kind = 'session.start'
GROUP BY [user], coalesce(actor_type, 'user'), resource, login ORDER BY last_access DESC""",
    "Failed and denied attempts": """SELECT TOP 200 max([time]) AS last_seen, coalesce([user], '(unknown)') AS [user], action,
  resource, login, reason, count(DISTINCT event_id) AS attempts
FROM {T} WHERE {W} AND kind = 'auth.denied'
GROUP BY coalesce([user], '(unknown)'), action, resource, login, reason ORDER BY last_seen DESC""",
    "Shadow denies by rule": """SELECT TOP 200 role, [rule], resource, count(DISTINCT [user]) AS users,
  count(DISTINCT event_id) AS would_have_denied, max([time]) AS last_seen
FROM {T} WHERE {W} AND kind = 'policy.shadow_deny'
GROUP BY role, [rule], resource ORDER BY would_have_denied DESC""",
    "Top users": """SELECT TOP 15 [user], count(DISTINCT session_id) AS sessions
FROM {T} WHERE {W} AND kind = 'session.start' AND [user] IS NOT NULL AND coalesce(actor_type, 'user') = 'user'
GROUP BY [user] ORDER BY 2 DESC""",
    "Privileged commands": """SELECT TOP 200 [time], [user], login, resource, command, session_id
FROM {T} WHERE {W} AND kind = 'ssh.exec'
  AND (login = 'root' OR {PRIVILEGED})
ORDER BY 1 DESC""",
    "Ingestion lag by producer": """SELECT component, instance_id AS instance, DATEDIFF(second, max([time]), SYSUTCDATETIME()) AS lag_seconds
FROM {T} WHERE {W}
GROUP BY component, instance_id ORDER BY lag_seconds DESC""",
    "Missing events (sequence gaps)": """SELECT instance_id AS instance, min(seq) AS first_seq, max(seq) AS last_seq,
  max(seq) - min(seq) + 1 - count(DISTINCT seq) AS missing
FROM {T} WHERE {W}
GROUP BY instance_id ORDER BY missing DESC""",
    "Policy changes": """SELECT TOP 50 [time], [user] AS author, version, digest, source_ref
FROM {T} WHERE {W} AND kind = 'policy.change'
ORDER BY 1 DESC""",
    "Limen: spike in denied access": """SELECT count(DISTINCT event_id) AS value FROM {T} WHERE kind = 'auth.denied' AND [time] > DATEADD(minute, -10, SYSUTCDATETIME()) AND dt >= {YESTERDAY}""",
    "Limen: audit events missing": """SELECT coalesce(sum(missing), 0) AS value FROM (SELECT max(seq) - min(seq) + 1 - count(DISTINCT seq) AS missing FROM {T} WHERE dt >= {YESTERDAY} GROUP BY instance_id) AS gaps""",
    "Limen: audit ingestion stalled": """SELECT coalesce(DATEDIFF(second, max([time]), SYSUTCDATETIME()), 0) AS value FROM {T} WHERE dt >= {YESTERDAY}""",
}
# The start of the minute or hour: whole ones since a fixed date.
TSQL_SINCE = "CAST('2020-01-01' AS datetime2(0))"
TSQL_BUCKET = "DATEADD({0}, DATEDIFF({0}, " + TSQL_SINCE + ", [time]), " + TSQL_SINCE + ")"
TSQL_WHERE = "$__timeFilter([time]) AND dt BETWEEN left($__timeFrom(), 10) AND left($__timeTo(), 10)"
TSQL_KIND_VARIABLE = (
    "SELECT DISTINCT data_kind AS kind FROM {T} WHERE kind = 'session.start' AND data_kind IS NOT NULL "
    "AND dt >= CONVERT(char(10), DATEADD(day, -30, SYSUTCDATETIME()), 126) ORDER BY 1"
)
TSQL_YESTERDAY = "CONVERT(char(10), DATEADD(day, -1, SYSUTCDATETIME()), 126)"

# Trino to BigQuery, in order. The macros give a time as a string or a
# timestamp, depending on the plugin's version; a cast takes both.
BIGQUERY = [
    (r'\$__timeFilter\(from_iso8601_timestamp\("time"\)\)', "TIMESTAMP(`time`) BETWEEN CAST($__timeFrom() AS TIMESTAMP) AND CAST($__timeTo() AS TIMESTAMP)"),
    (r"format_datetime\((\$__time(?:From|To)\(\)), 'yyyy-MM-dd'\)", r"FORMAT_TIMESTAMP('%Y-%m-%d', CAST(\1 AS TIMESTAMP))"),
    (r"format_datetime\(current_timestamp - INTERVAL '(\d+)' DAY, 'yyyy-MM-dd'\)", r"FORMAT_TIMESTAMP('%Y-%m-%d', TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL \1 DAY))"),
    (r"current_timestamp - INTERVAL '(\d+)' (\w+)", r"TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL \1 \2)"),
    (r'from_iso8601_timestamp\("time"\)', "TIMESTAMP(`time`)"),
    (r"date_trunc\('(\w+)', (TIMESTAMP\(`time`\))\)", lambda m: f"TIMESTAMP_TRUNC({m[2]}, {m[1].upper()})"),
    (r"to_unixtime\(", "UNIX_SECONDS("),
    (r"count_if\(", "COUNTIF("),
    (r"regexp_like\(", "REGEXP_CONTAINS("),
    (r"\bcurrent_timestamp\b", "CURRENT_TIMESTAMP()"),
    (r'"(\w+)"', r"`\1`"),
]


def to_bigquery(sql):
    for pattern, new in BIGQUERY:
        sql = re.sub(pattern, new, sql)
    left = re.search(r"INTERVAL '|format_datetime|iso8601|date_trunc|\"", sql)
    if left:
        raise ValueError(f"not translated: {left[0]} in {sql}")
    return sql


def query_for(name, title, sql):
    """The SQL of a panel or an alert for one target, with Grafana's macros."""
    table = TARGETS[name]["table"]
    if name == "synapse":
        sql = TSQL_KIND_VARIABLE if title == KIND_TITLE else TSQL[title]
        return (sql.replace("{T}", table).replace("{W}", TSQL_WHERE).replace("{YESTERDAY}", TSQL_YESTERDAY)
                .replace("{PRIVILEGED}", PRIVILEGED)
                .replace("{MINUTE}", TSQL_BUCKET.format("minute")).replace("{HOUR}", TSQL_BUCKET.format("hour")).replace("{K}", KIND_FILTER.replace("data.kind", "data_kind")))
    sql = sql.replace("{W}", WHERE).replace("{K}", KIND_FILTER)
    if name == "bigquery":
        sql = to_bigquery(sql)
    return sql.replace("{T}", table)


def target_query(target, sql, fmt):
    ds = target["ds"]
    if ds["type"] == "grafana-athena-datasource":
        return {
            "datasource": ds,
            "refId": "A",
            "rawSQL": sql,
            "format": 1 if fmt == "table" else 0,
            "connectionArgs": {"catalog": "__default", "database": "__default", "region": "__default", "resultReuseEnabled": False},
        }
    if ds["type"] == "grafana-bigquery-datasource":
        return {"datasource": ds, "refId": "A", "rawSql": sql, "rawQuery": True, "editorMode": "code", "format": 1 if fmt == "table" else 0}
    if ds["type"] == "mssql":
        return {"datasource": ds, "refId": "A", "rawSql": sql, "rawQuery": True, "editorMode": "code", "format": fmt}
    return {"datasource": ds, "refId": "A", "rawSQL": sql, "format": 1 if fmt == "table" else 0}


def kind_variable(name):
    target = TARGETS[name]
    query = target_query(target, query_for(name, KIND_TITLE, KIND_VARIABLE_SQL), "table")
    del query["refId"]
    return {
        "name": "kind",
        "label": "Resource type",
        "type": "query",
        "datasource": target["ds"],
        "query": query,
        "refresh": 2,
        "multi": True,
        "includeAll": True,
        "current": {"selected": True, "text": ["All"], "value": ["$__all"]},
        "sort": 1,
    }


def dashboard(name):
    target = TARGETS[name]
    panels, x, y, row_h = [], 0, 0, 0
    for i, p in enumerate(PANELS, start=1):
        if x + p["w"] > 24:
            x, y, row_h = 0, y + row_h, 0
        sql = query_for(name, p["title"], p["sql"])
        panel = {
            "id": i,
            "title": p["title"],
            "type": p["type"],
            "datasource": target["ds"],
            "gridPos": {"x": x, "y": y, "w": p["w"], "h": p["h"]},
            "targets": [target_query(target, sql, p["format"])],
            "options": {},
            "fieldConfig": {"defaults": {}, "overrides": []},
        }
        if "description" in p:
            panel["description"] = p["description"]
        panels.append(panel)
        x += p["w"]
        row_h = max(row_h, p["h"])
    return {
        "uid": "limen-audit",
        "title": "Limen audit",
        "tags": ["limen", "audit"],
        "timezone": "utc",
        "schemaVersion": 39,
        "refresh": "1m",
        "templating": {"list": [kind_variable(name)]},
        "time": {"from": "now-24h", "to": "now"},
        "panels": panels,
        "editable": False,
    }


def alert_rules(name):
    target = TARGETS[name]
    rules = []
    for a in ALERTS:
        sql = query_for(name, a["title"], a["sql"])
        rules.append({
            "uid": f"{a['uid']}-{name}",
            "title": a["title"],
            "condition": "C",
            "for": "5m",
            "noDataState": "OK",
            "execErrState": "Error",
            "annotations": {"summary": a["summary"]},
            "labels": {"service": "limen"},
            "data": [
                {"refId": "A", "datasourceUid": target["ds"]["uid"], "relativeTimeRange": {"from": 86400, "to": 0},
                 "model": dict(target_query(target, sql, "table"), refId="A")},
                {"refId": "B", "datasourceUid": "__expr__", "model": {"type": "reduce", "expression": "A", "reducer": "last", "refId": "B"}},
                {"refId": "C", "datasourceUid": "__expr__", "model": {"type": "threshold", "expression": "B", "refId": "C",
                 "conditions": [{"evaluator": {"type": "gt", "params": [a["threshold"]]}}]}},
            ],
        })
    return {"apiVersion": 1, "groups": [{"orgId": 1, "name": "limen-audit", "folder": "Limen", "interval": "5m", "rules": rules}]}


def queries_for_tests(name):
    """Every panel and alert query of one target, with Grafana's macros
    replaced by fixed values, so CI and the demo can run them."""
    def expand(sql):
        if name == "synapse":
            start, end = "CONVERT(char(19), DATEADD(day, -1, SYSUTCDATETIME()), 126)", "CONVERT(char(19), SYSUTCDATETIME(), 126)"
            sql = sql.replace("$__timeFilter([time])", "[time] BETWEEN $__timeFrom() AND $__timeTo()")
        elif name == "bigquery":
            start, end = "TIMESTAMP_SUB(CURRENT_TIMESTAMP(), INTERVAL 1 DAY)", "CURRENT_TIMESTAMP()"
        else:
            start, end = "(current_timestamp - INTERVAL '1' DAY)", "current_timestamp"
            sql = sql.replace("$__timeFilter(from_iso8601_timestamp(\"time\"))", "from_iso8601_timestamp(\"time\") > current_timestamp - INTERVAL '1' DAY")
        return (sql.replace("$__timeFrom()", start).replace("$__timeTo()", end)
                .replace("${kind:singlequote}", "'postgres', 'redis', 'ssh'"))
    queries = [(p["title"], p["sql"]) for p in PANELS] + [(KIND_TITLE, KIND_VARIABLE_SQL)] + [(a["title"], a["sql"]) for a in ALERTS]
    return {title: expand(query_for(name, title, sql)) for title, sql in queries}


def write(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n")


def main():
    for name in TARGETS:
        write(HERE / "dashboards" / name / "limen-audit.json", dashboard(name))
        write(HERE / "alerting" / name / "limen-audit-rules.json", alert_rules(name))
    write(HERE / "queries.json", queries_for_tests("trino"))
    print("generated dashboards and alert rules for", ", ".join(TARGETS))


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "--queries" and sys.argv[2] in TARGETS:
        print(json.dumps(queries_for_tests(sys.argv[2]), indent=2, sort_keys=True))
    elif len(sys.argv) == 1:
        main()
    else:
        sys.exit(f"usage: generate.py [--queries {'|'.join(TARGETS)}]")
