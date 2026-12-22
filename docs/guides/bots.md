# CI jobs

CI jobs sign in with the token their platform already gives them, so you store no secret. Limen calls them **bots**.

> **Unverified:** tested with a stand-in issuer, not with real GitHub or GitLab tokens.

## 1. Describe the bot

```yaml
kind: bot
version: v1
metadata: { name: deploy-staging }
spec:
  join:
    method: github_actions          # github_actions | gitlab | oidc
    match:                          # exact values only, no wildcards
      repository: acme/infra
      repository_id: "123456"       # so a new repository with the same name can't sign in
      ref: refs/heads/main
      environment: staging
  roles: [deployer]
  max_ttl: 15m                      # at most 1h
```

Apply it with `limen admin apply`. On GitLab, match `project_id` for the same reason. Rules that are too broad are refused: see the [policy reference](../policy.md#bot).

## 2. Sign in from the job

**GitHub Actions**

```yaml
permissions:
  id-token: write
  contents: read
steps:
  - run: |
      limen login --bot github_actions
      limen ssh web-staging-1 -- ./deploy.sh
```

**GitLab CI**

```yaml
deploy:
  id_tokens:
    LIMEN_ID_TOKEN:
      aud: limen
  script:
    - limen login --bot gitlab
    - limen ssh web-staging-1 -- ./deploy.sh
```

**Anything else that issues OIDC tokens**, such as CircleCI, Buildkite or a Kubernetes cluster:

```sh
limen login --bot oidc --token-file FILE     # or --token-env VAR
```

Each token signs in once, and there is no refresh: the next job signs in again.

## See and stop a bot

The console's **Bots** page shows each bot's last run and sessions. The audit trail keeps the repository, workflow, run, commit and who started it.

```sh
limen admin lock bot:deploy-staging --reason "…"   # stops logins and ends open sessions
```

Removing a bot from policy stops new logins, but a login it already has lasts until it expires. Lock it to end everything now.

## When a login is refused

| Message | What to do |
|---|---|
| `invalid token` | Check the audience (`limen`, or your `LIMEN_BOT_AUDIENCE`), that policy names this issuer, and that the token is under 15 minutes old |
| `token already used` | Get a new token |
| `no bot matches this token` | Every `match` value must be equal exactly. The audit event shows what the job sent |
| `more than one bot matches this token` | Narrow the rules, or pass `--bot-name` |
| `no bot accepts this kind of token` | No bot uses that `--bot` method |
| `bot locked` | An admin locked it |

## Good to know

- **Pull requests never match a bot** on GitHub, whatever the rule says, because they run code anyone can write. Match a protected branch or environment.
- **If an issuer serves many customers,** also match a tenant claim, such as `tid`. `sub` alone may not be unique.
- Issuers must use https.
