# Watch a live session

An admin can watch someone's SSH session as it happens. In the console, open the live session and choose **Watch it**. You see the output, not what the person types, and you can end the session from the same page.

- **Watching is always audited.** The session's page shows its user who watched.
- **You can't watch your own session**, and only SSH can be watched.
- **Auditors can't watch** unless the control plane runs with `--auditors-may-watch`.
- **A watcher never slows the session down.** If you can't keep up, you miss output.
- Up to five people can watch a session.

## Tell people they may be watched

Set this on the role that gives them the session:

```yaml
spec:
  notify_observed: true
```

Their terminal then opens with "This session may be observed by an administrator."
