# Design principles

How Limen's console and CLI should look, read and behave. For the system's architecture, read [`design.md`](design.md). Decisions behind this page: [ADR-0017](adr/0017-web-console.md) (console), [ADR-0054](adr/0054-motion-in-the-cli-and-console.md) (motion), [ADR-0055](adr/0055-console-resource-ux.md) (resources and navigation), [ADR-0059](adr/0059-guided-resource-setup.md) (guided setup), [ADR-0041](adr/0041-client-tool-integration-and-doctor.md) (client tools). An accepted ADR wins over this page.

## Both
1. **Lead with the next action.** A resource page starts with how to connect, not with a table of facts.
2. **An error says what to do next.** Name what failed, why, and the command or page that helps.
3. **Show only what works.** Don't print a command that would fail, invent a flag, or offer a page the viewer can't open.
4. **Never show a state before it is true.** Distinguish unknown, offline and skipped from OK.
5. **Every piece of motion answers a question**: is it working, did it finish, is there more, what changed. It never delays a result, never carries state alone, and can be turned off.
6. **Use the same words everywhere.** Resource, role, session, worker, grant, lock and bot mean what [concepts](../website/src/content/docs/docs/concepts.mdx) and [policy](policy.md) say.

## Console
- **Server-rendered.** Templates plus a little JavaScript in `console.js`. No Node build, no inline script, no third-party origin (the CSP enforces the last two).
- **Works without JavaScript** where it can: tabs are links, filters are query parameters, and views can be bookmarked.
- **GET never changes anything.** A state change is a POST with the CSRF and origin checks.
- **Access control comes before filters.** Hiding a link is not access control. A resource the viewer can't reach is a 404.
- **Destructive actions ask for a reason**, and each item in a bulk action gets its own audit event.
- **Use the tokens in [`console.css`](../crates/limen-control-plane/assets/console.css)** (`--accent`, `--ok`, `--bad`, `--warn`, `--text-2`...), not new colours. Check every change in light and dark.
- **Accessible.** Visible focus, status changes announced to screen readers, and no meaning carried by colour alone. CI audits contrast.
- **Times** read as "5 minutes ago", with absolute UTC in the tooltip.
- **Forms are a front end to the policy document**, not a second format. They report all mistakes at once and don't offer settings that weaken a check.

## CLI
- **All terminal output goes through [`ui.rs`](../crates/limen-cli/src/ui.rs).** No bare `println!`.
- **Scripts come first on stdout.** Piped output is plain text, and `--json` stays stable and free of decoration and secrets. Spinners go to stderr, on a terminal only.
- **Quick commands stay quiet.** A spinner appears only after 300 ms.
- **Editing a user's file** (such as `~/.ssh/config`) happens only when asked, inside a marked block, and can be undone.
- **Cover layout with a test** that strips the colour.
