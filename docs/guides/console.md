# The console

The console is Limen in your browser: see what you can reach, replay sessions, approve requests and manage access. Open `https://limen.example.com/console/` and sign in with single sign-on.

Your roles decide which pages you see. Everything you change is audited as you. To turn the console on, see [set up the console](../runbooks/console.md).

![The console's Overview page: what needs you, where you left off, and the resources you can reach](../../website/public/console/overview-light.jpg)

## For everyone

| Page | Use it to |
|---|---|
| **Overview** | See what needs you, your favourites, and where you left off |
| **Resources** | Find a resource and copy the command to connect |
| **Sessions** | Replay your SSH sessions, and read the commands and queries you ran |
| **Access** | [Ask for access](access-requests.md), and approve requests |
| **Reviews** | Decide the [access reviews](access-reviews.md) assigned to you |

## For admins and auditors

| Page | Use it to |
|---|---|
| **Audit trail** | [Search](audit-search.md) the last 30 days of events |
| **Controls** | See the latest [self-test](controls-report.md) and download the report |

## For admins

| Page | Use it to |
|---|---|
| **Dashboards** | Chart sessions, sign-ins, denials and errors |
| **Policy changes** | Approve or reject changes that widen access |
| **Users** | See who has signed in, and disable or enable them |
| **Bots** | See [CI jobs](bots.md), their last run and sessions |
| **Workers** | See workers and proxies, create join tokens, revoke a component |
| **Cloud accounts** | [Connect an account](discovery.md) and review what was found |
| **Policy** | Read every document, and edit the ones the console owns |
| **Access simulator** | See what a person, bot or group can reach |
| **Integrations** | See the identity provider, keys and audit stores in use. Read only |

## Add a resource

**Resources → Add resource** walks an admin through it: the target, which workers serve it, commands to prepare it, and who gets access. The last step shows the YAML and who would gain access. Nothing is saved before that.

![The first step of adding a resource: choosing what kind it is](../../website/public/console/add-light.jpg)

- **Save and test connection** stores it in Limen.
- **Copy for Git** stores nothing: commit the YAML and run `limen admin apply`.

**Test connection** on a resource's page checks that a worker can reach the target and that its host key or certificate is right. It doesn't sign in, so it can't tell you whether the login works.

## End a session or watch it

An admin can **End** a live session from its page, with a reason, or [watch an SSH session](watching-sessions.md) as it happens.

## Good to know

- **Policy from files is read only here.** What you applied from Git, you change in Git. The console edits only what it created.
- **Jump anywhere** with `Ctrl+K` (`⌘K` on a Mac). `/` goes to the search box, and `j`, `k` and Enter move through a table.
- **Save a view.** Filter a list, then **Save this view as**. It appears on your Overview.
- **Browser sign-ins last 8 hours** by default.
- **Commands and queries are kept for 30 days**, and only admins and the person who ran them can see them. The full record is in your audit store.
- **Browsers:** the current and previous major versions of Chrome, Edge, Safari and Firefox. Not tried on real phones or with a screen reader.
