# Limen website

The homepage and documentation site ([ADR-0021](../docs/adr/0021-docs-site-and-homepage.md)). Astro with Starlight for the docs, and a hand-built homepage. Output is plain static files.

```sh
mise install                 # Node comes from mise.toml
cd website
npm ci
npm run dev                  # http://localhost:4321, syncs docs/ first
npm run build                # sync, build, check links, check site rules
npm run preview              # serve dist/ (SITE_BASE=/limen/ npm run build to try the Pages path)
```

## Where things live

| Path | What |
|---|---|
| `src/layouts/Site.astro`, `src/scripts/site.ts` | What every non-docs page shares: head, header, footer, the ⌘K palette, theme |
| `src/pages/index.astro` | The homepage. Markup and copy |
| `src/pages/404.astro`, `src/scripts/notfound.ts` | The 404 page: goes to the page with the trailing slash when it exists, otherwise suggests the closest pages. Starlight's own 404 is turned off |
| `src/data/site.ts` | Links and the page list shared by the homepage, the palette and the 404 page |
| `src/styles/landing.css`, `src/scripts/landing.ts` | Styles for these pages, and the homepage-only interactions (hero, terminal replay, hash-chain demo, ⌘K palette) |
| `src/styles/tokens.css` | The palette shared by the homepage and the docs |
| `src/styles/docs.css` | Starlight restyled with those tokens |
| `src/content/docs/docs/*.md(x)` | Pages written by hand: introduction, quickstart, how it works, security, status |
| `scripts/sync-docs.mjs` | Publishes the guides, operator runbooks, references and `deploy/` READMEs into the site at build time. Design documents and maintainer runbooks stay in the repository. The generated pages are git-ignored. Edit the source documents, not the copies |
| `scripts/check-links.mjs`, `scripts/check-site.mjs` | Fail the build on a broken link or anchor, a guide that is missing or not in the sidebar, a homepage screenshot with no file or no twin in the other theme, a third-party request, or a claim ADR-0031 forbids |
| `scripts/console-shots.mjs`, `public/console/` | Retakes the console screenshots on the homepage (see below). The pictures are named `<tab id>-dark.jpg` and `-light.jpg`, and the tabs are `consolePages` in `src/pages/index.astro` |
| `astro.config.mjs` | Sidebar, redirects and site settings. A new guide or runbook must be added to the sidebar; one that moves needs a redirect |

## How to write a page

- Open with one or two sentences: what this is for. Then the command or the YAML, then the rest.
- One page, one task. Use the reader's words in headings: "Add a database", not "Resources".
- Short sentences. Tables for choices and errors. Bold for what can hurt.
- Leave out why it was built that way (that is for `docs/adr/`), how it was tested, and what a reader can't act on.
- Say **Unverified** once, in one line near the top, and keep the detail on the status page.

## Rules for the copy

- Say what is unverified. Anything tested only against a local stand-in carries the `unverified` label, on the homepage as in the docs (ADR-0031).
- Do not claim what is planned: no "access receipts", no AI agents, no comparisons with other products.
- No third-party requests. Fonts are packaged with the site. `check-site.mjs` enforces it.

## Retaking the console screenshots

The homepage shows 10 pages of the real console, in both themes. The Cloud accounts picture comes from a stack whose workers scan stand-ins of AWS, Google Cloud and Azure (Moto, and `fake-clouds` from `limen-testkit`): say so in its caption. Retake them when the console changes enough to notice, and say what a picture shows in its caption (`consolePages`), not what you hope it shows.

`scripts/seed-console-shots.sh` does steps 1 and 2 on a stack of its own (project `limen-shots`, ports 53xxx), then says how to run step 3; `scripts/seed-console-shots.sh down` removes it. By hand:

1. **A dev stack with the features on.** `deploy/compose/setup.sh --stacks ssh,db,redis,mongo,search` (more is fine), then `limen admin apply examples/policy examples/policy-workflows` so `orders-prod` can be requested.
2. **Give it something to show, as different people.** Sign each dev user in once with the CLI (`deploy/compose/scripts/dev-login.sh`, one `LIMEN_HOME` each) and use them:
   - a recorded SSH session with some output, from a real terminal sized 100x24 (a script without one records an unusable size), and one with a pause;
   - SQL, Redis, MongoDB and search sessions, including statements and commands policy refuses (a `delete` as `limen_read`, `FLUSHALL` on Redis);
   - as `developer`, `limen request orders-prod --for 30m --reason "INC-4211: ..."` (leave it pending), then `limen admin review start --name "Q4 access review"` and `limen admin selftest run` as admin;
   - a bot, by applying a `bot` document whose `join.issuer` is `http://fake-ci-issuer:8130` and logging in with a token from the fake issuer (see `demos/demo-phase4.sh`).

   Do not sign the same person in twice in the CLI: Dex then refuses the first login, and the IdP check locks them ([offboarding, "Dex"](../docs/guides/offboarding.md)). `limen logout` first. The script in step 3 signs `developer` in to the console for Overview, which ends that person's CLI login and any open session: take `overview` last, in a run of its own.
3. **Take them.** From a scratch directory with Playwright installed:

   ```sh
   CONSOLE_CA=<repo>/deploy/compose/.state/internal-ca.pem PREP=1 node <repo>/website/scripts/console-shots.mjs
   ```

   It signs in as the admin, and as `developer` for Overview (an ordinary page, without an administrator's counters and warnings), trusts only the dev CA (no warning is bypassed and no trust store is touched), steps through the pages at 1440x880 and 1.4x, and writes JPEGs into `./console-shots`. `PREP=1` also stars three resources for both and disables `contractor@example.com`. Name the session you want for Replay with `REPLAY_SESSION`.
4. **Look at every picture**, in both themes: no half-loaded player, nothing cut off, no password or token, no stale worker clutter. Copy them to `public/console/`, and run `npm run build`, which fails on a missing file or a missing twin. If you change the size, change `width` and `height` on the images in `index.astro` too.

## Checking it in other browsers and on phones

`npm run build` does not render anything. `scripts/browser-matrix.mjs` loads the built site in real engines (Chromium, WebKit, Firefox) at desktop, tablet and phone sizes, and reports sideways scrolling, JS errors, third-party requests, axe WCAG 2.1 A/AA violations and touch targets under 24px. It also drives the theme toggle, the ⌘K palette, docs search and the mobile menu. It exits non-zero on any problem and is not a dependency of the site: Playwright and axe-core are resolved from the directory you run it in.

```sh
mkdir -p /tmp/limen-browsers && cd /tmp/limen-browsers && npm i playwright-core axe-core && npx playwright-core install chromium webkit firefox
(cd <repo>/website && npm run build && npx astro preview --port 4341 &)
SITE_URL=http://localhost:4341 node <repo>/website/scripts/browser-matrix.mjs             # dark
THEME=light SITE_URL=http://localhost:4341 node <repo>/website/scripts/browser-matrix.mjs
```

`BROWSERS=chromium,webkit` limits the engines. An engine that cannot start is reported as `NOT RUN` with its full launch error, and the script exits 2, never 0. This is not real devices, a screen reader, or an older browser than the engines above.

**Firefox.** Playwright can only drive its own patched Firefox build, which does not start on every macOS version (it did not on 27.0.1, #151). `scripts/firefox-matrix.mjs` runs the same checks in a regular, installed Firefox through Puppeteer (WebDriver BiDi), at four sizes. It has no touch emulation, so it skips the touch-target check.

```sh
cd /tmp/limen-browsers && npm i puppeteer-core axe-core
SITE_URL=http://localhost:4341 node <repo>/website/scripts/firefox-matrix.mjs            # dark
THEME=light SITE_URL=http://localhost:4341 node <repo>/website/scripts/firefox-matrix.mjs
```

**Supported browsers:** the current and previous major release of Chrome, Edge, Safari (macOS, iOS, iPadOS), Firefox and Firefox ESR, and Chrome on Android. The docs' mobile menu is Starlight's popover button, so the oldest versions that have everything the site uses (`popover`, `color-mix()`, `:has()`; from browser compatibility data) are Chrome and Edge 114, Safari 17 and Firefox 125. What the menu does below that was not tried. What was run: Chromium and WebKit (Playwright), and Firefox 159 on macOS (Puppeteer), all clean on 2026-10-28 in light and dark. Not run: Firefox ESR, Firefox below 159, real devices, a screen reader, touch emulation in Firefox.

## Publishing

`.github/workflows/website.yml` builds and checks the site on every pull request and publishes it to GitHub Pages from `main` ([runbook](../docs/runbooks/website-publishing.md)). Run `npm run build` before you push a change to the site or to a document in `docs/`: it is the whole check. `SITE_URL` and `SITE_BASE` set the address (for GitHub Pages `/limen/`; for a custom domain `/`).

## Mermaid diagrams

The site shows the Mermaid blocks in `docs/` as pictures drawn ahead of time (light and dark), so no script runs in the browser. After changing a block, run `node website/scripts/render-mermaid.mjs` and commit `docs/diagrams/mermaid/`. The build fails for a block with no picture. The renderer is a pinned maintainer tool, not a dependency of the site (ADR-0012).
