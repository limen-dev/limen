import { satteri } from '@astrojs/markdown-satteri';
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import { readdirSync, readFileSync } from 'node:fs';

// A project site on GitHub Pages is served under /<repo>/; a custom domain from /.
// Both come from the environment so moving hosts is a settings change (issues #136, #138).
const site = process.env.SITE_URL ?? 'https://limen-dev.github.io';
const base = (process.env.SITE_BASE ?? '/').replace(/\/?$/, '/');

// Wraps every table in a scroll container, so a wide one scrolls on its own instead of
// stretching the page on a phone. (Starlight's own table scroll is lost once a table is styled
// with rounded corners, so the border lives on the wrapper.)
const scrollableTables = {
  name: 'limen-scrollable-tables',
  element: {
    filter: ['table'],
    visit(node, ctx) {
      ctx.wrapNode(node, { type: 'element', tagName: 'div', properties: { className: ['table-scroll'] }, children: [] });
    },
  },
};

// Pages that moved or left the site keep working at their old address. Design documents are for people
// working on Limen, so their old pages go to the repository.
const repo = 'https://github.com/limen-dev/limen/blob/main/docs';
const adrs = readdirSync(new URL('../docs/adr/', import.meta.url)).filter((f) => /^\d{4}-.*\.md$/.test(f));
const redirects = {
  '/docs/guides/tracing': `${base}docs/guides/metrics/#traces`,
  '/docs/guides/observability': `${base}docs/guides/metrics/#traces`,
  '/docs/runbooks': `${base}docs/guides/rollout/`,
  '/docs/runbooks/scale-out': `${base}docs/guides/scale-out/`,
  '/docs/runbooks/access-workflows': `${base}docs/guides/access-requests/`,
  '/docs/runbooks/ci-runners': `${repo}/runbooks/ci-runners.md`,
  '/docs/runbooks/releasing': `${repo}/runbooks/releasing.md`,
  '/docs/runbooks/website-publishing': `${repo}/runbooks/website-publishing.md`,
  '/docs/architecture/design': `${repo}/design.md`,
  '/docs/architecture/components': `${base}docs/concepts/`,
  '/docs/architecture/diagrams': `${repo}/diagrams/README.md`,
  '/docs/architecture/threat-model': `${repo}/threat-model.md`,
  '/docs/architecture/pentest-plan': `${repo}/pentest-plan.md`,
  '/docs/architecture/adr': `${repo}/adr/README.md`,
  ...Object.fromEntries(adrs.map((f) => [`/docs/architecture/adr/${f.slice(0, -3)}`, `${repo}/adr/${f}`])),
};

export default defineConfig({
  redirects,
  markdown: { processor: satteri({ hastPlugins: [scrollableTables] }) },
  site,
  base,
  // 'ignore' so /docs and /docs/ both load in dev and preview; built pages keep the slash.
  trailingSlash: 'ignore',
  build: { format: 'directory' },
  integrations: [
    starlight({
      title: 'Limen',
      description: 'Identity-aware access to SSH, databases, Kubernetes and internal apps. Short-lived, audited, self-hosted.',
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/limen-dev/limen' }],
      customCss: [
        '@fontsource-variable/geist/index.css',
        '@fontsource-variable/geist-mono/index.css',
        './src/styles/tokens.css',
        './src/styles/nav.css',
        './src/styles/docs.css',
        './src/styles/transitions.css',
      ],
      head: [
        { tag: 'meta', attrs: { property: 'og:image', content: new URL(`${base}og.png`, site).href } },
        { tag: 'meta', attrs: { name: 'twitter:card', content: 'summary_large_image' } },
        { tag: 'script', attrs: { src: `${base}docs-a11y.js`, defer: true } },
        // Inline, so it is listening before the page is first drawn and costs no request.
        { tag: 'script', content: readFileSync(new URL('./src/scripts/page-transitions.js', import.meta.url), 'utf8') },
      ],
      components: {
        Header: './src/components/DocsHeader.astro',
        ThemeSelect: './src/components/ThemeButton.astro',
        Footer: './src/components/DocsFooter.astro',
      },
      // Our own 404 page (src/pages/404.astro) replaces Starlight's.
      disable404Route: true,
      // Wrap long code lines instead of scrolling them sideways.
      expressiveCode: { defaultProps: { wrap: true } },
      lastUpdated: false,
      pagination: true,
      tableOfContents: { minHeadingLevel: 2, maxHeadingLevel: 3 },
      sidebar: [
        { slug: 'docs' },
        { slug: 'docs/quickstart' },
        { slug: 'docs/concepts' },
        {
          label: 'Connect',
          items: [
            { slug: 'docs/guides/cli' },
            { slug: 'docs/guides/databases' },
            { slug: 'docs/guides/redis' },
            { slug: 'docs/guides/mongodb' },
            { slug: 'docs/guides/search' },
            { slug: 'docs/guides/messaging' },
            { slug: 'docs/guides/kubernetes' },
            { slug: 'docs/guides/web-apps' },
            { slug: 'docs/guides/tcp' },
            { slug: 'docs/guides/console' },
          ],
        },
        {
          label: 'AI agents and CI',
          items: [
            { slug: 'docs/guides/ai-agents' },
            { slug: 'docs/guides/bots' },
          ],
        },
        {
          label: 'Control access',
          items: [
            { slug: 'docs/guides/access-requests' },
            { slug: 'docs/guides/access-reviews' },
            { slug: 'docs/guides/policy-tooling' },
            { slug: 'docs/guides/okta' },
            { slug: 'docs/guides/offboarding' },
            { slug: 'docs/guides/scim' },
          ],
        },
        {
          label: 'Audit',
          items: [
            { slug: 'docs/guides/audit-search' },
            { slug: 'docs/runbooks/audit-verify' },
            { slug: 'docs/guides/watching-sessions' },
            { slug: 'docs/guides/controls-report' },
            { slug: 'docs/guides/audit-ocsf' },
            { slug: 'docs/guides/retention' },
          ],
        },
        {
          label: 'Set up',
          collapsed: true,
          items: [
            { slug: 'docs/guides/rollout' },
            { slug: 'docs/guides/deploy' },
            { slug: 'docs/runbooks/console' },
            { slug: 'docs/runbooks/worker-enrollment' },
            { slug: 'docs/runbooks/ssh-target-onboarding' },
            { slug: 'docs/runbooks/database-onboarding' },
            { slug: 'docs/runbooks/mongodb-onboarding' },
            { slug: 'docs/guides/ca-keys' },
            { slug: 'docs/guides/audit-storage' },
          ],
        },
        {
          label: 'Cloud',
          collapsed: true,
          items: [
            { slug: 'docs/guides/cloud' },
            { slug: 'docs/guides/cloud-aws' },
            { slug: 'docs/guides/cloud-google' },
            { slug: 'docs/guides/cloud-azure' },
            { slug: 'docs/guides/discovery' },
          ],
        },
        {
          label: 'Operate',
          collapsed: true,
          items: [
            { slug: 'docs/guides/metrics' },
            { slug: 'docs/guides/scale-out' },
            { slug: 'docs/runbooks/upgrading' },
            { slug: 'docs/runbooks/lock-user' },
            { slug: 'docs/runbooks/control-plane-outage' },
            { slug: 'docs/runbooks/audit-spool-full' },
          ],
        },
        {
          label: 'Automate',
          collapsed: true,
          items: [
            { slug: 'docs/guides/management-api' },
            { slug: 'docs/guides/terraform' },
          ],
        },
        {
          label: 'Reference',
          collapsed: true,
          items: [
            { slug: 'docs/reference/policy' },
            { slug: 'docs/reference/cli' },
            { slug: 'docs/guides/compatibility' },
            { slug: 'docs/reference/compose-stack' },
            {
              label: 'Helm and Terraform',
              collapsed: true,
              items: [
                { slug: 'docs/reference/deploy/helm-chart' },
                { slug: 'docs/reference/deploy/terraform-modules' },
                { slug: 'docs/reference/deploy/terraform-foundation' },
                { slug: 'docs/reference/deploy/terraform-ecs' },
                { slug: 'docs/reference/deploy/terraform-ec2' },
                { slug: 'docs/reference/deploy/terraform-discovery' },
                { slug: 'docs/reference/deploy/terraform-audit' },
                { slug: 'docs/reference/deploy/terraform-datadog' },
                { slug: 'docs/reference/deploy/terraform-example-complete' },
                { slug: 'docs/reference/deploy/terraform-example-kubernetes' },
              ],
            },
          ],
        },
        {
          label: 'Security',
          items: [
            { slug: 'docs/security' },
            { slug: 'docs/status' },
          ],
        },
      ],
    }),
  ],
});
