// Publishes the repository's documents inside the docs site, so each is written once.
//
// Sources stay where contributors expect them (docs/, deploy/compose/README.md).
// This copies them into src/content/docs/docs/ (git-ignored) with the frontmatter
// Starlight needs, and rewrites relative links to site-relative ones, so the site
// works under any base path. Links to files that are not published become GitHub links.
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, posix, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { mermaidFiles } from './mermaid.mjs';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..', '..');
const out = resolve(root, 'website', 'src', 'content', 'docs', 'docs');
const GITHUB = 'https://github.com/limen-dev/limen';

// Generated sections. Hand-written pages live beside them and are never touched.
// 'architecture' is no longer published, and stays here so an old copy is removed.
const generated = ['guides', 'runbooks', 'architecture', 'reference'];

/** Sidebar labels for pages whose H1 is too long, or repeats its section. The page keeps its own title. */
const SHORT = {
  'guides/cloud': 'Overview',
  'guides/databases': 'SQL databases',
  'guides/search': 'OpenSearch, Elasticsearch',
  'guides/okta': 'Identity provider',
  'guides/rollout': 'Roll out Limen',
  'guides/policy-tooling': 'Test and explain policy',
  'guides/controls-report': 'Self-test',
  'guides/retention': 'Retention',
};

/** Documents for people working on Limen itself. They stay in the repository, and links to them go to GitHub. */
const MAINTAINERS = ['README.md', 'ci-runners.md', 'console-testing.md', 'mutation-testing.md', 'releasing.md', 'website-publishing.md'];

/** @type {Map<string, {slug: string, label?: string}>} repo-relative source -> page */
const pages = new Map();

function add(src, slug, label) {
  pages.set(src, { slug, label });
}

const listMd = (dir) => readdirSync(join(root, dir)).filter((f) => f.endsWith('.md')).sort();

for (const f of listMd('docs/guides')) add(`docs/guides/${f}`, `guides/${f.slice(0, -3)}`);
for (const f of listMd('docs/runbooks')) {
  if (!MAINTAINERS.includes(f)) add(`docs/runbooks/${f}`, `runbooks/${f.slice(0, -3)}`);
}
add('docs/policy.md', 'reference/policy');
add('docs/cli-reference.md', 'reference/cli', 'CLI reference');
add('deploy/compose/README.md', 'reference/compose-stack', 'Local stack (Compose)');
// The deployment references: the chart README (values table from helm-docs) and each Terraform
// module's and example's README (inputs and outputs from terraform-docs).
add('deploy/helm/limen/README.md', 'reference/deploy/helm-chart', 'Helm chart');
add('deploy/terraform/modules/README.md', 'reference/deploy/terraform-modules', 'Terraform modules');
for (const m of ['foundation', 'ecs', 'ec2', 'discovery', 'audit', 'datadog']) {
  add(`deploy/terraform/modules/${m}/README.md`, `reference/deploy/terraform-${m}`, `Module: ${m}`);
}
for (const e of ['complete', 'kubernetes']) {
  add(`deploy/terraform/examples/${e}/README.md`, `reference/deploy/terraform-example-${e}`, `Example: ${e}`);
}

// Pages written by hand, as link targets for the documents in docs/.
const handwritten = {
  'website/src/content/docs/docs/status.mdx': 'status',
  'website/src/content/docs/docs/security.md': 'security',
};

const routeOf = (slug) => `docs/${slug}`.replace(/\/index$/, '');

function relativeRoute(fromRoute, toRoute) {
  // Both are directory-style URLs (".../x/"), so ".." climbs one segment per level.
  const from = fromRoute.split('/');
  const to = toRoute.split('/');
  let i = 0;
  while (i < from.length && i < to.length && from[i] === to[i]) i++;
  const up = '../'.repeat(from.length - i);
  const down = to.slice(i).join('/');
  return `${up}${down}${down ? '/' : ''}` || './';
}

function rewriteTarget(target, srcPath, fromRoute) {
  if (/^([a-z][a-z0-9+.-]*:|#|\/\/)/i.test(target)) return target;
  const [pathPart, ...hashParts] = target.split('#');
  const hash = hashParts.length ? `#${hashParts.join('#')}` : '';
  if (!pathPart) return target;
  const abs = posix.normalize(posix.join(posix.dirname(srcPath), pathPart));
  const page = pages.get(abs);
  if (page) return relativeRoute(fromRoute, routeOf(page.slug)) + hash;
  const hand = handwritten[abs];
  if (hand) return relativeRoute(fromRoute, routeOf(hand)) + hash;
  if (abs.startsWith('docs/diagrams/') && abs.endsWith('.svg')) {
    return `./${posix.basename(abs)}`; // copied beside the page that shows it, below
  }
  if (abs.startsWith('..')) return target;
  const isDir = pathPart.endsWith('/') || !posix.basename(abs).includes('.');
  return `${GITHUB}/${isDir ? 'tree' : 'blob'}/main/${abs.replace(/\/$/, '')}${hash}`;
}

// Mermaid diagrams are drawn ahead of time (website/scripts/render-mermaid.mjs) into docs/diagrams/mermaid/,
// one light and one dark SVG per diagram, named by a hash of its source. GitHub still renders the source in
// the repository; the site shows the pictures, so no script runs in the reader's browser. A diagram whose
// pictures are missing or stale fails the build.
const mermaidDir = join(root, 'docs', 'diagrams', 'mermaid');
const mermaidUsed = new Set();
let pagePictures = []; // the pictures of the page being written

/** The two pictures of a block as images (each linked to its full-size copy; the first carries the alt text). */
function mermaidImages(source, srcPath) {
  const files = mermaidFiles(source);
  for (const f of files) {
    if (!existsSync(join(mermaidDir, f))) {
      console.error(`${srcPath}: a mermaid diagram has no rendered picture (${f}). Run: node website/scripts/render-mermaid.mjs`);
      process.exit(1);
    }
    mermaidUsed.add(f);
    pagePictures.push(f);
  }
  const first = (source.split('\n').find((l) => l.trim()) ?? 'diagram').trim().replace(/[^\w .,:-]/g, '');
  const alt = `Diagram (${first}); the source is in the repository`;
  // The dark copy is the same picture: an empty alt keeps a screen reader from reading it twice.
  // Paths as they are written from the document's own folder, like any other link to docs/diagrams.
  const from = (f) => posix.relative(posix.dirname(srcPath), `docs/diagrams/mermaid/${f}`);
  return files.map((f, i) => `[![${i === 0 ? alt : ''}](${from(f)})](${from(f)})`);
}

function describe(body) {
  // A paragraph may sit directly under a heading (no blank line): drop the heading lines first.
  const paras = body
    .split(/\n\s*\n/)
    .map((p) => p.replace(/^(?:#.*\n)+/, '').trim())
    .filter((p) => p && !/^(#|[|>`<\-*]|\d+\.)/.test(p));
  // Pages that are only lists (some ADRs): use the first substantial bullet that is not metadata.
  if (!paras.length) {
    const bullet = body
      .split('\n')
      .filter((l) => /^\s*[-*]\s+/.test(l))
      .map((l) => l.replace(/^\s*[-*]\s+/, ''))
      .find((l) => l.length > 40 && !/^(Status|Date):/.test(l));
    if (!bullet) return '';
    paras.push(bullet);
  }
  const clean = (t) =>
    t
      .replace(/!?\[([^\]]*)\]\([^)]*\)/g, '$1')
      .replace(/[`*_]/g, '')
      .replace(/\s+/g, ' ')
      .trim();
  // A very short first paragraph says too little for a search result: add the next one.
  let plain = clean(paras[0]);
  for (let i = 1; plain.length < 90 && i < paras.length; i++) plain = `${plain} ${clean(paras[i])}`;
  return plain.length > 180 ? `${plain.slice(0, 177).replace(/\s+\S*$/, '')}…` : plain;
}

function transform(srcPath, page) {
  pagePictures = [];
  const raw = readFileSync(join(root, srcPath), 'utf8');
  const fromRoute = routeOf(page.slug);
  const lines = raw.split('\n');
  let title = '';
  let fence = false;
  let mermaid = null;
  const kept = [];
  const rewrite = (line) =>
    line
      // A console screenshot: the document names the light one, and the site shows the one that fits the theme.
      // The dark copy is the same picture, so its alt is empty.
      .replace(/!\[([^\]]*)\]\([^)]*website\/public\/(console\/[\w-]+)-light\.jpg\)/g, (_, alt, shot) =>
        ['light', 'dark']
          .map((theme) => `<img class="shot shot-${theme}" src="${'../'.repeat(fromRoute.split('/').length)}${shot}-${theme}.jpg" alt="${theme === 'light' ? alt.replace(/"/g, '&quot;') : ''}" width="2016" height="1232" loading="lazy">`)
          .join(''))
      // A diagram wrapped in a link to itself: the image is bundled beside the page, the
      // link opens the full-size copy in public/diagrams (it is unreadable at column width).
      .replace(/\[(!\[[^\]]*\]\([^)]*\.svg\))\]\(([^)]*\.svg)\)/g, (_, img, t) => `[${img}](${'../'.repeat(fromRoute.split('/').length)}diagrams/${posix.basename(t)})`)
      .replace(/(\]\()([^)\s]+)(\s+"[^"]*")?(\))/g, (_, a, t, ttl = '', z) => `${a}${rewriteTarget(t, srcPath, fromRoute)}${ttl}${z}`)
      .replace(/(href=")([^"]+)(")/g, (_, a, t, z) => `${a}${rewriteTarget(t, srcPath, fromRoute)}${z}`);
  for (const line of lines) {
    if (!fence && /^```mermaid\s*$/.test(line)) {
      mermaid = [];
      fence = true;
      continue;
    }
    if (mermaid && /^```\s*$/.test(line)) {
      kept.push(...mermaidImages(mermaid.join('\n') + '\n', srcPath).map(rewrite));
      mermaid = null;
      fence = false;
      continue;
    }
    if (mermaid) {
      mermaid.push(line.replace(/\r$/, ''));
      continue;
    }
    if (/^\s*(```|~~~)/.test(line)) fence = !fence;
    if (!fence && !title && /^# /.test(line)) {
      title = line.slice(2).trim();
      continue;
    }
    // The compose README opens with a centred logo that the site header already shows.
    if (!fence && /^<p align="center"><picture>/.test(line)) continue;
    if (fence) {
      kept.push(line);
      continue;
    }
    kept.push(rewrite(line));
  }
  const body = kept.join('\n').replace(/^\s+/, '');
  const adr = /^ADR-(\d+): (.*)$/.exec(title);
  const label = page.label ?? SHORT[page.slug] ?? (adr ? `${adr[1]} ${adr[2]}` : title);
  const fm = [
    '---',
    `title: ${JSON.stringify(title || page.slug)}`,
    `description: ${JSON.stringify(describe(body))}`,
    `editUrl: ${JSON.stringify(`${GITHUB}/edit/main/${srcPath}`)}`,
    'sidebar:',
    `  label: ${JSON.stringify(label)}`,
    '---',
    '',
  ].join('\n');
  const dest = join(out, `${page.slug}.md`);
  mkdirSync(dirname(dest), { recursive: true });
  writeFileSync(dest, `${fm}${body}\n`);
  // The pictures sit beside the page that shows them, so the relative links resolve whichever section it is in.
  for (const f of pagePictures) cpSync(join(mermaidDir, f), join(dirname(dest), f));
}

for (const dir of generated) rmSync(join(out, dir), { recursive: true, force: true });
for (const [src, page] of pages) transform(src, page);

// The homepage and the mermaid pictures link to full-size copies in public/.
const full = resolve(root, 'website', 'public', 'diagrams');
rmSync(full, { recursive: true, force: true });
mkdirSync(full, { recursive: true });
for (const f of readdirSync(join(root, 'docs/diagrams')).filter((f) => f.endsWith('.svg'))) {
  cpSync(join(root, 'docs/diagrams', f), join(full, f));
}
// The full-size copies the mermaid pictures link to.
for (const f of mermaidUsed) cpSync(join(mermaidDir, f), join(full, f));


console.log(`synced ${pages.size} documents into ${relative(root, out)}`);
if (!existsSync(join(out, 'index.mdx'))) console.warn('warning: website/src/content/docs/docs/index.mdx is missing');
