// Redraws public/og.png, the picture shown when the homepage is shared. A maintainer tool, like
// console-shots.mjs: run it from a directory with playwright-core and its Chromium installed, with the
// built site being previewed (it uses the homepage's own fonts and recorder).
//
//   SITE_URL=http://localhost:4341 node <repo>/website/scripts/og-image.mjs
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const { chromium } = createRequire(`${process.cwd()}/`)('playwright-core');
const out = join(dirname(fileURLToPath(import.meta.url)), '..', 'public', 'og.png');
const browser = await chromium.launch();
const page = await browser.newPage({ viewport: { width: 1200, height: 630 }, reducedMotion: 'reduce' });
await page.addInitScript(() => localStorage.setItem('starlight-theme', 'dark'));
await page.goto(process.env.SITE_URL ?? 'http://localhost:4341', { waitUntil: 'networkidle' });
await page.addStyleTag({
  content: `.nav, .hero-copy .lede, .hero-copy .cta, .threshold-cap, .hero-note { display: none !important; }
    .hero { height: 630px; padding: 56px 0 0 !important; } .hero .wrap { width: 1072px; }
    .hero h1 { font-size: 80px !important; } .rec { margin-top: 44px !important; }`,
});
await page.evaluate(() => document.fonts.ready);
await page.screenshot({ path: out });
await browser.close();
console.log(out);
