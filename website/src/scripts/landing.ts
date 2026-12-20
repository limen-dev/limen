// Interactions for the homepage only. Plain DOM, no framework and no third-party requests.

const $ = <T extends HTMLElement>(sel: string) => document.querySelector(sel) as T | null;
const reduce = matchMedia('(prefers-reduced-motion: reduce)').matches;
const root = document.documentElement;
const sleep = (ms: number) => new Promise<void>((r) => setTimeout(r, reduce ? 0 : ms));

/* ---------- copy button ---------- */
$('#copy')?.addEventListener('click', async (e) => {
  const btn = e.currentTarget as HTMLButtonElement;
  const text = ($('#install-code')?.textContent ?? '')
    .split('\n')
    .map((l) => l.replace(/^\$ /, ''))
    .join('\n');
  try {
    await navigator.clipboard.writeText(text);
    btn.textContent = 'Copied';
  } catch {
    btn.textContent = 'Select and copy';
  }
  setTimeout(() => (btn.textContent = 'Copy'), 1800);
});

/* ---------- hero: a certificate that runs out ---------- */
{
  const ttl = $('#ttl');
  const sub = $('#ttl-sub');
  const note = $('#ttl-note');
  const arc = document.querySelector<SVGCircleElement>('#ring-arc');
  const door = $('.threshold');
  const TOTAL = 3600;
  const SPEED = 144; // simulated seconds per real second, so the story fits a glance
  const C = 389.6;
  let remaining = TOTAL;
  let last = performance.now();
  let hold = 0;
  const fmt = (s: number) => `${String(Math.floor(s / 60)).padStart(2, '0')}:${String(Math.floor(s % 60)).padStart(2, '0')}`;
  const paint = () => {
    if (!ttl || !arc) return;
    ttl.textContent = fmt(remaining);
    arc.style.strokeDashoffset = String(C * (1 - remaining / TOTAL));
  };
  paint();
  if (!reduce) {
    const tick = (now: number) => {
      const dt = (now - last) / 1000;
      last = now;
      if (hold > 0) {
        hold -= dt;
        if (hold <= 0) {
          remaining = TOTAL;
          door?.classList.remove('expired');
          if (sub) sub.textContent = 'expires in';
          if (note) note.textContent = 'Credentials that expire. By design.';
        }
      } else {
        remaining = Math.max(0, remaining - dt * SPEED);
        if (remaining === 0) {
          hold = 2.8;
          door?.classList.add('expired');
          if (sub) sub.textContent = 'expired';
          if (note) note.textContent = 'Expired on its own. Sign in again.';
        }
      }
      paint();
      requestAnimationFrame(tick);
    };
    requestAnimationFrame(tick);
  }
}

/* ---------- hero: traffic flowing to the doorway ---------- */
{
  const canvas = $<HTMLCanvasElement>('#flow');
  const ctx = canvas?.getContext('2d');
  if (canvas && ctx && !reduce) {
    type P = { sx: number; sy: number; cx: number; cy: number; t: number; v: number; w: number };
    let W = 0;
    let H = 0;
    let tx = 0;
    let ty = 0;
    let ps: P[] = [];
    let visible = true;
    const dpr = Math.min(devicePixelRatio || 1, 2);
    const aim = () => {
      const svg = document.querySelector('.threshold svg')?.getBoundingClientRect();
      const box = canvas.getBoundingClientRect();
      if (svg) {
        tx = svg.left - box.left + svg.width / 2;
        ty = svg.top - box.top + svg.height * ((438 - 80) / 375);
      }
    };
    const spawn = (): P => {
      // From the right and below, so the streaks never cross the headline.
      const sx = W + 20;
      const sy = H * (0.2 + Math.random() * 0.8);
      return { sx, sy, cx: tx + 60 + Math.random() * 200, cy: ty + (Math.random() - 0.5) * 220, t: Math.random(), v: 0.0014 + Math.random() * 0.0022, w: 0.6 + Math.random() * 1.4 };
    };
    const resize = () => {
      W = canvas.clientWidth;
      H = canvas.clientHeight;
      canvas.width = W * dpr;
      canvas.height = H * dpr;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      aim();
      ps = Array.from({ length: Math.round(Math.min(70, W / 16)) }, spawn);
    };
    const at = (p: P, t: number) => {
      const u = 1 - t;
      return [u * u * p.sx + 2 * u * t * p.cx + t * t * tx, u * u * p.sy + 2 * u * t * p.cy + t * t * ty] as const;
    };
    // Read the theme colours once, and again only when the theme changes: a style lookup on every
    // frame forced a recalculation 60 times a second.
    let hot = '#5eead4';
    let cold = '#7f8ea9';
    const readColors = () => {
      const style = getComputedStyle(canvas);
      hot = style.getPropertyValue('--flow-hot').trim() || hot;
      cold = style.getPropertyValue('--flow-cold').trim() || cold;
    };
    readColors();
    new MutationObserver(readColors).observe(root, { attributes: true, attributeFilter: ['data-theme'] });
    const frame = () => {
      if (visible) {
        ctx.clearRect(0, 0, W, H);
        for (const p of ps) {
          p.t += p.v;
          if (p.t >= 1) Object.assign(p, spawn(), { t: 0 });
          const [x, y] = at(p, p.t);
          const [x0, y0] = at(p, Math.max(p.t - 0.05, 0));
          ctx.globalAlpha = Math.min(1, p.t * 3) * (1 - Math.max(0, p.t - 0.85) / 0.15) * 0.6;
          ctx.strokeStyle = p.t > 0.7 ? hot : cold;
          ctx.lineWidth = p.w;
          ctx.lineCap = 'round';
          ctx.beginPath();
          ctx.moveTo(x0, y0);
          ctx.lineTo(x, y);
          ctx.stroke();
        }
        ctx.globalAlpha = 1;
      }
      requestAnimationFrame(frame);
    };
    new IntersectionObserver(([e]) => (visible = e.isIntersecting)).observe(canvas);
    addEventListener('resize', resize);
    resize();
    requestAnimationFrame(frame);
  }
}

/* ---------- hero: the recorder ---------- */
{
  const rec = $('#rec');
  const seek = $<HTMLInputElement>('#rec-seek');
  const btn = $<HTMLButtonElement>('#rec-play');
  const clock = $('#rec-now');
  if (rec && seek && btn && clock) {
    const END = Number(seek.max);
    const SPEED = 3; // recorded seconds per real second
    const steps = [...rec.querySelectorAll<HTMLElement>('[data-t]')];
    let now = END;
    let playing = false;
    let last = 0;
    const paint = () => {
      seek.value = String(now);
      seek.style.setProperty('--at', `${(now / END) * 100}%`);
      const text = `00:${String(Math.floor(now)).padStart(2, '0')}`;
      clock.textContent = text;
      seek.setAttribute('aria-valuetext', text);
      for (const s of steps) s.classList.toggle('later', Number(s.dataset.t) > now);
    };
    const set = (on: boolean) => {
      playing = on;
      rec.classList.toggle('playing', on);
      btn.setAttribute('aria-label', on ? 'Pause' : 'Play');
      if (on) {
        if (now >= END) now = 0;
        last = performance.now();
        requestAnimationFrame(tick);
      }
    };
    const tick = (t: number) => {
      if (!playing) return;
      now = Math.min(END, now + (Math.max(0, t - last) / 1000) * SPEED);
      last = t;
      paint();
      if (now >= END) set(false);
      else requestAnimationFrame(tick);
    };
    btn.addEventListener('click', () => set(!playing));
    seek.addEventListener('input', () => {
      set(false);
      now = Number(seek.value);
      paint();
    });
    paint();
    if (!reduce) set(true); // plays once, then rests on the whole session
  }
}

/* ---------- the live session and its hash chain ---------- */
// The round constants depend on nothing, so derive them once.
const SHA = (() => {
  const primes: number[] = [];
  for (let n = 2; primes.length < 64; n++) if (primes.every((p) => n % p)) primes.push(n);
  const frac = (x: number) => Math.floor((x - Math.floor(x)) * 2 ** 32) >>> 0;
  return { K: primes.map((p) => frac(Math.cbrt(p))), H: primes.slice(0, 8).map((p) => frac(Math.sqrt(p))) };
})();

function sha256(text: string): string {
  const msg = new TextEncoder().encode(text);
  const { K } = SHA;
  const H = [...SHA.H];
  const len = msg.length;
  const padded = new Uint8Array(((len + 9 + 63) >> 6) << 6);
  padded.set(msg);
  padded[len] = 0x80;
  new DataView(padded.buffer).setUint32(padded.length - 4, len * 8, false);
  new DataView(padded.buffer).setUint32(padded.length - 8, Math.floor((len * 8) / 2 ** 32), false);
  const rotr = (x: number, n: number) => (x >>> n) | (x << (32 - n));
  const w = new Uint32Array(64);
  for (let o = 0; o < padded.length; o += 64) {
    const dv = new DataView(padded.buffer, o, 64);
    for (let i = 0; i < 16; i++) w[i] = dv.getUint32(i * 4, false);
    for (let i = 16; i < 64; i++) {
      const s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >>> 3);
      const s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let [a, b, c, d, e, f, g, h] = H;
    for (let i = 0; i < 64; i++) {
      const t1 = (h + (rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)) + ((e & f) ^ (~e & g)) + K[i] + w[i]) >>> 0;
      const t2 = ((rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)) + ((a & b) ^ (a & c) ^ (b & c))) >>> 0;
      [h, g, f, e, d, c, b, a] = [g, f, e, (d + t1) >>> 0, c, b, a, (t1 + t2) >>> 0];
    }
    [a, b, c, d, e, f, g, h].forEach((v, i) => (H[i] = (H[i] + v) >>> 0));
  }
  return H.map((v) => v.toString(16).padStart(8, '0')).join('');
}

type Ev = { ty: string; who: string; detail: string };
type Step =
  | { c: string; prompt?: string }
  | { o: string; cls?: 'ok' | 'warn' | 'dim' }
  | { ev: Ev };

const ME = 'admin@example.com';
const AGENT = 'ana@example.com'; // a laptop agent works with its person's login
const scenarios: Record<string, Step[]> = {
  agent: [
    { o: '# You sign in once. Then your coding agent works in your terminal.', cls: 'dim' },
    { c: 'limen login' },
    { o: '✔ Signed in to limen.example.com as ana@example.com\n  Server   limen.example.com\n  User     ana@example.com\n  Roles    staging-diagnose\n  Expires  in 1h 0m', cls: 'ok' },
    { ev: { ty: 'auth.login', who: AGENT, detail: 'oidc, roles=staging-diagnose' } },
    { c: 'limen ssh web-staging-1 -- systemctl status nginx' },
    { ev: { ty: 'session.start', who: AGENT, detail: 'web-staging-1 as ubuntu' } },
    { o: '● nginx.service - A high performance web server\n     Active: failed (Result: exit-code)' },
    { ev: { ty: 'ssh.exec', who: AGENT, detail: 'systemctl status nginx' } },
    { ev: { ty: 'session.end', who: AGENT, detail: 'web-staging-1 · 2s' } },
    { c: 'limen ssh web-prod-1 -- systemctl restart nginx' },
    { o: 'access denied to ubuntu@web-prod-1', cls: 'warn' },
    { ev: { ty: 'auth.denied', who: AGENT, detail: 'web-prod-1 · refused by policy' } },
  ],
  ssh: [
    { c: 'limen login' },
    { o: '› Opening your browser to sign in…', cls: 'dim' },
    { o: '✔ Signed in to limen.example.com as admin@example.com\n  Server   limen.example.com\n  User     admin@example.com\n  Roles    sre\n  Expires  in 1h 0m', cls: 'ok' },
    { ev: { ty: 'auth.login', who: ME, detail: 'oidc, roles=sre' } },
    { c: 'limen ssh web-staging-1' },
    { ev: { ty: 'session.start', who: ME, detail: 'web-staging-1 as ubuntu' } },
    { c: 'sudo systemctl restart nginx', prompt: 'ubuntu@web-staging-1:~$' },
    { ev: { ty: 'session.recording', who: ME, detail: 'recording sealed with its hash' } },
    { c: 'exit', prompt: 'ubuntu@web-staging-1:~$' },
    { ev: { ty: 'session.end', who: ME, detail: 'web-staging-1 · 41s' } },
  ],
  pg: [
    { c: 'limen db connect orders-staging' },
    { o: 'Limen is ready for orders-staging as limen_read. In another terminal:\n  psql "host=127.0.0.1 port=54321 user=limen_read dbname=orders sslmode=disable"\nNo password is needed. Press Ctrl-C to stop.' },
    { ev: { ty: 'session.start', who: ME, detail: 'orders-staging as limen_read' } },
    { c: 'psql "host=127.0.0.1 port=54321 user=limen_read dbname=orders sslmode=disable"' },
    { c: "select count(*) from invoices where status = 'open';", prompt: 'orders=>' },
    { o: ' count\n-------\n 18423\n(1 row)' },
    { ev: { ty: 'db.query', who: ME, detail: "select count(*) from invoices where status = …" } },
    { c: 'delete from invoices;', prompt: 'orders=>' },
    { o: 'ERROR:  permission denied for table invoices', cls: 'warn' },
    { ev: { ty: 'db.query', who: ME, detail: 'delete from invoices · refused by role limen_read' } },
    { c: '\\q', prompt: 'orders=>' },
    { ev: { ty: 'session.end', who: ME, detail: 'orders-staging · 2 statements' } },
  ],
  k8s: [
    { c: 'limen kube login eks-staging' },
    { o: '✔ Wrote a kubeconfig for eks-staging (groups: payments-dev).\n  Use it with `export KUBECONFIG=~/.limen/…/kubeconfig-eks-staging.json`', cls: 'ok' },
    { c: 'kubectl get pods -n payments' },
    { o: 'NAME                          READY   STATUS    AGE\npayments-api-6d8f7c9b4-x2k9p   1/1     Running   2d' },
    { ev: { ty: 'kube.request', who: ME, detail: 'get pods in payments · allowed' } },
    { c: 'kubectl exec -it payments-api-6d8f7c9b4-x2k9p -n payments -- sh' },
    { ev: { ty: 'session.start', who: ME, detail: 'exec in payments-api · recorded' } },
    { c: 'exit', prompt: '/app #' },
    { ev: { ty: 'session.end', who: ME, detail: 'exec ended · 18s' } },
    { o: 'Impersonation means the cluster sees you, not a shared admin.', cls: 'dim' },
  ],
  redis: [
    { c: 'limen redis connect cache-staging' },
    { o: '✔ Listening for cache-staging as read.\n› Run: redis-cli -h 127.0.0.1 -p 56950\n  No password needed. Each connection is its own audited session. Press Ctrl-C to stop.', cls: 'ok' },
    { ev: { ty: 'session.start', who: ME, detail: 'cache-staging as read' } },
    { c: 'redis-cli -h 127.0.0.1 -p 56950 GET app:config:region' },
    { ev: { ty: 'redis.command', who: ME, detail: 'GET app:config:region · allowed' } },
    { c: 'redis-cli -h 127.0.0.1 -p 56950 GET billing:secret' },
    { o: 'NOPERM Limen: key 1 of 1 is outside the keys this role allows', cls: 'warn' },
    { ev: { ty: 'redis.command', who: ME, detail: 'GET billing:secret · refused by policy' } },
    { ev: { ty: 'session.end', who: ME, detail: 'cache-staging · values are never kept' } },
  ],
  req: [
    { c: 'limen request orders-prod --for 30m --reason "INC-123: orders table is locked" --wait' },
    { o: '⠋ Waiting for an approver (Ctrl-C to stop waiting; the request stays open)', cls: 'dim' },
    { ev: { ty: 'access.request', who: 'alice@example.com', detail: 'orders-prod · 30m · INC-123' } },
    { ev: { ty: 'access.approve', who: 'priya@example.com', detail: '“ok for 30 minutes” · request for alice · 30m' } },
    { o: '✔ Approved.\n✔ You have prod-db-readonly on orders-prod until 2026-11-16T14:32:00Z.', cls: 'ok' },
    { c: 'limen db connect orders-prod' },
    { o: 'Limen is ready for orders-prod as limen_read. In another terminal:\n  psql "host=127.0.0.1 port=54322 user=limen_read dbname=orders sslmode=disable"\nNo password is needed. Press Ctrl-C to stop.' },
    { ev: { ty: 'session.start', who: 'alice@example.com', detail: 'orders-prod as limen_read, under the grant' } },
    { o: '… 30 minutes later. The grant lapses by itself.', cls: 'dim' },
    { ev: { ty: 'session.end', who: 'alice@example.com', detail: 'grant expired · session ended' } },
  ],
};

{
  const term = $('#term')!;
  const blocksEl = $('#blocks')!;
  const status = $('#chain-status')!;
  const statusText = $('#chain-text')!;
  const msg = $('#ledger-msg')!;
  const tamperBtn = $<HTMLButtonElement>('#tamper')!;
  const restoreBtn = $<HTMLButtonElement>('#restore')!;
  const tabs = document.querySelectorAll<HTMLButtonElement>('[data-scn]');

  let events: Ev[] = [];
  let stored: string[] = []; // hashes written when each event happened
  let run = 0;
  let current = 'agent';
  let editing = false;
  let tampered = -1;
  let finished = false;
  const GENESIS = '0'.repeat(64);

  const esc = (s: string) => s.replace(/[&<>]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' })[c]!);
  const chain = (evs: Ev[]) => {
    const out: string[] = [];
    evs.forEach((e, i) => out.push(sha256(`${out[i - 1] ?? GENESIS}|${e.ty}|${e.who}|${e.detail}`)));
    return out;
  };

  function paintLedger(added = false) {
    const live = events.map((e, i) => (i === tampered ? { ...e, who: 'svc-cleanup@example.com' } : e));
    const now = chain(live);
    let firstBad = -1;
    blocksEl.innerHTML = '';
    live.forEach((e, i) => {
      const bad = now[i] !== stored[i];
      if (bad && firstBad < 0) firstBad = i;
      const li = document.createElement('li');
      li.className = `blk${added && i === live.length - 1 ? ' fresh' : ''}${bad ? ' broken' : ''}${i === tampered ? ' tampered' : ''}${editing ? ' edit' : ''}`;
      li.dataset.i = String(i);
      if (editing) {
        li.tabIndex = 0;
        li.setAttribute('role', 'button');
        li.setAttribute('aria-label', `Rewrite event ${i + 1}, ${e.ty}`);
      }
      li.innerHTML =
        `<span class="n">#${String(i + 1).padStart(2, '0')}</span>` +
        `<span class="ty">${esc(e.ty)}</span>` +
        `<span class="h">${bad ? now[i].slice(0, 8) : stored[i].slice(0, 8)}<small>${bad ? '≠ ' + stored[i].slice(0, 8) : '← ' + (i ? stored[i - 1].slice(0, 6) : '000000')}</small></span>` +
        `<span class="who" title="${esc(e.detail)}">${esc(e.who)} · ${esc(e.detail)}</span>`;
      blocksEl.append(li);
    });
    if (tampered >= 0) blocksEl.children[tampered]?.scrollIntoView({ block: 'nearest' });
    else blocksEl.scrollTop = blocksEl.scrollHeight;
    const broken = firstBad >= 0;
    status.classList.toggle('bad', broken);
    status.classList.toggle('ok', !broken);
    statusText.textContent = broken ? `chain broken at #${String(firstBad + 1).padStart(2, '0')}` : events.length ? 'chain intact' : 'waiting';
    tamperBtn.disabled = !events.length || tampered >= 0;
    tamperBtn.classList.toggle('ready', finished && tampered < 0 && !editing);
    restoreBtn.disabled = tampered < 0 && !editing;
    const n = String(firstBad + 1).padStart(2, '0');
    if (editing) msg.innerHTML = 'Pick any event to rewrite it.';
    else if (broken) {
      msg.innerHTML = `<b>Event #${n} was rewritten.</b> It now blames <code>${esc(live[firstBad].who)}</code>. Its hash changed, so every hash after it stopped matching. A verifier finds exactly this.`;
    } else if (finished) msg.textContent = 'Every hash matches. Now try to rewrite history.';
    else msg.textContent = '';
  }

  function emit(e: Ev) {
    events.push(e);
    stored = chain(events);
    paintLedger(true);
  }

  const pre = (prompt: string) => `<span class="p">${esc(prompt)}</span> `;

  async function play(name: string) {
    const token = ++run;
    current = name;
    events = [];
    stored = [];
    tampered = -1;
    editing = false;
    finished = false;
    term.innerHTML = '';
    paintLedger();
    tabs.forEach((t) => t.setAttribute('aria-selected', String(t.dataset.scn === name)));
    const caret = document.createElement('span');
    caret.className = 'caret';
    term.append(caret);
    for (const step of scenarios[name]) {
      if (token !== run) return;
      if ('c' in step) {
        const line = document.createElement('span');
        line.innerHTML = pre(step.prompt ?? '$');
        const text = document.createElement('span');
        text.className = 'cmd';
        line.append(text, '\n');
        term.insertBefore(line, caret);
        for (const ch of step.c) {
          if (token !== run) return;
          text.textContent += ch;
          term.scrollTop = term.scrollHeight;
          await sleep(reduce ? 0 : 12 + Math.random() * 14);
        }
        await sleep(260);
      } else if ('o' in step) {
        const s = document.createElement('span');
        if (step.cls) s.className = step.cls;
        s.textContent = `${step.o}\n`;
        term.insertBefore(s, caret);
        await sleep(300);
      } else {
        emit(step.ev);
        await sleep(380);
      }
      term.scrollTop = term.scrollHeight;
    }
    caret.remove();
    finished = true;
    paintLedger();
  }

  tabs.forEach((t) => t.addEventListener('click', () => play(t.dataset.scn!)));
  $('#replay')?.addEventListener('click', () => play(current));

  tamperBtn.addEventListener('click', () => {
    editing = true;
    paintLedger();
    blocksEl.querySelector<HTMLElement>('.blk')?.focus();
  });
  const rewrite = (li: HTMLElement | null) => {
    if (!editing || !li) return;
    tampered = Number(li.dataset.i);
    editing = false;
    paintLedger();
    restoreBtn.focus();
  };
  blocksEl.addEventListener('click', (e) => rewrite((e.target as HTMLElement).closest<HTMLElement>('.blk')));
  blocksEl.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      rewrite((e.target as HTMLElement).closest<HTMLElement>('.blk'));
    }
  });
  restoreBtn.addEventListener('click', () => {
    tampered = -1;
    editing = false;
    paintLedger();
  });

  // Start when the demo scrolls into view, so the first thing a visitor sees is it typing.
  const theater = $('#theater');
  let started = false;
  const start = () => {
    if (!started) {
      started = true;
      play('agent');
    }
  };
  if (theater && 'IntersectionObserver' in window) {
    new IntersectionObserver((es, o) => {
      if (es.some((e) => e.isIntersecting)) {
        start();
        o.disconnect();
      }
    }, { threshold: 0.3 }).observe(theater);
  } else start();
}


// CONSOLE TABS: one page of the console at a time.
// On a phone the picture scrolls sideways; start past the sidebar, on the page itself.
// Each panel has one picture. Its address is set for the current theme only when the panel is shown,
// so a visitor downloads one screenshot, not all thirty.
const showPic = (fig: HTMLElement | null | undefined, now = false) => {
  const img = fig?.querySelector<HTMLImageElement>('img.shot-pic');
  const want = img?.dataset[document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'];
  if (!img || !want || img.getAttribute('src') === want) return;
  if (now) img.loading = 'eager'; // the visitor asked for this one: do not wait for the lazy-load heuristics
  img.src = want;
};
const focusShot = (box: HTMLElement | null) => {
  if (!box || !matchMedia('(max-width: 560px)').matches) return;
  box.querySelectorAll<HTMLElement>('.shot-img').forEach((el) => (el.scrollLeft = el.scrollWidth * 0.17));
};
{
  const box = $('.shotbox');
  const tabs = [...(box?.querySelectorAll<HTMLButtonElement>('[role="tab"][data-pg]') ?? [])];
  // Without script the tabs would do nothing, so they start hidden and the first picture is the <noscript> one.
  const list = box?.querySelector<HTMLElement>('[role="tablist"]');
  if (list) list.hidden = false;
  const select = (b: HTMLButtonElement, focus = false) => {
    tabs.forEach((t) => {
      t.setAttribute('aria-selected', String(t === b));
      t.tabIndex = t === b ? 0 : -1;
    });
    box?.querySelectorAll<HTMLElement>('figure[data-panel]').forEach((f) => (f.hidden = f.dataset.panel !== b.dataset.pg));
    showPic(box?.querySelector<HTMLElement>('figure[data-panel]:not([hidden])'), true);
    if (focus) b.focus();
    b.scrollIntoView({ inline: 'nearest', block: 'nearest' });
    focusShot(box);
  };
  box?.addEventListener('click', (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('[role="tab"][data-pg]');
    if (b) select(b);
  });
  // Arrow keys, Home and End move between tabs, as a tab list does; only the selected tab is a tab stop.
  list?.addEventListener('keydown', (e) => {
    const at = tabs.indexOf(document.activeElement as HTMLButtonElement);
    if (at < 0) return;
    const to = { ArrowRight: (at + 1) % tabs.length, ArrowLeft: (at + tabs.length - 1) % tabs.length, Home: 0, End: tabs.length - 1 }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    select(tabs[to], true);
  });
  // The picture scrolls sideways only on a phone, so only there is it a focusable, named region.
  const phone = matchMedia('(max-width: 560px)');
  const scrollable = () =>
    box?.querySelectorAll<HTMLElement>('.shot-img').forEach((el) => {
      if (phone.matches) {
        el.tabIndex = 0;
        el.setAttribute('role', 'region');
        el.setAttribute('aria-label', el.dataset.name ?? 'Console screenshot');
      } else {
        el.removeAttribute('tabindex');
        el.removeAttribute('role');
        el.removeAttribute('aria-label');
      }
    });
  scrollable();
  phone.addEventListener('change', scrollable);
  showPic(box?.querySelector<HTMLElement>('figure[data-panel]:not([hidden])'));
  new MutationObserver(() => showPic(box?.querySelector<HTMLElement>('figure[data-panel]:not([hidden])'))).observe(document.documentElement, { attributes: true, attributeFilter: ['data-theme'] });
  focusShot(box);
}

// PROTOCOL FILTER: show all tiles, only fully tested ones, or only those with an unverified cloud path.
{
  const bar = $('.pfilter');
  const tiles = [...document.querySelectorAll<HTMLElement>('.proto[data-status]')];
  const groups = [...document.querySelectorAll<HTMLElement>('.pgroup')];
  const count = $('#pcount');
  const apply = (f: string) => {
    let shown = 0;
    tiles.forEach((t) => {
      const on = f === 'all' || t.dataset.status === f;
      t.hidden = !on;
      if (on) shown++;
    });
    groups.forEach((g) => (g.hidden = !g.querySelector('.proto:not([hidden])')));
    if (count) count.textContent = f === 'all' ? '' : `${shown} of ${tiles.length}`;
    bar?.querySelectorAll('button').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.f === f)));
  };
  bar?.addEventListener('click', (e) => {
    const b = (e.target as HTMLElement).closest<HTMLButtonElement>('button[data-f]');
    if (b) apply(b.dataset.f!);
  });
}
