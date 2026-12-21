#!/usr/bin/env python3
"""Load test: many kinds of SSH session for a long time, on three control planes,
proxies and workers, while they are stopped and killed one at a time.

    mise run load-test                    # 45 minutes
    mise run load-test -- --minutes 10    # shorter

It builds this checkout and starts the scale stack first (demos/demo-phase5.sh
--up), and leaves the stack up. Only the standard library is used.

Traffic:
  steady   one line a second for five minutes, then a new session
  stalled  endless output that nobody reads, for two minutes
  bulk     20 MiB of output, read to the end and counted
  short    open, run one command, close: the check that new users get in

Every --chaos seconds one replica is stopped or killed and started again. New
sessions go to the proxies that are up, as a load balancer would send them.
Exits 1 if a short session or a bulk transfer failed for a reason the chaos
doesn't explain, or if the audit backlog doesn't drain at the end.

Output is recorded, so this uses disk: about 10 GB an hour with the defaults.
It stops early (exit 3) after --max-disk-gb, or with less than --min-free-gb left.
"""
import argparse, collections, json, os, random, re, shutil, subprocess as sp, sys, threading, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE = f"{ROOT}/deploy/compose/.state/scale"
LIMEN = os.environ.get("LIMEN_BIN", f"{ROOT}/target/release/limen")
PROXIES = {"proxy-0": 23443, "proxy-1": 23453, "proxy-2": 23463}
METRICS = [23081, 23082, 23083, 23444, 23454, 23464]
BULK = 20 * 1024 * 1024

a = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
a.add_argument("--minutes", type=float, default=45)
a.add_argument("--steady", type=int, default=40)
a.add_argument("--stalled", type=int, default=10)
a.add_argument("--bulk", type=int, default=4)
a.add_argument("--short", type=int, default=6)
a.add_argument("--chaos", type=int, default=45, help="seconds between disruptions, 0 for none")
a.add_argument("--max-disk-gb", type=float, default=15, help="stop after using this much of the host's disk")
a.add_argument("--min-free-gb", type=float, default=30, help="stop with less than this free")
a.add_argument("--out", default=f"{STATE}/load-test.jsonl", help="samples and failures, one JSON object a line")
args = a.parse_args()

if sp.run([f"{ROOT}/demos/demo-phase5.sh", "--up"]).returncode != 0:
    sys.exit("the scale stack did not start")

T0 = time.time()
END = T0 + args.minutes * 60
stop = threading.Event()
lock = threading.Lock()
down, chaos_log, count, failures, latency = set(), [], collections.Counter(), [], []
children, aborted = set(), []
out = open(args.out, "w")


def log(kind, **fields):
    with lock:
        out.write(json.dumps({"t": round(time.time() - T0, 1), "kind": kind, **fields}) + "\n")
        out.flush()


def container(name):
    return f"limen-{name}-scale"


def pick():
    with lock:
        up = [p for p in PROXIES if p not in down]
    return random.choice(up or list(PROXIES))


def env(proxy):
    return dict(os.environ, LIMEN_HOME=f"{STATE}/load-{proxy}", LIMEN_SERVER=f"localhost:{PROXIES[proxy]}",
                LIMEN_DEV_CA=f"{STATE}/internal-ca.pem", LIMEN_DEX_URL="http://localhost:25556")


def open_ssh(proxy, command, stdout=sp.PIPE):
    p = sp.Popen([LIMEN, "ssh", "ubuntu@web-staging-1", "--", command], env=env(proxy), stdin=sp.DEVNULL,
                 stdout=stdout, stderr=sp.PIPE)
    with lock:
        children.difference_update([c for c in children if c.poll() is not None])
        children.add(p)
    return p


def free_gb():
    return shutil.disk_usage(ROOT).free / 1e9


def disk_guard():
    start = free_gb()
    while not stop.wait(2):
        free = free_gb()
        if start - free > args.max_disk_gb or free < args.min_free_gb:
            aborted.append(f"{start - free:.1f} GB used, {free:.1f} GB free")
            log("disk-limit", why=aborted[0])
            stop.set()


def disrupted(proxy, since):
    """Disruptions that overlap a session which started at `since`."""
    with lock:
        return [c for c in chaos_log if c["end"] is None or c["end"] + 15 > since]


def finish(kind, proxy, since, ok, why):
    near = [c["what"] for c in disrupted(proxy, since)]
    with lock:
        count[f"{kind} {'ok' if ok else 'failed'}"] += 1
        if not ok:
            failures.append((kind, bool(near)))
    if not ok:
        log("failure", session=kind, proxy=proxy, began=round(since - T0, 1), near=near, why=why.strip()[-300:])


def short():
    while not stop.is_set():
        proxy, since = pick(), time.time()
        p = open_ssh(proxy, "echo load-ok")
        try:
            o, e = p.communicate(timeout=40)
            ok, why = p.returncode == 0 and b"load-ok" in o, e.decode(errors="replace")
        except sp.TimeoutExpired:
            p.kill(); p.communicate()
            ok, why = False, "timed out after 40 s"
        if stop.is_set() and not ok:
            return  # killed by the end of the run
        if ok:
            with lock:
                latency.append((time.time() - T0, time.time() - since))
        finish("short", proxy, since, ok, why)
        stop.wait(random.uniform(0.2, 1.5))


def steady():
    while not stop.is_set():
        proxy, since = pick(), time.time()
        p = open_ssh(proxy, "for i in $(seq 300); do echo $i; sleep 1; done")
        lines = 0
        for _ in p.stdout:
            lines += 1
            if stop.is_set():
                p.kill()
                break
        e = p.stderr.read().decode(errors="replace"); p.wait()
        if not stop.is_set():
            finish("steady", proxy, since, lines == 300, f"{lines} lines; {e}")
            stop.wait(1 if lines else 5)


def stalled():
    while not stop.is_set():
        proxy = pick()
        p = open_ssh(proxy, "yes")
        stop.wait(120)
        p.kill(); p.communicate()
        with lock:
            count["stalled"] += 1


def bulk():
    while not stop.is_set():
        proxy, since, n = pick(), time.time(), 0
        p = open_ssh(proxy, f"yes | head -c {BULK}")
        while chunk := p.stdout.read(1 << 16):
            n += len(chunk)
            if stop.is_set():
                p.kill()
                break
        e = p.stderr.read().decode(errors="replace"); p.wait()
        if not stop.is_set():
            finish("bulk", proxy, since, n == BULK, f"{n} of {BULK} bytes; {e}")
            stop.wait(30)


def docker(*cmd):
    return sp.run(["docker", *cmd], capture_output=True, text=True)


def chaos():
    # control-plane-1 has a durable spool, so it alone may be SIGKILLed
    # without a bounded loss of audit events (ADR-0020).
    steps = [("proxy-0", "stop"), ("control-plane-1", "kill"), ("worker-0", "stop"), ("proxy-1", "kill"),
             ("control-plane-0", "stop"), ("worker-1", "kill"), ("proxy-2", "stop"), ("control-plane-2", "stop")]
    i = 0
    while not stop.wait(args.chaos):
        if time.time() > END - 60:
            return
        name, how = steps[i % len(steps)]
        i += 1
        event = {"what": f"{how} {name}", "end": None}
        with lock:
            chaos_log.append(event); down.add(name)
        log("chaos", what=event["what"])
        docker(how, *(["-t", "45"] if how == "stop" else []), container(name))
        docker("start", container(name))
        time.sleep(8)
        with lock:
            down.discard(name); event["end"] = time.time()


def metric(name):
    total = 0.0
    for port in METRICS:
        text = sp.run(["curl", "-s", "-m", "3", f"localhost:{port}/metrics"], capture_output=True, text=True).stdout
        total += sum(float(l.split()[-1]) for l in text.splitlines() if l.startswith(name))
    return total


def memory():
    r = docker("stats", "--no-stream", "--format", "{{.Name}} {{.MemUsage}}")
    units = {"KiB": 1 / 1024, "MiB": 1, "GiB": 1024}
    return {m[1].removesuffix("-scale").removeprefix("limen-"): round(float(m[2]) * units[m[3]], 1)
            for m in re.finditer(r"^(\S+-scale) ([\d.]+)([KMG]iB)", r.stdout, re.M)}


def sample():
    while not stop.is_set():
        log("sample", mem=memory(), pending=metric("limen_audit_spool_pending"), free_gb=round(free_gb(), 1),
            open=len([c for c in list(children) if c.poll() is None]), counts=dict(count))
        stop.wait(10)


def login():
    done = []
    for proxy in PROXIES:
        for _ in range(5):
            r = sp.run(["bash", "-c", f'source {ROOT}/deploy/compose/scripts/dev-users.sh; '
                        f'{ROOT}/deploy/compose/scripts/dev-login.sh "$ADMIN"'], env=env(proxy), capture_output=True)
            if r.returncode == 0:
                break
            time.sleep(10)
        done.append(r.returncode == 0)
    return all(done)


def relogin():
    while not stop.wait(180):
        if not login():
            log("relogin-failed")


if not login():
    sys.exit("could not sign in to the scale stack")
print(f"running for {args.minutes:g} minutes; details go to {args.out}", flush=True)
threads = [threading.Thread(target=t, daemon=True) for t, n in
           ((steady, args.steady), (stalled, args.stalled), (bulk, args.bulk), (short, args.short),
            (sample, 1), (disk_guard, 1), (relogin, 1), (chaos, 1 if args.chaos else 0)) for _ in range(n)]
for t in threads:
    t.start(); time.sleep(0.15)
try:
    while time.time() < END and not stop.is_set():
        time.sleep(1)
except KeyboardInterrupt:
    print("stopping")
finally:
    stop.set()
    for c in list(children):
        c.kill()
for t in threads:
    t.join(timeout=60)

drained = None
for i in range(90):
    if (left := metric("limen_audit_spool_pending")) == 0:
        drained = i
        break
    time.sleep(1)
ms = sorted(l for _, l in latency)
unexplained = [k for k, near in failures if not near and k in ("short", "bulk")]
print("sessions:", dict(sorted(count.items())))
if ms:
    print(f"new session: p50 {ms[len(ms)//2]:.2f}s p99 {ms[int(len(ms)*.99)]:.2f}s max {ms[-1]:.2f}s")
print("disruptions:", len(chaos_log), "| failed short or bulk outside one:", len(unexplained))
print("audit backlog:", f"drained in {drained} s" if drained is not None else f"NOT drained, {left:.0f} left")
print("The scale stack is still up. To remove it and its data: docker compose -p limen-scale down -v")
if aborted:
    print("stopped early, disk limit:", aborted[0])
    sys.exit(3)
sys.exit(1 if unexplained or drained is None else 0)
