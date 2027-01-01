# SPDX-License-Identifier: GPL-3.0-or-later
#!/usr/bin/env python3
"""Home internet monitor.

Two sources for this Mac, never added together:
  agent  nettop  exact bytes per program
  net    Zeek    bytes per connection, with the website name
and one for other devices whose traffic passes through this Mac:
  dev    Zeek    bytes per connection, with the website name (never the program)
Serves the dashboard on http://127.0.0.1:8377 (this Mac only).
"""
import collections, csv, ctypes, datetime as dt, hashlib, io, ipaddress, json, os, re, signal
import socket, sqlite3, subprocess, sys, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

import guard, i18n, names
from explain import category, explain, manual
from devices import Devices, KINDS, NAT_PORTS, guess

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("MONITOR_DATA", os.path.join(os.path.dirname(HERE), "data"))
PORT = int(os.environ.get("MONITOR_PORT", "8377"))
ZEEK = next((p for p in ("/opt/homebrew/bin/zeek", "/usr/local/bin/zeek") if os.path.exists(p)), None)
TCPDUMP = "/usr/sbin/tcpdump"
BLOCK_FILE = os.path.join(DATA, "blocked.txt")
HELPER = os.environ.get("MONITOR_HELPER", "/Library/PrivilegedHelperTools/local.home-internet-monitor.block")
HELPER_ANSWER = os.environ.get("MONITOR_ANSWER", "/var/run/home-internet-monitor.status")
AWAKE_FILE = os.path.join(DATA, "awake.txt")
AWAKE_HELPER = os.environ.get("MONITOR_AWAKE_HELPER", "/Library/PrivilegedHelperTools/local.home-internet-monitor.awake")
AWAKE_ANSWER = os.environ.get("MONITOR_AWAKE", "/var/run/home-internet-monitor.awake")
DEVICES_ANSWER = os.environ.get("MONITOR_DEVICES", "/var/run/home-internet-monitor.devices")
GB = 1_000_000_000
DEFAULTS = {"cap_gb": 150, "reset_day": 1, "app_alert_gb": 2, "provider": None, "home": None, "boost": None,
            "rules": [], "skip": {}, "held": [], "held_sites": {}, "saver": {"on": False, "programs": None, "pct": 0, "hotspot": False, "spare": [], "mute": ""},
            "alerts": {"new": True, "odd": True, "week": True}, "menubar": True, "awake": False, "lang": "auto", "look": {}}
# Appearance: every choice the page offers. The first is the default.
LOOK = {"theme": "auto light dark", "accent": "ocean green violet rose graphite custom", "header": "deep plain", "size": "m s l xl", "density": "normal compact roomy",
        "corners": "soft square round", "font": "system rounded serif", "contrast": "normal high", "motion": "auto off", "digits": "latn arab",
        "unit": "bits bytes", "clock": "auto 12 24", "start": "overview control map devices activity"}
LOCAL_PORTS = {"5353", "5355", "137", "138", "1900", "67", "68"}  # discovery chatter, stays at home


def log(*a):
    print(time.strftime("%F %T"), *a, flush=True)


def is_local(ip):
    try:
        a = ipaddress.ip_address(ip.split("%")[0])
        return a.is_multicast or not a.is_global
    except ValueError:
        return False


# ---------------------------------------------------------------- storage

class Store:
    def __init__(self, path):
        self.lock = threading.RLock()
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.executescript("""
            PRAGMA journal_mode=WAL;
            CREATE TABLE IF NOT EXISTS usage(minute INT, source TEXT, app TEXT, proc TEXT, name TEXT,
                inb INT, outb INT, PRIMARY KEY(minute, source, app, proc, name)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS daily(day TEXT, source TEXT, app TEXT, inb INT, outb INT,
                PRIMARY KEY(day, source, app)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS flow(uid TEXT PRIMARY KEY, start INT, last INT, app TEXT, proc TEXT,
                name TEXT, src TEXT, ip TEXT, port INT, proto TEXT, inb INT, outb INT);
            CREATE INDEX IF NOT EXISTS flow_last ON flow(last);
            CREATE TABLE IF NOT EXISTS tick(minute INT PRIMARY KEY, net INT, line_ms REAL, router_ms REAL);
            CREATE TABLE IF NOT EXISTS alert(key TEXT PRIMARY KEY, time INT, text TEXT);
            CREATE TABLE IF NOT EXISTS stopped(id INTEGER PRIMARY KEY, time REAL, name TEXT, app TEXT, proc TEXT,
                pid INT, started INT, how TEXT);
            CREATE TABLE IF NOT EXISTS blocked(id INTEGER PRIMARY KEY, time REAL, until REAL, label TEXT, kind TEXT,
                ips TEXT, ended REAL);
            CREATE TABLE IF NOT EXISTS device(id TEXT PRIMARY KEY, ip TEXT, host TEXT, name TEXT, first INT, last INT);
            CREATE TABLE IF NOT EXISTS seen(app TEXT, name TEXT, first INT, PRIMARY KEY(app, name)) WITHOUT ROWID;
            CREATE TABLE IF NOT EXISTS setting(key TEXT PRIMARY KEY, value TEXT);""")
        if "kind" not in [r[1] for r in self.db.execute("PRAGMA table_info(device)")]:
            self.db.execute("ALTER TABLE device ADD COLUMN kind TEXT DEFAULT ''")

    def q(self, sql, args=()):
        with self.lock:
            return self.db.execute(sql, args).fetchall()

    def add(self, source, app, proc, name, i, o, now=None):
        if i <= 0 and o <= 0:
            return
        now = now or time.time()
        with self.lock:
            self.db.execute("""INSERT INTO usage VALUES(?,?,?,?,?,?,?) ON CONFLICT DO UPDATE
                SET inb=inb+excluded.inb, outb=outb+excluded.outb""",
                (int(now // 60), source, app, proc, name, i, o))
            self.db.execute("""INSERT INTO daily VALUES(?,?,?,?,?) ON CONFLICT DO UPDATE
                SET inb=inb+excluded.inb, outb=outb+excluded.outb""",
                (time.strftime("%Y-%m-%d", time.localtime(now)), source, app, i, o))

    def commit(self):
        with self.lock:
            self.db.commit()

    def prune(self):
        m = int(time.time() // 60)
        with self.lock:
            # Website history about a month (one full cycle), program minutes 90 days, daily totals for good.
            self.db.execute("DELETE FROM usage WHERE source!='agent' AND minute<?", (m - 32 * 1440,))
            self.db.execute("DELETE FROM usage WHERE minute<?", (m - 90 * 1440,))
            self.db.execute("DELETE FROM flow WHERE last<?", ((m - 32 * 1440) * 60,))
            self.db.execute("DELETE FROM tick WHERE minute<?", (m - 90 * 1440,))
            self.db.execute("DELETE FROM blocked WHERE ended<?", ((m - 32 * 1440) * 60,))
            self.db.execute("DELETE FROM stopped WHERE time<?", ((m - 90 * 1440) * 60,))
            self.db.commit()

    def settings(self):
        return {**json.loads(json.dumps(DEFAULTS)), **{k: json.loads(v) for k, v in self.q("SELECT key,value FROM setting")}}

    def set(self, key, value):
        with self.lock:
            self.db.execute("INSERT OR REPLACE INTO setting VALUES(?,?)", (key, json.dumps(value)))
            self.db.commit()


# ---------------------------------------------------------------- which app is this process?

try:
    _responsible = ctypes.CDLL(None).responsibility_get_pid_responsible_for_pid
    _responsible.argtypes, _responsible.restype = [ctypes.c_int], ctypes.c_int
except AttributeError:  # private macOS call; without it Safari's helper shows under its own name
    _responsible = lambda pid: pid


def _ps(pid, field):
    return subprocess.run(["/bin/ps", "-ww", "-p", str(pid), "-o", field + "="],
                          capture_output=True, text=True).stdout.strip()


def classify(path, short, owner_path="", args=""):
    """(app, process) from an executable path. `short` is nettop's cut-off name."""
    base = os.path.basename(path) or short
    bundle = re.search(r"/([^/]+)\.app/", path)
    interp = re.match(r"(python|node|ruby|java)[\d.]*$", base.lower())
    if interp:
        # Only the script's file name: arguments can contain passwords.
        m = re.search(r"([^/\s]+\.(?:py|[cm]?js|ts|rb|jar))(?=\s|$)", args)  # folders may contain spaces
        script = m[1] if m else next((os.path.basename(a) for a in args.split()[1:] if not a.startswith("-")), "")
        return interp[1], (base + " " + script).strip()
    if bundle:
        return bundle[1], base
    owner = re.search(r"/([^/]+)\.app/", owner_path)
    if path.startswith(("/System/", "/Library/Apple/", "/usr/libexec/", "/usr/sbin/", "/sbin/")):
        return (owner[1], base) if owner else ("macos/" + base, base)
    if re.fullmatch(r"[\d.]+", base):  # tools stored as .../<tool>/versions/1.2.3
        base = next((p for p in reversed(path.split("/")[:-1]) if p != "versions"), base)
    return base, base + (" (started by %s)" % names.app(owner[1])[0] if owner else "")


def identify(short, pid):
    path = _ps(pid, "comm")
    if not path and short.lower().startswith("python"):
        return "python", short
    owner = _responsible(pid)
    return classify(path, short, _ps(owner, "comm") if owner > 0 and owner != pid else "",
                    _ps(pid, "args") if re.search(r"(python|node|ruby|java)[\d.]*$", path.lower()) else "")


# ---------------------------------------------------------------- stopping programs, and checking they stopped

INTERPRETER = re.compile(r"(python|node|ruby|java)[\d.]*$", re.I)
SYSTEM_PATHS = ("/System/Library/", "/Library/Apple/", "/usr/libexec/", "/usr/sbin/", "/sbin/")
QUIT_APP = """ObjC.import("AppKit"); function run(a) {
  const p = $.NSRunningApplication.runningApplicationWithProcessIdentifier(parseInt(a[0]));
  return p.isNil() ? "false" : String(p.terminate) }"""


def process_table():
    """Every running process. pid and start time together identify one; a pid alone gets reused."""
    def ps(*fields):
        return subprocess.run(["/bin/ps", "-axww", *[x for f in fields for x in ("-o", f + "=")]], capture_output=True,
                              text=True, errors="replace", env={"LC_ALL": "C"}).stdout.splitlines()
    args = {}
    for l in ps("pid", "args"):
        pid, _, rest = l.strip().partition(" ")
        args[int(pid)] = rest
    rows = {}
    for l in ps("pid", "ppid", "uid", "stat", "lstart", "tty", "comm"):
        f = l.split(None, 10)
        if len(f) < 11 or f[3].startswith("Z"):  # Z: already ended
            continue
        rows[int(f[0])] = {"pid": int(f[0]), "ppid": int(f[1]), "uid": int(f[2]), "path": f[10], "tty": f[9] != "??", "paused": f[3].startswith("T"),
                           "started": int(time.mktime(time.strptime(" ".join(f[4:9]), "%a %b %d %H:%M:%S %Y")))}
    for pid, r in rows.items():
        owner = _responsible(pid)
        owner_path = rows[owner]["path"] if owner != pid and owner in rows else ""
        r["app"], r["proc"] = classify(r["path"], os.path.basename(r["path"]), owner_path,
                                       args.get(pid, "") if INTERPRETER.search(r["path"]) else "")
        r["name"] = names.app(r["app"])[0]
        r["args"] = args.get(pid, "")  # never sent to the page
        # The app itself rather than one of its helpers.
        r["main"] = bool(re.search(r"/[^/]+\.app/Contents/MacOS/[^/]+$", r["path"])) and r["path"].count(".app/") == 1 \
            and not INTERPRETER.search(r["path"])  # Python is packaged as an app, but each script is separate
        r["extra"] = ".appex/" in r["path"]  # widgets and extensions: macOS runs them apart from the app
        r["why_not"] = why_not(r, rows)
    return rows


def why_not(r, rows):
    """Reason this process must not be stopped, or ''."""
    me = os.getpid()
    if r["pid"] == me or r["ppid"] == me:
        return "This is the monitor itself"
    if r["uid"] != os.getuid():
        return "Belongs to macOS or another user"
    if r["app"].startswith("macos/") or r["app"].lower() in names.SERVICES or r["path"].startswith(SYSTEM_PATHS) and not r["path"].endswith("com.apple.WebKit.Networking"):
        return "Part of macOS, which would restart it"
    return ""


def running(name=None):
    rows = process_table()
    if name is None:
        return sorted({r["name"] for r in rows.values() if not r["why_not"]}, key=str.lower)
    more = explain(rows, [p for p, r in rows.items() if r["name"] == name], deep=True)
    return [{**{k: r[k] for k in ("pid", "started", "proc", "main", "extra", "why_not")}, **more[r["pid"]]} for r in
            sorted(rows.values(), key=lambda r: (not r["main"], r["proc"], r["pid"])) if r["name"] == name]


def kind_of(raw, path=""):
    if raw == "?": return ""
    if raw.startswith("macos/") or raw.lower() in names.SERVICES: return "macos"
    if INTERPRETER.search(raw): return "tool"
    return "app" if ".app/" in path or os.path.isdir("/Applications/%s.app" % raw) else "tool"


def programs(store, q):
    """Every program with its use in the period, whether it runs now, and what is behind it."""
    rows = {r["name"]: {**r, "kind": "", "running": 0, "can_stop": 0, "behind": []} for r in summary(store, {**q, "device": "mac"})["apps"]}
    for (raw,) in store.q("SELECT DISTINCT app FROM daily WHERE source!='dev'"):
        if names.app(raw)[0] in rows:
            r = rows[names.app(raw)[0]]; r["kind"] = r["kind"] or kind_of(raw)
    procs = process_table()
    more = explain(procs, [p for p, r in procs.items() if not r["why_not"] and (r["main"] or not ".app/" in r["path"] or INTERPRETER.search(r["path"]))])
    for pid, p in procs.items():
        r = rows.get(p["name"])
        if not r:
            if p["why_not"]:
                continue  # a system service that used no data: nothing to show or do
            what = names.app(p["app"])[1]
            r = rows[p["name"]] = {"name": p["name"], "what": what, "in": 0, "out": 0, "kind": "", "running": 0, "can_stop": 0, "behind": []}
        r["kind"] = kind_of(p["app"], p["path"]) if not r["running"] else r["kind"]
        if not r["what"] and not p["why_not"]:
            r["what"] = category(p["path"]) if ".app/" in p["path"] else manual(os.path.basename(p["path"]))
        r["running"] += 1; r["can_stop"] += not p["why_not"]
        if pid in more and not p["main"]:
            r["behind"].append({**more[pid], "pid": pid, "started": p["started"]})
    return [{k: r[k] for k in ("name", "what", "kind", "in", "out", "running", "can_stop", "behind")} for r in rows.values()]


def stop_processes(store, name, wanted, force, wait=6):
    """Stop the given [(pid, started)] of a program, then look again to see what really happened."""
    rows = process_table()
    todo = []
    for pid, started in wanted:
        r = rows.get(pid)
        if not r or r["started"] != started:
            continue  # ended since the list was shown
        if r["name"] != name or r["why_not"]:
            raise ValueError(r["why_not"] or "That process is not part of " + name)
        todo.append(r)
    if not todo:
        raise ValueError("Nothing selected is still running")
    for r in todo:
        signal_process(r["pid"], signal.SIGCONT)  # a paused program cannot close itself
    asked = set()
    for r in sorted(todo, key=lambda r: not r["main"]):
        if force:
            signal_process(r["pid"], signal.SIGKILL)
        elif r["main"] and subprocess.run(["/usr/bin/osascript", "-l", "JavaScript", "-e", QUIT_APP, str(r["pid"])],
                                          capture_output=True, text=True).stdout.strip() == "true":
            asked.add(r["app"])  # like Cmd-Q: the app may ask to save, and closes its own helpers
        elif r["main"] or r["app"] not in asked:
            signal_process(r["pid"], signal.SIGTERM)
    now = time.time()
    with store.lock:
        for r in todo:
            store.db.execute("INSERT INTO stopped(time,name,app,proc,pid,started,how) VALUES(?,?,?,?,?,?,?)",
                             (now, name, r["app"], r["proc"], r["pid"], r["started"], "force quit" if force else "quit"))
        store.db.commit()
    until = time.time() + wait
    while time.time() < until and any(still_there(r["pid"], r["started"]) for r in todo):
        time.sleep(.5)
    return verify(store, now)


def signal_process(pid, s):
    try:
        os.kill(pid, s)
    except ProcessLookupError:
        pass


def still_there(pid, started, rows=None):
    if rows is not None:
        return pid in rows and rows[pid]["started"] == started
    out = subprocess.run(["/bin/ps", "-p", str(pid), "-o", "stat=,lstart="], capture_output=True, text=True,
                         env={"LC_ALL": "C"}).stdout.split(None, 1)
    return bool(out) and not out[0].startswith("Z") and \
        int(time.mktime(time.strptime(" ".join(out[1].split()), "%a %b %d %H:%M:%S %Y"))) == started


def verify(store, since=0):
    """Current state of everything stopped from the dashboard, newest first."""
    rows = process_table()
    groups = {}
    for t, name, app, proc, pid, started, how in store.q(
            "SELECT time,name,app,proc,pid,started,how FROM stopped WHERE time>=? ORDER BY time DESC LIMIT 300", (since,)):
        groups.setdefault((t, name, how), []).append((app, proc, pid, started))
    out = []
    for (t, name, how), procs in list(groups.items())[:20]:
        alive = [p for p in procs if still_there(p[2], p[3], rows)]
        kinds = {(a, p) for a, p, _, _ in procs}
        # Start times are whole seconds, so compare with the whole second of the stop.
        back = [r for r in rows.values() if (r["app"], r["proc"]) in kinds and r["started"] >= int(t)
                and (r["pid"], r["started"]) not in {(p[2], p[3]) for p in procs}]
        used = sum(store.q("SELECT COALESCE(SUM(inb+outb),0) FROM usage WHERE source='agent' AND minute>? AND app=? AND proc=?",
                           (int(t // 60), a, p))[0][0] for a, p in kinds)
        out.append({"time": t, "name": name, "how": how, "asked": len(procs),
                    # one script of many is not the whole program
                    "label": name if name in {p for _, p in kinds} else name + ": " + ", ".join(sorted(p for _, p in kinds)[:3]),
                    "stopped": len(procs) - len(alive),
                    "state": "running" if alive else "back" if back else "stopped",
                    "alive": [{"pid": p[2], "proc": p[1]} for p in alive],
                    "back": [{"pid": r["pid"], "proc": r["proc"], "started": r["started"]} for r in back], "used": used})
    return {"checked": time.time(), "items": out}


# ---------------------------------------------------------------- programs: nettop

def split_addr(addr, v6):
    host, _, port = addr.rpartition("." if v6 else ":")
    return host.split("%")[0], port


def parse_conn(text):
    """'tcp4 a:1<->b:2' -> (proto, local port, remote ip, remote port)"""
    kind, _, rest = text.partition(" ")
    here, _, there = rest.partition("<->")
    v6 = kind.endswith("6")
    ip, port = split_addr(there, v6)
    try:
        ip = str(ipaddress.ip_address(ip))
    except ValueError:
        pass
    return ("tcp" if kind.startswith("tcp") else "udp", split_addr(here, v6)[1], ip, port)


def conn_is_local(c):
    return c[1] in LOCAL_PORTS or c[3] in LOCAL_PORTS or (c[2] != "*" and is_local(c[2]))


def sub(cur, old):
    """Growth of a cumulative counter; a smaller value means it restarted."""
    return tuple(c - o if c >= o else c for c, o in zip(cur, old))


class Programs:
    def __init__(self):
        self.prev = None

    def update(self, sample):
        """sample {proc: [(in,out), {conn:(in,out)}]} -> {proc: (in,out)} of new internet bytes"""
        prev, self.prev, out = self.prev, sample, {}
        if prev is None:
            return out  # counters started before us: first sample is only the baseline
        for proc, (total, conns) in sample.items():
            old_total, old_conns = prev.get(proc, ((0, 0), {}))
            grown = sub(total, old_total)
            if grown == (0, 0):
                continue
            home = [0, 0]; seen = [0, 0]
            for c, v in conns.items():
                d = sub(v, old_conns.get(c, (0, 0)))
                for k in (0, 1):
                    seen[k] += d[k]
                    if conn_is_local(c):
                        home[k] += d[k]
            # A closing connection's last bytes appear only in the total.
            gone = [c for c in old_conns if c not in conns]
            if gone and all(map(conn_is_local, gone)):
                for k in (0, 1):
                    home[k] += max(0, grown[k] - seen[k])
            net = tuple(max(0, grown[k] - home[k]) for k in (0, 1))
            if any(net):
                out[proc] = net
        return out


def read_samples(lines):
    sample, proc = None, None
    for line in lines:
        line = line.rstrip("\n")
        if line.startswith(",bytes_in"):
            if sample is not None:
                yield sample
            sample, proc = {}, None
            continue
        parts = line.rsplit(",", 3)
        if sample is None or len(parts) != 4:
            continue
        v = (int(parts[1] or 0), int(parts[2] or 0))
        if re.match(r"(tcp|udp|quic)[46] ", parts[0]) and "<->" in parts[0]:
            if proc:
                c, conns = parse_conn(parts[0]), sample[proc][1]
                o = conns.get(c, (0, 0))
                conns[c] = (o[0] + v[0], o[1] + v[1])
        else:
            proc = parts[0]
            sample[proc] = [v, {}]


# ---------------------------------------------------------------- the monitor

class Monitor:
    def __init__(self, store):
        self.store = store
        self.who = {}            # "name.pid" -> (app, process)
        self.owner = {}          # connection -> (app, process, last seen)
        self.flows = {}          # uid -> cumulative bytes already counted
        self.pending = collections.deque()
        self.live = collections.deque(maxlen=120)
        self.net_ok = False
        self.net_error = "Starting"
        self.net_since = 0
        self.health = (0, 0)
        self.agent_at = 0
        self.mine = set()
        self.children = []
        self.iface = "en0"
        self.capture, self.notes, self.line_at = None, "", 0
        self.open = {}           # connection open right now -> "name.pid"
        self.heard = {}          # connection -> (bytes received, when that last grew)
        self.block_lock = threading.RLock()
        self.devices = Devices(store, DEVICES_ANSWER)
        self.recent = collections.deque()  # (time, device, website, in, out) of the last two minutes, for the live view
        self.today = (0, None)
        self.boost, self.boost_spare, self.boost_lock = None, set(), threading.RLock()
        self.guard = guard.Guard(self)

    def spawn(self, cmd, **kw):
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, text=True, errors="replace", **kw)
        self.children.append(p)
        return p

    def run_programs(self):
        while True:
            p = self.spawn(["/usr/bin/nettop", "-L", "0", "-s", "1", "-n", "-x", "-t", "wifi", "-t", "wired",
                            "-J", "bytes_in,bytes_out"], stderr=subprocess.DEVNULL,
                           stdin=subprocess.PIPE)  # kept open: nettop spins at full CPU on a closed input
            calc = Programs()
            try:
                for sample in read_samples(p.stdout):
                    self.on_sample(sample, calc.update(sample))
            except Exception as e:
                log("program reader:", repr(e))
            p.kill(); p.wait(); self.children.remove(p)
            log("nettop stopped, restarting")
            time.sleep(5)

    def on_sample(self, sample, grown):
        now = time.time()
        self.agent_at = now
        for key in [k for k in self.who if k not in sample]:
            del self.who[key]
        now_open, heard = {}, {}
        for key, (_, conns) in sample.items():
            for c, v in conns.items():
                if c[2] != "*":
                    now_open[c] = key
                    old = self.heard.get(c)
                    heard[c] = old if old and old[0] == v[0] else (v[0], now)
            if key not in self.who:
                short, _, pid = key.rpartition(".")
                self.who[key] = identify(short, int(pid))
            for c in conns:
                if c[2] != "*":
                    self.owner[c] = self.who[key] + (now,)
        self.open, self.heard = now_open, heard
        rates = collections.Counter()
        ti = to = 0
        for key, (i, o) in grown.items():
            app, proc = self.who[key]
            self.store.add("agent", app, proc, "", i, o, now)
            rates[app] += i + o
            ti += i; to += o
        self.live.append((now, ti, to, rates))

    def capture_iface(self):
        """The physical port. With a VPN the default route is utun*, so keep the last real one."""
        r = subprocess.run(["/sbin/route", "-n", "get", "default"], capture_output=True, text=True).stdout
        m = re.search(r"interface: (en\d+)", r)
        return m[1] if m else self.iface

    def run_network(self):
        while True:
            self.iface = self.capture_iface()
            if not ZEEK:
                self.net_error = "Zeek is not installed"
            elif not any(os.access("/dev/bpf%d" % n, os.R_OK | os.W_OK) for n in range(4)):
                self.net_error = "Waiting for the admin step"
            else:
                work = os.path.join(DATA, "zeek"); os.makedirs(work, exist_ok=True)
                notes = os.path.join(work, "capture.txt")
                with open(os.path.join(work, "errors.txt"), "w") as err, open(notes, "w") as note:
                    # Zeek reading the port itself falls far behind on macOS, so tcpdump reads and Zeek analyses.
                    cap = subprocess.Popen([TCPDUMP, "-i", self.iface, "-n", "-p", "-U", "-B", "8192", "-s", "0", "-w", "-"],
                                           stdout=subprocess.PIPE, stderr=note)
                    self.children.append(cap); self.capture, self.notes = cap, notes
                    p = self.spawn([ZEEK, "-r", "-", os.path.join(HERE, "capture.zeek")], cwd=work, stderr=err, stdin=cap.stdout)
                    cap.stdout.close()
                    self.line_at = time.time()
                    self.flows.clear()
                    for line in p.stdout:
                        try:
                            self.on_line(json.loads(line))
                        except (ValueError, KeyError) as e:
                            log("capture line skipped:", repr(e))
                    cap.terminate(); cap.wait(); p.wait()
                    self.children.remove(p); self.children.remove(cap)
                self.net_ok = False
                tail = [l for f in ("capture.txt", "errors.txt") for l in open(os.path.join(work, f)).read().splitlines()
                        if l.strip() and not re.search(r"listening on|^\d+ packets|^tcpdump: \d+ packets", l)][-1:]
                self.net_error = "Capture stopped: " + (tail[0] if tail else "no reason given")
                log(self.net_error)
            time.sleep(10)

    def on_line(self, d):
        self.line_at = time.time()
        if d["kind"] == "health":
            if not self.net_ok:
                self.net_ok, self.net_error, self.net_since = True, "", time.time()
        else:
            # Wait a moment so nettop can tell us which program owns it.
            self.pending.append((time.time() + 3, d))

    def on_flow(self, d, now):
        a_mine, dev, routed = d["a"] in self.mine, None, self.devices.state["on"]
        if not a_mine and d["b"] not in self.mine:
            if not routed or is_local(d["a"]) == is_local(d["b"]):
                return
            a_mine = is_local(d["a"])  # here "mine" means the home end
            dev = self.devices.id_of(d["a"] if a_mine else d["b"], self.iface)
            if not dev:
                return
        here, hp, there, tp, o, i = ((d["a"], d["ap"], d["b"], d["bp"], d["ab"], d["bb"]) if a_mine else
                                     (d["b"], d["bp"], d["a"], d["ap"], d["bb"], d["ab"]))
        if is_local(there):
            return
        if routed and not dev and hp in NAT_PORTS and (d["proto"], str(hp), there, str(tp)) not in self.owner:
            return  # the same traffic again, on its way out for another device
        old = self.flows.pop(d["uid"], (0, 0))
        if not d["done"]:
            self.flows[d["uid"]] = (i, o)
        di, do = sub((i, o), old)
        app, proc = ("dev:" + dev, "") if dev else self.owner.get((d["proto"], str(hp), there, str(tp)), ("?", "", 0))[:2]
        name = d["name"][:253].lower()
        if name:
            self.follow(names.site(name), there)
        self.store.add("dev" if dev else "net", dev or app, proc, name, di, do, now)
        if di or do:
            self.recent.append((now, dev or "mac", names.site(name), di, do, app))
        with self.store.lock:
            self.store.db.execute("""INSERT INTO flow VALUES(?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(uid) DO UPDATE SET
                last=excluded.last, inb=excluded.inb, outb=excluded.outb, name=excluded.name, src=excluded.src,
                app=CASE excluded.app WHEN '?' THEN app ELSE excluded.app END,
                proc=CASE excluded.app WHEN '?' THEN proc ELSE excluded.proc END""",
                (d["uid"], int(now), int(now), app, proc, name, d["src"], there, tp, d["proto"], i, o))

    # ---- disconnecting websites. The list goes to a small root helper that feeds the macOS firewall.

    def active_blocks(self):
        return [dict(zip(("id", "time", "until", "label", "kind", "ips"), r[:5] + (json.loads(r[5]),))) for r in
                self.store.q("SELECT id,time,until,label,kind,ips FROM blocked WHERE ended IS NULL ORDER BY time DESC")]

    def write_blocks(self):
        with self.block_lock:
            self.store.commit()
            ips = sorted({ip for b in self.active_blocks() for ip in b["ips"]})
            # Date line: launchd reacts to the change, and the helper's answer can be tied to this version.
            with open(BLOCK_FILE + ".new", "w") as f:
                f.write("# %f\n" % time.time() + "".join(ip + "\n" for ip in ips))
            os.replace(BLOCK_FILE + ".new", BLOCK_FILE)

    def follow(self, site, ip):
        """A blocked website turned up at another address."""
        with self.block_lock:
            for b in self.active_blocks():
                if b["kind"] == "site" and b["label"] == site and ip not in b["ips"] and ip not in self.boost_spare and len(b["ips"]) < 500:
                    self.store.q("UPDATE blocked SET ips=? WHERE id=?", (json.dumps(b["ips"] + [ip]), b["id"]))
                    self.write_blocks()

    def end_old_blocks(self, now):
        with self.block_lock:
            if self.store.q("SELECT 1 FROM blocked WHERE ended IS NULL AND until<=?", (now,)):
                self.store.q("UPDATE blocked SET ended=? WHERE ended IS NULL AND until<=?", (now, now))
                self.write_blocks()

    def my_addresses(self):
        out = subprocess.run(["/sbin/ifconfig"], capture_output=True, text=True).stdout
        return {str(ipaddress.ip_address(a)) for a in re.findall(r"inet6? ([0-9a-fA-F:.]+)", out)}

    def run_housekeeping(self):
        last_minute = 0
        while True:
            try:
                now = time.time()
                if int(now // 15) != int((now - 1) // 15) or not self.mine:
                    was, self.mine = self.mine, self.my_addresses()
                    if was != self.mine and os.path.exists(HELPER):
                        self.write_blocks()  # the helper's rules name this Mac's address
                while self.pending and self.pending[0][0] <= now:
                    self.on_flow(self.pending.popleft()[1], now)
                self.end_old_blocks(now)
                if self.boost and now >= self.boost["until"]:
                    boost_end(self)
                while self.recent and self.recent[0][0] < now - 130:
                    self.recent.popleft()
                if int(now // 60) != last_minute:
                    last_minute = int(now // 60)
                    self.each_minute(last_minute, now)
                if int(now) % 5 == 0:
                    self.store.commit()
            except Exception as e:
                log("housekeeping:", repr(e))
            time.sleep(1)

    def each_minute(self, minute, now):
        for c in [c for c, v in self.owner.items() if v[2] < now - 900]:
            del self.owner[c]
        if now - self.agent_at < 30:
            self.store.q("INSERT OR IGNORE INTO tick VALUES(?,?,NULL,NULL)", (minute, int(self.net_ok)))
        threading.Thread(target=self.measure_line, args=(minute,), daemon=True).start()
        self.devices.check_recording()
        if self.devices.state["why"] and minute % 2 == 0:
            self.write_blocks()  # ask the helper to try again, for example once the home network is back
        if minute % 2 == 0 or not self.devices.state["scanned"]:
            threading.Thread(target=self.devices.scan, args=(self.capture_iface(),), daemon=True).start()
        if self.capture and self.capture.poll() is None:
            if self.capture_iface() != self.iface or now - self.line_at > 180:
                self.capture.terminate()  # new network port, or stuck: start again
            else:
                with open(self.notes) as f:
                    found = re.findall(r"(\d+) packets received by filter, (\d+) packets dropped", f.read())
                if found:
                    self.health = tuple(map(int, found[-1]))
                self.capture.send_signal(signal.SIGINFO)  # it writes its counters to the notes file
        check_alerts(self.store)
        if minute % 1440 == 0:
            self.store.prune()

    def measure_line(self, minute):
        r = subprocess.run(["/sbin/route", "-n", "get", "default"], capture_output=True, text=True).stdout
        gw = re.search(r"gateway: ([\d.]+)", r)

        def ping(host):
            out = subprocess.run(["/sbin/ping", "-n", "-c", "1", "-t", "3", host], capture_output=True, text=True).stdout
            m = re.search(r"time=([\d.]+)", out)
            return float(m[1]) if m else None
        line, router = ping("1.1.1.1"), ping(gw[1]) if gw else None
        self.store.q("UPDATE tick SET line_ms=?, router_ms=? WHERE minute=?", (line, router, minute))


# ---------------------------------------------------------------- disconnecting a website

def target(store, q):
    """(label, kind, addresses) for ?site= or ?ip="""
    if q.get("ip"):
        ip = str(ipaddress.ip_address(q["ip"]))  # raises ValueError on anything else
        if is_local(ip):
            raise ValueError("That address is inside your home network")
        return ip, "ip", [ip]
    label = q.get("site") or ""
    if label == "Unknown website":
        raise ValueError("These connections have no website name. Disconnect them one at a time under Connections")
    week = time.time() - 7 * 86400
    ips = [ip for ip, name in store.q("SELECT ip, name FROM flow WHERE last>? AND name!='' GROUP BY ip, name ORDER BY MAX(last) DESC",
                                      (week,)) if names.site(name) == label]
    ips = list(dict.fromkeys(ips))[:300]
    if not ips:
        raise ValueError("No address is known for " + label)
    return label, "site", ips


def live_connections(mon, ips, since=0):
    """Open TCP connections, and UDP ones that still receive data."""
    ips, now = set(ips), time.time()
    return [(c, key) for c, key in list(mon.open.items()) if c[2] in ips and
            (c[0] == "tcp" or mon.heard.get(c, (0, 0))[1] > max(now - 30, since + 4))]


def site_info(mon, q):
    store = mon.store
    label, kind, ips = target(store, q)
    marks = ",".join("?" * len(ips))
    known = device_names(store)
    title = lambda a: known.get(a[4:], a[4:]) if a.startswith("dev:") else names.app(a)[0]
    progs, others, hosts = {}, collections.Counter(), collections.Counter()
    for app, proc, name, b in store.q("SELECT app,proc,name,SUM(inb+outb) FROM flow WHERE ip IN (%s) AND last>? GROUP BY 1,2,3"
                                      % marks, (*ips, time.time() - 7 * 86400)):
        if name and kind == "site" and names.site(name) != label:
            others[names.site(name)] += b
            continue
        if name:
            hosts[name] += b
        if app != "?":
            p = progs.setdefault((title(app), proc), {"name": title(app), "proc": proc, "bytes": 0, "open": 0})
            p["bytes"] += b
    live = live_connections(mon, ips)
    for _, key in live:
        app, proc = mon.who.get(key, ("?", ""))
        p = progs.setdefault((title(app), proc), {"name": title(app), "proc": proc, "bytes": 0, "open": 0})
        p["open"] += 1
    return {"label": label, "kind": kind, "addresses": len(ips), "open": len(live), "hosts": [h for h, _ in hosts.most_common(12)],
            "programs": sorted(progs.values(), key=lambda p: (-p["open"], -p["bytes"])),
            "shared": [n for n, _ in others.most_common(6)], "helper": os.path.exists(HELPER)}


def helper_state():
    """'' when the firewall holds the current list, otherwise the reason."""
    if not os.path.exists(HELPER):
        return "The firewall helper is not installed. Run the admin step again"
    try:
        want = hashlib.md5(open(BLOCK_FILE, "rb").read()).hexdigest()
        got = open(HELPER_ANSWER).read().split(None, 1)
    except OSError:
        return "The firewall has not answered yet"
    if not got or got[0] != want:
        return "The firewall has not applied the latest list yet"
    return "" if got[1:] == ["ok\n"] else (got[1].strip() if len(got) > 1 else "The firewall gave no result")


def blocks(mon):
    problem, out, store = helper_state(), [], mon.store
    for b in mon.active_blocks():
        live = live_connections(mon, b["ips"], b["time"])
        used = None
        if b["kind"] == "site":
            used = sum(r[1] for r in store.q("SELECT name,SUM(inb+outb) FROM usage WHERE source='net' AND minute>? GROUP BY name",
                                             (int(b["time"] // 60),)) if names.site(r[0]) == b["label"])
        out.append({"id": b["id"], "label": b["label"], "time": b["time"], "until": b["until"], "addresses": len(b["ips"]),
                    "open": len(live), "used": used, "problem": problem,
                    "state": "failed" if problem else "open" if live else "off"})
    return {"checked": time.time(), "items": out, "ended": [dict(zip(("label", "time", "ended"), r)) for r in store.q(
        "SELECT label,time,ended FROM blocked WHERE ended IS NOT NULL ORDER BY ended DESC LIMIT 5")]}


def current_addresses(store, label, timeout=3):
    """Look up a website's names now: it often has addresses this Mac has not used yet."""
    hosts = [n for n, in store.q("SELECT name FROM flow WHERE last>? AND name!='' GROUP BY name ORDER BY MAX(last) DESC",
                                 (time.time() - 7 * 86400,)) if names.site(n) == label][:20]
    found = set()

    def look(host):
        try:
            found.update(r[4][0] for r in socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM))
        except (OSError, UnicodeError):
            pass
    jobs = [threading.Thread(target=look, args=(h,), daemon=True) for h in hosts]
    for j in jobs: j.start()
    end = time.time() + timeout
    for j in jobs: j.join(max(0, end - time.time()))
    return [ip for ip in sorted(set(found)) if not is_local(ip)]


def disconnect(mon, d, wait=12):
    if not os.path.exists(HELPER):
        raise ValueError("The firewall helper is not installed. Run the admin step again")
    label, kind, ips = target(mon.store, d)
    seconds = int(d.get("seconds", 60))
    if not 0 <= seconds <= 30 * 86400:
        raise ValueError("Unknown duration")
    if kind == "site":
        ips = list(dict.fromkeys(ips + current_addresses(mon.store, label)))
    now = time.time()
    with mon.block_lock:
        mon.store.q("UPDATE blocked SET ended=? WHERE ended IS NULL AND label=?", (now, label))  # replaces an earlier one
        mon.store.q("INSERT INTO blocked(time,until,label,kind,ips) VALUES(?,?,?,?,?)",
                    (now, now + seconds if seconds else None, label, kind, json.dumps(ips)))
        mon.write_blocks()
    while time.time() < now + wait and (helper_state() or live_connections(mon, ips, now)):
        time.sleep(.5)
    return blocks(mon)


def reconnect(mon, block_id, wait=12):
    now = time.time()
    for n, i in mon.store.settings()["held_sites"].items():
        if i == int(block_id): mon.guard.allow("website", n)  # otherwise the rule would block it again at once
    with mon.block_lock:
        mon.store.q("UPDATE blocked SET ended=? WHERE id=? AND ended IS NULL", (now, int(block_id)))
        mon.write_blocks()
    while time.time() < now + wait and helper_state():
        time.sleep(.5)
    return blocks(mon)


# ---------------------------------------------------------------- boost: everything else waits while one thing gets the line

VPN = re.compile(r"vpn|nordlayer|wireguard|tailscale|globalprotect|forti|warp|anyconnect|mullvad|little snitch", re.I)


def viewer(port):
    """Program that shows the dashboard: freezing it would leave no way to end the boost."""
    for pid in subprocess.run(["/usr/sbin/lsof", "-nP", "-iTCP@127.0.0.1:%d" % port, "-t"], capture_output=True, text=True).stdout.split():
        if int(pid) != os.getpid():
            return identify("", int(pid))[0]
    return ""


def family(rows, pid):
    """(the process and everything it started, everything it was started by)"""
    down, more = {pid}, True
    while more:
        more = {p for p, r in rows.items() if r["ppid"] in down} - down; down |= more
    up, p = set(), rows.get(pid, {}).get("ppid", 0)
    while p > 1 and p in rows and p not in up:
        up.add(p); p = rows[p]["ppid"]
    return down, up


def boost_scope(mon, d, rows, seen_in):
    """What stays: (label, kept pids, {name: reason} that must not be touched, names of the kept programs)"""
    site, name, pid, keep, why = d.get("site"), d.get("name"), d.get("pid"), set(), {}
    if site:
        if site == "Unknown website": raise ValueError("This is a mix of websites without a name. Choose a program instead")
        info = site_info(mon, {"site": site})["programs"]
        using = {p["name"] for p in info if p["open"]} or {p["name"] for p in info[:1]}
        keep = {p for p, r in rows.items() if r["name"] in using}
        why.update({n: "It is using " + site for n in using}); label = site
    elif pid:
        pid = int(pid)
        if pid not in rows or rows[pid]["name"] != name: raise ValueError("That process is not running any more")
        keep = family(rows, pid)[0]; label = explain(rows, [pid])[pid]["title"]
    else:
        keep = {p for p, r in rows.items() if r["name"] == name}; label = name
        why[name] = "You are boosting it"
        if not keep: raise ValueError("%s is not running" % name)
    kept = {rows[p]["name"] for p in keep}
    for u in {u for p in keep for u in family(rows, p)[1]} - keep:
        keep.add(u)  # what it was started by: always that process, and the whole program when it is an app
        if ".app/" in rows[u]["path"] and not INTERPRETER.search(rows[u]["path"]): why.setdefault(rows[u]["name"], label + " runs inside it")
    if seen_in: why.setdefault(names.app(seen_in)[0], "It shows this page")
    return label, keep, why, kept


def rate_of(mon, seconds=60):
    """Bytes a second per program and per (program, website), averaged over the last minute"""
    now, apps, sites = time.time(), collections.Counter(), collections.Counter()
    for s in list(mon.live):
        if s[0] > now - seconds:
            for a, b in s[3].items(): apps[names.app(a)[0]] += b / seconds
    for t, dev, site, i, o, app in list(mon.recent):
        if t > now - seconds and dev == "mac": sites[names.app(app)[0], site] += (i + o) / seconds
    return apps, sites


def boost_plan(mon, d, seen_in=""):
    rows, old = process_table(), mon.boost or {}
    label, keep, why, kept = boost_scope(mon, d, rows, seen_in)
    apps, sites = rate_of(mon)
    sofar, groups = today(mon)["apps"], {}
    for p, r in rows.items():
        if p in keep: continue
        g = groups.setdefault(r["name"], {"name": r["name"], "what": names.app(r["app"])[1], "count": 0, "terminal": False, "locked": 0, "pids": []})
        g["count"] += 1; g["pids"] += [] if r["why_not"] else [p]; g["terminal"] |= r["tty"]; g["locked"] += bool(r["why_not"])
    paused, out, fixed = {n for _, _, n in old.get("pids", ())}, [], []
    tips = guard.advise(mon, rows, {n: g["pids"] for n, g in groups.items() if n not in why and g["locked"] < g["count"]}, apps)
    for n, g in groups.items():
        now, used = apps[n], sofar.get(n, 0)
        if not (now > 0 or used or n in paused): continue
        reason = why.get(n) or ("Part of macOS" if g["locked"] == g["count"] else "")
        item = {"name": n, "what": g["what"], "now": now, "today": used, "count": g["count"], "why": reason}
        if reason:
            if now * 8 >= 5e3: fixed.append(item)
            continue
        item["note"] = "May carry your connection" if VPN.search(n) else "Runs in a Terminal window" if g["terminal"] else ""
        item["tip"] = tips.get(n, {"do": "", "why": ""})
        item["tick"] = n in paused or now * 8 >= 5e3 and not item["note"] and item["tip"]["do"] != "keep"
        out.append(item)
    mine = {s for (a, s), _ in sites.items() if a in kept and not d.get("site")} | {d.get("site"), "Unknown website"}
    ask = kept | ({names.app(seen_in)[0]} if seen_in else set())
    others = collections.Counter()
    for (a, s), b in sites.items():
        if a in ask and s not in mine: others[s] += b
    return {"label": label, "programs": sorted(out, key=lambda g: (-g["now"], -g["today"])), "fixed": sorted(fixed, key=lambda g: -g["now"]),
            "sites": [{"name": s, "now": b, "tick": b * 8 >= 1e5 and "used by many apps" not in s} for s, b in others.most_common(12)],
            "helper": os.path.exists(HELPER), "devices": bool(mon.devices.state["on"])}


def boost_start(mon, d, seen_in=""):
    how, seconds = d.get("how"), int(d.get("seconds", 1800))
    if how not in ("pause", "quit") or not 60 <= seconds <= 4 * 3600: raise ValueError("Unknown choice")
    with mon.boost_lock:
        rows = process_table()
        label, keep, why, kept = boost_scope(mon, d, rows, seen_in)
        wanted = [str(n) for n in d.get("programs", [])][:200]
        for n in wanted:
            if n in why: raise ValueError("%s has to keep running. %s" % (n, why[n]))
        todo = [(p, r["started"], r["name"]) for p, r in rows.items() if r["name"] in wanted and p not in keep and not r["why_not"]]
        boost_end(mon)
        now = time.time()
        b = {"label": label, "what": {k: d[k] for k in ("site", "name", "pid") if d.get(k)}, "time": now, "until": now + seconds, "how": how,
             "names": sorted({n for _, _, n in todo}), "pids": todo if how == "pause" else [], "quit": todo if how == "quit" else [], "blocks": [], "seen_in": seen_in}
        mon.boost = b; mon.store.set("boost", b)  # written down first: whatever happens next, it gets undone
        if how == "pause":
            for p, started, _ in todo: signal_process(p, signal.SIGSTOP)
        else:
            jobs = [threading.Thread(target=quietly, args=(stop_processes, mon.store, n, [(p, s) for p, s, x in todo if x == n], False)) for n in b["names"]]
            for j in jobs: j.start()
            for j in jobs: j.join()
        chosen = [str(s) for s in d.get("sites", [])][:12]
        if chosen and os.path.exists(HELPER):
            spare = set(target(mon.store, {"site": d["site"]})[2] + current_addresses(mon.store, d["site"])) if d.get("site") else set()
            with mon.block_lock:
                have = {x["label"] for x in mon.active_blocks()}
                for s in chosen:
                    try: ips = [ip for ip in target(mon.store, {"site": s})[2] if ip not in spare]
                    except ValueError: continue
                    if s in have or s == d.get("site") or not ips: continue
                    with mon.store.lock:
                        b["blocks"].append(mon.store.db.execute("INSERT INTO blocked(time,until,label,kind,ips) VALUES(?,?,?,'site',?)",
                                                                (now, b["until"], s, json.dumps(ips))).lastrowid)
                mon.boost_spare = spare
                mon.store.set("boost", b); mon.write_blocks()
        time.sleep(1)
        return boost_state(mon)


def quietly(f, *a):
    try: f(*a)
    except Exception as e: log("boost:", repr(e))


def boost_end(mon):
    with mon.boost_lock:
        b = mon.boost or mon.store.settings()["boost"]
        if not b: return
        rows = process_table()
        for p, started, _ in b["pids"]:
            if still_there(p, started, rows): signal_process(p, signal.SIGCONT)
        if b["blocks"]:
            with mon.block_lock:
                for i in b["blocks"]: mon.store.q("UPDATE blocked SET ended=? WHERE id=? AND ended IS NULL", (time.time(), i))
                mon.write_blocks()
        mon.boost, mon.boost_spare = None, set()
        mon.store.set("boost", None)


def boost_gone(mon):
    try: return not boost_scope(mon, mon.boost["what"], process_table(), mon.boost["seen_in"])[2]
    except ValueError: return True


def boost_state(mon):
    b = mon.boost
    if not b: return {"active": False}
    rows, apps = process_table(), rate_of(mon, 10)[0]
    now = {n: [0, 0] for n in b["names"]}
    for p, started, n in b["pids"] or b["quit"]:
        alive = still_there(p, started, rows)
        now[n][0] += (alive and rows[p]["paused"]) if b["how"] == "pause" else not alive
        now[n][1] += alive or b["how"] == "quit"
    try: why = boost_scope(mon, b["what"], rows, b["seen_in"])[2]
    except ValueError: why = {}  # it has closed in the meantime
    free = {r["name"] for r in rows.values() if not r["why_not"]} - set(why) - ({b["label"], b["what"].get("name")} if not b["what"].get("site") else set())
    sites = {x["id"]: x["label"] for x in mon.active_blocks()}
    return {"active": True, "label": b["label"], "what": b["what"], "time": b["time"], "until": b["until"], "how": b["how"],
            "programs": [{"name": n, "done": d, "of": of} for n, (d, of) in now.items()], "sites": [sites[i] for i in b["blocks"] if i in sites],
            "gone": not why, "others": [n for n, v in apps.most_common() if v * 8 >= 1e5 and n in free and now.get(n, (1, 1))[0] >= now.get(n, (1, 1))[1]][:4]}


# ---------------------------------------------------------------- data cap and alerts

def cycle(today, reset_day):
    """(first day, first day of the next cycle)"""
    start = today.replace(day=reset_day)
    if today.day < reset_day:
        start = (start.replace(day=1) - dt.timedelta(days=1)).replace(day=reset_day)
    return start, (start.replace(day=28) + dt.timedelta(days=4)).replace(day=reset_day)


def mac_total(store, first, last="9999"):
    """Bytes for this Mac. Each source can miss some, so use the larger one for each day."""
    return sum(r[0] for r in store.q("""SELECT MAX(b) FROM (SELECT day, source, SUM(inb+outb) b FROM daily
        WHERE day>=? AND day<=? AND source!='dev' GROUP BY day, source) GROUP BY day""", (str(first), str(last))))


def devices_total(store, first):
    return store.q("SELECT COALESCE(SUM(inb+outb),0) FROM daily WHERE source='dev' AND day>=?", (str(first),))[0][0]


def cap_status(store, now=None):
    now = now or dt.datetime.now()
    s = store.settings()
    start, end = cycle(now.date(), s["reset_day"])
    mac, devs = mac_total(store, start), devices_total(store, start)
    prov = s["provider"]
    if prov and prov["cycle"] != str(start):
        prov = None  # from an earlier month
    used = prov["bytes"] + max(0, mac + devs - prov["mac"]) if prov else mac + devs
    cap = int(s["cap_gb"] * GB)
    days = (end - start).days
    gone = (now - dt.datetime.combine(start, dt.time())).total_seconds() / 86400
    first = store.q("SELECT MIN(minute) FROM tick")[0][0]
    seen = gone
    if not prov and first:
        seen = min(gone, (now.timestamp() - first * 60) / 86400)
    res = {"cap": cap, "used": used, "mac": mac, "devices": devs, "start": str(start), "end": str(end), "left": max(0, cap - used),
           "provider": prov, "other": max(0, prov["bytes"] - prov["mac"]) if prov else None,
           "daily_plan": cap / days, "daily_left": max(0, cap - used) / max(days - gone, .04),
           "forecast": None, "runs_out": None}
    if seen >= 1:  # less than a day says nothing about the month
        rate = used / seen
        res["forecast"] = used + rate * (days - gone)
        if rate > 0 and used < cap:
            out = now + dt.timedelta(days=min((cap - used) / rate, 3650))
            if out.date() < end:
                res["runs_out"] = str(out.date())
    return res


def driver(store, first):
    """The program that used the most since `first`, to explain the forecast."""
    per = collections.Counter()
    for app, b in store.q("SELECT app, SUM(inb+outb) FROM daily WHERE day>=? AND source='agent' GROUP BY app", (first,)):
        per[names.app(app)[0]] += b
    return dict(zip(("name", "bytes"), per.most_common(1)[0])) if per else None


def check_alerts(store):
    c = cap_status(store)
    hits = []
    for pct in (95, 80, 50):
        if c["cap"] and c["used"] >= c["cap"] * pct / 100:
            hits.append(("cap%d-%s" % (pct, c["start"]), "%d%% of your %d GB is used. %.1f GB left until %s."
                         % (pct, c["cap"] / GB, c["left"] / GB, c["end"])))
            break  # only the highest one reached
    day, limit = str(dt.date.today()), store.settings()["app_alert_gb"] * GB
    per = collections.Counter()
    for app, b in store.q("SELECT app, SUM(inb+outb) FROM daily WHERE day=? AND source='agent' GROUP BY app", (day,)):
        per[names.app(app)[0]] += b
    hits += [("app-%s-%s" % (day, n), "%s has used more than %g GB today." % (n, limit / GB))
             for n, b in per.items() if limit and b >= limit]
    for key, text in hits:
        guard.notify(store, key, text)


# ---------------------------------------------------------------- answers for the page

def period(q):
    now = time.time()
    t = dt.datetime.now().replace(second=0, microsecond=0)
    mid = t.replace(hour=0, minute=0)
    if q.get("from"):
        a, b = float(q["from"]), float(q.get("to") or now)
    else:
        kind = q.get("range", "today")
        a, b = {"hour": now - 3600, "24h": now - 86400, "week": (mid - dt.timedelta(days=6)).timestamp(),
                "month": None}.get(kind, mid.timestamp()), now
    return a, b


def span(store, q):
    a, b = period(q)
    if a is None:
        start, _ = cycle(dt.date.today(), store.settings()["reset_day"])
        a = dt.datetime.combine(start, dt.time()).timestamp()
    return int(a // 60), int(b // 60)


def bar_size(a, b):
    """(minutes per bar, offset that lines bars up with local midnight)"""
    return (next((s for s in (1, 5, 15, 30, 60, 180, 360, 720, 1440) if (b - a) / s <= 96), 1440),
            time.localtime(b * 60).tm_gmtoff // 60)


def device_names(store):
    return Devices.names(type("S", (), {"store": store}))


LAPTOP = "InternalBattery" in subprocess.run(["/usr/bin/pmset", "-g", "batt"], capture_output=True, text=True).stdout


def devices_report(mon, q):
    """Every known device, with its data use in the period. None means its traffic does not pass through this Mac."""
    store = mon.store
    a, b = span(store, q)
    step, off = bar_size(a, b)
    first, last = (a + off) // step, (b + off) // step
    use = collections.defaultdict(lambda: [0, 0, [0] * (last - first + 1)])
    for bucket, src, app, i, o in store.q("""SELECT (minute+?)/?, source, CASE source WHEN 'dev' THEN app ELSE 'mac' END, SUM(inb), SUM(outb)
            FROM usage WHERE source!='net' AND minute BETWEEN ? AND ? GROUP BY 1,2,3""", (off, step, a, b)):
        u = use[app]; u[0] += i; u[1] += o; u[2][bucket - first] += i + o
    ever = {r[0] for r in store.q("SELECT DISTINCT app FROM daily WHERE source='dev'")}
    st, now = mon.devices.state, time.time()

    def row(i, name, **kw):
        u = use.get(i)
        return {"id": i, "name": name, "recorded": i == "mac" or i in ever, "in": u[0] if u else 0, "out": u[1] if u else 0,
                "bars": u[2] if u else [0] * (last - first + 1), **kw}
    rows = [row("mac", "This Mac", kind="laptop" if LAPTOP else "computer", ip=st["ip"], online=True, last=now, host="", custom="", router=False)]
    for i, ip, host, name, t0, t, kind in store.q("SELECT id,ip,host,name,first,last,kind FROM device ORDER BY first, id"):
        rows.append(row(i, name or host or "Device at " + ip, ip=ip, online=now - t < 600 and not st["away"], last=t, host=host, custom=name, chosen=kind or "",
                        kind=kind or ("router" if ip == st["router"] else guess(name, host)),
                        router=ip == st["router"], private=bool(int(i[:2], 16) & 2)))
    ticks = {r[0] for r in store.q("SELECT DISTINCT (minute+?)/? FROM tick WHERE minute BETWEEN ? AND ?", (off, step, a, b))}
    return {"from": a * 60, "to": b * 60, "step": step * 60, "times": [(n * step - off) * 60 for n in range(first, last + 1)],
            "data": [n in ticks or any(u[2][n - first] for u in use.values()) for n in range(first, last + 1)], "devices": rows,
            "state": {**st, "ipv6": any(":" in x and not is_local(x) for x in mon.mine)}}


def name_device(store, d):
    if d.get("home") is True:
        store.set("home", None); return
    name = re.sub(r"[\x00-\x1f\x7f]", "", str(d["name"])).strip()[:60]
    if not store.q("SELECT 1 FROM device WHERE id=?", (str(d["id"]),)):
        raise ValueError("That device is not known")
    kind = d.get("kind", "")
    if kind and kind not in KINDS:
        raise ValueError("Unknown type")
    store.q("UPDATE device SET name=?, kind=? WHERE id=?", (name, kind, str(d["id"]))); store.commit()


def summary(store, q):
    a, b = span(store, q)
    want_app, want_site = q.get("app"), q.get("site")
    apps, sites = {}, {}
    tot = {"agent": [0, 0], "net": [0, 0], "dev": [0, 0]}
    use_net = bool(want_site)
    step, off = bar_size(a, b)
    device, known = q.get("device") or "all", device_names(store)
    where = {"all": "", "mac": " AND source!='dev'"}.get(device, " AND source='dev' AND app=?")
    bars = collections.defaultdict(lambda: [0, 0])
    for bucket, src, app, proc, name, i, o in store.q(
            """SELECT (minute+?)/?, source, app, proc, name, SUM(inb), SUM(outb) FROM usage
               WHERE minute BETWEEN ? AND ?""" + where + " GROUP BY 1,2,3,4,5", (off, step, a, b) + ((device,) if "app=?" in where else ())):
        if src == "dev":
            s = names.site(name)
            if want_app or want_site and s != want_site:
                continue
            bars[bucket][0] += i; bars[bucket][1] += o
            tot["dev"][0] += i; tot["dev"][1] += o
            rows = [(sites.setdefault(s, {"name": s, "in": 0, "out": 0, "parts": {}}), name or "no name seen")]
            if want_site:
                rows.append((apps.setdefault("dev:" + app, {"name": known.get(app, app), "device": app, "what": "Device on your network", "in": 0, "out": 0, "parts": {}}), "all its traffic to this website"))
            for x, k in rows:
                x["in"] += i; x["out"] += o
                x["parts"][k] = x["parts"].get(k, 0) + i + o
            continue
        pretty, what = names.app(app)
        if want_app and pretty != want_app:
            continue
        if src == "net":
            s = names.site(name)
            if want_site and s != want_site:
                continue
            e = sites.setdefault(s, {"name": s, "in": 0, "out": 0, "parts": {}})
            part = name or "no name seen"
        else:
            e = None
        tot[src][0] += i; tot[src][1] += o
        if (src == "net") == use_net:
            bars[bucket][0] += i; bars[bucket][1] += o
            p = apps.setdefault(pretty, {"name": pretty, "what": what, "in": 0, "out": 0, "parts": {}})
            for x, k in ((p, proc or app),) + (((e, part),) if e else ()):
                x["in"] += i; x["out"] += o
                x["parts"][k] = x["parts"].get(k, 0) + i + o
        elif e:
            e["in"] += i; e["out"] += o
            e["parts"][part] = e["parts"].get(part, 0) + i + o
    ticks = {r[0]: r[1:] for r in store.q("""SELECT (minute+?)/?, COUNT(*), AVG(line_ms), AVG(router_ms),
        SUM(line_ms IS NULL AND router_ms IS NOT NULL), SUM(router_ms IS NULL) FROM tick
        WHERE minute BETWEEN ? AND ? GROUP BY 1""", (off, step, a, b))}
    line = []
    for n in range((a + off) // step, (b + off) // step + 1):
        t = ticks.get(n)
        line.append({"t": (n * step - off) * 60, "in": bars[n][0], "out": bars[n][1], "data": bool(t) or any(bars[n]),
                     "ms": t and t[1], "router_ms": t and t[2], "down": t[3] if t else 0, "wifi": t[4] if t else 0})

    def top(d):
        rows = sorted(d.values(), key=lambda r: -(r["in"] + r["out"]))
        for r in rows:
            r["parts"] = sorted(r["parts"].items(), key=lambda kv: -kv[1])[:12]
            r["browser"] = r["name"] in names.BROWSERS
            if want_app and r["browser"]:
                r["roles"] = {p: names.browser_process(p) for p, _ in r["parts"]}
        return rows
    return {"from": a * 60, "to": b * 60, "step": step * 60, "apps": top(apps), "sites": top(sites), "bars": line,
            "total": {k: tot["net" if use_net else "agent"][n] + tot["dev"][n] for n, k in enumerate(("in", "out"))},
            "net_total": sum(tot["net"]),
            "line_now": next(({"t": m * 60, "ms": x, "router_ms": y} for m, x, y in
                              store.q("SELECT minute,line_ms,router_ms FROM tick ORDER BY minute DESC LIMIT 1")), None)}


def trend(store, q, days=30):
    """Daily totals for one program or website. `recorded` tells a quiet day from a day without data."""
    first = dt.date.today() - dt.timedelta(days=days - 1)
    start = int(dt.datetime.combine(first, dt.time()).timestamp() // 60)
    got = collections.defaultdict(lambda: [0, 0])
    if q.get("site"):
        rows = [(d, i, o) for d, name, i, o in store.q("""SELECT date(minute*60,'unixepoch','localtime'), name, SUM(inb), SUM(outb)
            FROM usage WHERE source!='agent' AND minute>=? GROUP BY 1,2""", (start,)) if names.site(name) == q["site"]]
    elif q.get("device"):
        rows = store.q("SELECT day, inb, outb FROM daily WHERE source=? AND day>=?" + (" AND app=?" if q["device"] != "mac" else ""),
                       ("agent", str(first)) if q["device"] == "mac" else ("dev", str(first), q["device"]))
    else:
        rows = [(d, i, o) for d, app, i, o in store.q("SELECT day, app, inb, outb FROM daily WHERE source='agent' AND day>=?",
                                                       (str(first),)) if names.app(app)[0] == q.get("app")]
    for d, i, o in rows:
        got[d][0] += i; got[d][1] += o
    seen = {r[0] for r in store.q("SELECT DISTINCT date(minute*60,'unixepoch','localtime') FROM tick WHERE minute>=?" +
                                  (" AND net=1" if q.get("site") else ""), (start,))}
    seen |= set(got)
    return [{"day": d, "in": got[d][0], "out": got[d][1], "recorded": d in seen}
            for d in (str(first + dt.timedelta(days=n)) for n in range(days))]


def usage_map(store, q, procs=None, more=None):
    """Who is linked to whom in the period: starter > program > process > website, and device > website.
    Programs and processes are sized by program tracking, links to websites by website tracking."""
    a, b = span(store, q)
    nodes, links, known = {}, collections.Counter(), device_names(store)

    def node(i, type_, name, **kw):
        return nodes.setdefault(i, {"id": i, "type": type_, "name": name, "what": "", "in": 0, "out": 0, "seen": [0, 0], **kw})

    def program(raw, path=""):
        name, what = names.app(raw)
        n = node("p:" + name, "", name, running=0, can_stop=0)
        n["what"], n["type"] = n["what"] or what, n["type"] or kind_of(raw, path)
        return n

    def process(p, proc):
        base, _, by = proc.partition(" (started by ")
        x = node("x:%s/%s" % (p["name"], base), "process", base, parent=p["id"], pids=[])
        if p["name"] in names.BROWSERS and not x["what"]:
            x["label"], x["what"] = names.browser_process(base)
        if by and by[:-1] != p["name"]:
            started.add((by[:-1], x["id"]))
        return x

    # "Unknown" is not one website or one program: drawing it would join things that have nothing to do with each other.
    started, nobody, nowhere, left = set(), names.app("?")[0], names.site(""), {"program": 0, "website": 0}
    for src, app, proc, name, i, o in store.q("""SELECT source, app, proc, name, SUM(inb), SUM(outb) FROM usage
            WHERE minute BETWEEN ? AND ? GROUP BY 1,2,3,4""", (a, b)):
        if names.app(app)[0] == nobody:
            left["program"] += (i + o) * (src == "agent")
            if src == "net" and names.site(name) != nowhere:
                n = node("s:" + names.site(name), "website", names.site(name)); n["in"] += i; n["out"] += o
            continue
        if src == "dev":
            to = [node("d:" + app, "device", known.get(app, app), device=app)]
        else:
            p = program(app)
            to = [p, process(p, proc or app)]
        if src != "agent":
            s = names.site(name)
            if s == nowhere:
                left["website"] += i + o
            else:
                links[to[-1]["id"], "s:" + s] += i + o
                to.append(node("s:" + s, "website", s))
        for n in to:
            if src == "net" and n["type"] != "website":
                n["seen"][0] += i; n["seen"][1] += o
            else:
                n["in"] += i; n["out"] += o
    for n in nodes.values():  # seen on the network, but too brief for program tracking
        seen = n.pop("seen")
        if not n["in"] + n["out"]:
            n["in"], n["out"] = seen

    procs = process_table() if procs is None else procs
    mine = {pid: "x:%s/%s" % (r["name"], r["proc"].partition(" (started by ")[0]) for pid, r in procs.items()}
    more = explain(procs, [pid for pid, i in mine.items() if i in nodes and not procs[pid]["why_not"]]) if more is None else more
    for pid, r in procs.items():
        p, x, m = nodes.get("p:" + r["name"]), nodes.get(mine[pid]), more.get(pid, {})
        if p:
            p["running"] += 1; p["can_stop"] += not r["why_not"]
            p["type"] = kind_of(r["app"], r["path"]) if p["type"] != "app" else "app"
        if x:
            x["what"] = x["what"] or m.get("what", "")
            x["folder"], x["auto"], x["orphan"] = x.get("folder") or m.get("folder", ""), m.get("auto", False), x.get("orphan") or m.get("orphan", False)
            if not r["why_not"]:
                x["pids"].append(pid)
            if m.get("by") and m["by"] != r["name"]:
                started.add((m["by"], x["id"]))
    for by, x in started:
        if "p:" + by not in nodes:  # started something, but used no data itself
            r = next((r for r in procs.values() if r["name"] == by), None)
            nodes["p:" + by] = {"id": "p:" + by, "type": kind_of(r["app"], r["path"]) if r else "tool", "name": by, "what": "", "in": 0, "out": 0,
                                "running": sum(r["name"] == by for r in procs.values()), "can_stop": sum(r["name"] == by and not r["why_not"] for r in procs.values())}

    # A program with one process is drawn once.
    kids = collections.defaultdict(list)
    for n in nodes.values():
        if n["type"] == "process":
            kids[n["parent"]].append(n)
    same = {}
    for p, xs in kids.items():
        if len(xs) == 1:
            x = nodes.pop(xs[0]["id"]); same[x["id"]] = p
            nodes[p].update({k: x[k] for k in ("pids", "folder", "auto", "orphan", "label") if k in x}, proc=x["name"])
            nodes[p]["what"] = nodes[p]["what"] or x["what"]
    out = [{"from": n["parent"], "to": n["id"], "kind": "part", "bytes": n["in"] + n["out"]} for n in nodes.values() if n["type"] == "process"]
    out += [{"from": "p:" + by, "to": same.get(x, x), "kind": "started", "bytes": 0} for by, x in sorted(started)]
    out += [{"from": same.get(x, x), "to": s, "kind": "data", "bytes": v} for (x, s), v in links.items()]
    linked = {l["to"] for l in out}
    nodes = {i: n for i, n in nodes.items() if n["type"] != "website" or i in linked}
    return {"from": a * 60, "to": b * 60, "left": left, "nodes": sorted(nodes.values(), key=lambda n: -(n["in"] + n["out"])), "links": out}


def flows(store, q, limit=200):
    a, b = span(store, q)
    text, out = q.get("q", "").lower().strip(), []
    device, known = q.get("device") or "all", device_names(store)
    for r in store.q("SELECT start,last,app,proc,name,src,ip,port,proto,inb,outb FROM flow WHERE last>=? AND start<=? "
                     "ORDER BY inb+outb DESC", (a * 60, b * 60 + 59)):
        d = dict(zip(("start", "last", "app", "proc", "host", "src", "ip", "port", "proto", "in", "out"), r))
        dev = d["app"][4:] if d["app"].startswith("dev:") else None
        if device != "all" and device != (dev or "mac"):
            continue
        d["device"], d["program"], d["site"] = dev, known.get(dev, dev) if dev else names.app(d["app"])[0], names.site(d["host"])
        if q.get("app") and d["program"] != q["app"] or q.get("site") and d["site"] != q["site"]:
            continue
        if text and text not in " ".join((d["program"], d["proc"], d["site"], d["host"], d["ip"])).lower():
            continue
        out.append(d)
        if len(out) >= limit:
            break
    return out


def today(mon):
    """Totals since midnight for the live lists, worked out at most every 5 seconds."""
    if time.time() - mon.today[0] > 5:
        s, out = summary(mon.store, {"range": "today"}), {}
        out["apps"] = {r["name"]: r["in"] + r["out"] for r in s["apps"]}
        out["sites"] = {r["name"]: r["in"] + r["out"] for r in s["sites"]}
        out["devices"] = dict(mon.store.q("SELECT app, SUM(inb+outb) FROM daily WHERE source='dev' AND day=? GROUP BY app", (str(dt.date.today()),)))
        out["devices"]["mac"] = sum(out["apps"].values())
        mon.today = (time.time(), out)
    return mon.today[1]


def live_view(mon, device):
    """Two minutes of speed, second by second, and who is using it now. Websites and devices are averages of the last 10 s."""
    now = int(time.time())
    speed = {t: [0, 0] for t in range(now - 120, now)}
    if device in ("all", "mac"):
        for t, i, o, _ in list(mon.live):
            if int(t) in speed:
                speed[int(t)][0] += i; speed[int(t)][1] += o
    sites, devs = collections.defaultdict(lambda: [0, 0]), collections.defaultdict(lambda: [0, 0])
    for t, dev, site, i, o, _ in list(mon.recent):
        if device not in ("all", dev):
            continue
        if dev != "mac":  # counted every 5 seconds, so spread over those
            for n in range(1, 6):
                if int(t) - n in speed:
                    speed[int(t) - n][0] += i / 5; speed[int(t) - n][1] += o / 5
        if t > now - 10:
            for x in (sites[site],) + ((devs[dev],) if dev != "mac" else ()):
                x[0] += i / 10; x[1] += o / 10
    last, apps = [s for s in list(mon.live)[-5:] if now - s[0] < 10], collections.Counter()
    for s in last:
        for app, b in s[3].items():
            apps[names.app(app)[0]] += b / len(last)
    devs["mac"] = [sum(s[1] for s in last) / max(1, len(last)), sum(s[2] for s in last) / max(1, len(last))]
    known, sofar = device_names(mon.store), today(mon)

    def rows(rate, total, title=lambda k: k, **kw):
        keys = set(rate) | set(sorted(total, key=total.get, reverse=True)[:30])
        return [{"id": k, "name": title(k), "now": rate.get(k, 0), "today": total.get(k, 0)} for k in keys]
    return {"speed": [[t, *v] for t, v in speed.items()],
            "apps": rows(apps, sofar["apps"]) if device in ("all", "mac") else [],
            "sites": rows({k: sum(v) for k, v in sites.items()}, sofar["sites"] if device == "all" else {}),
            "devices": rows({k: sum(v) for k, v in devs.items()}, sofar["devices"], lambda k: "This Mac" if k == "mac" else known.get(k, k))}


def status(mon):
    now = time.time()
    last = list(mon.live)[-5:]
    fresh = [s for s in last if now - s[0] < 10]
    n = max(len(fresh), 1)
    rates = collections.Counter()
    for s in fresh:
        for app, b in s[3].items():
            rates[names.app(app)[0]] += b / n
    return {"in": sum(s[1] for s in fresh) / n, "out": sum(s[2] for s in fresh) / n,
            "apps": rates.most_common(6), "programs_ok": now - mon.agent_at < 30,
            "sites_ok": mon.net_ok, "sites_error": mon.net_error, "sites_since": mon.net_since,
            "received": mon.health[0], "dropped": mon.health[1]}


def safe_cell(v):
    """Spreadsheet programs run cells that start with these characters."""
    return "'" + v if isinstance(v, str) and v and v[0] in "=+-@\t\r" else v


def export(store, q):
    a, b = span(store, q)
    f = io.StringIO(); w = csv.writer(f); known = device_names(store)
    w.writerow(["time", "measured_by", "device", "program", "process", "website", "host", "bytes_in", "bytes_out"])
    for m, src, app, proc, name, i, o in store.q("SELECT * FROM usage WHERE minute BETWEEN ? AND ? ORDER BY minute", (a, b)):
        w.writerow([safe_cell(x) for x in (time.strftime("%F %H:%M", time.localtime(m * 60)),
                   "programs" if src == "agent" else "connections", known.get(app, app) if src == "dev" else "This Mac",
                   "" if src == "dev" else names.app(app)[0], proc, names.site(name) if src != "agent" else "", name, i, o)])
    return f.getvalue()


def save_settings(store, d):
    def num(key, lo, hi):
        v = float(d[key])
        if not lo <= v <= hi:
            raise ValueError("%s must be between %g and %g" % (key, lo, hi))
        return v
    if "cap_gb" in d: store.set("cap_gb", num("cap_gb", 1, 100000))
    if "reset_day" in d: store.set("reset_day", int(num("reset_day", 1, 28)))
    if "app_alert_gb" in d: store.set("app_alert_gb", num("app_alert_gb", 0, 100000))
    for k in ("menubar", "awake"):
        if k in d: store.set(k, d[k] is True)
    if "lang" in d:
        if d["lang"] not in ["auto"] + [l["code"] for l in i18n.languages()]: raise ValueError("Unknown choice")
        store.set("lang", d["lang"])
    if "look" in d:
        look = {k: v for k, v in dict(d["look"]).items() if k in LOOK}
        if any(v not in LOOK[k].split() for k, v in look.items()): raise ValueError("Unknown choice")
        look["hue"] = int(d["look"].get("hue", 210)) % 360
        store.set("look", look)
    if "alerts" in d: store.set("alerts", {k: d["alerts"].get(k) is True for k in DEFAULTS["alerts"]})
    if "provider_gb" in d:
        if d["provider_gb"] in ("", None):
            store.set("provider", None)
        else:
            start, _ = cycle(dt.date.today(), store.settings()["reset_day"])
            store.set("provider", {"bytes": int(num("provider_gb", 0, 100000) * GB), "cycle": str(start),
                                   "mac": mac_total(store, start) + devices_total(store, start), "time": int(time.time())})


def language(store):
    c = store.settings()["lang"]
    return i18n.system() if c == "auto" else c


def page_choices(store):
    """Language and appearance, written into the page so it never shows first in the wrong one"""
    s = store.settings()
    return json.dumps({"look": s["look"], "choice": s["lang"], "langs": i18n.languages(), "lang": i18n.load(language(store))}, ensure_ascii=False).replace("</", "<\\/").replace("<!--", "<\\!--")


guard.m = sys.modules[__name__]


def handler(mon):
    store, hosts = mon.store, {"127.0.0.1:%d" % PORT, "localhost:%d" % PORT}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a): pass

        def send(self, code, body, kind="application/json", extra=()):
            body = body if isinstance(body, bytes) else (body if isinstance(body, str) else json.dumps(body)).encode()
            self.send_response(code)
            for k, v in (("Content-Type", kind + "; charset=utf-8"), ("Content-Length", str(len(body))),
                         ("Cache-Control", "no-store"), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'self' 'unsafe-inline'"), *extra):
                self.send_header(k, v)
            self.end_headers(); self.wfile.write(body)

        def allowed(self):
            # Other websites must not reach this page through a name that points at 127.0.0.1.
            origin = self.headers.get("Origin")
            ok = self.headers.get("Host") in hosts and (not origin or urlsplit(origin).netloc in hosts)
            if not ok:
                self.send(403, {"error": "Open http://127.0.0.1:%d on this Mac" % PORT})
            return ok

        def do_GET(self):
            if not self.allowed(): return
            u = urlsplit(self.path)
            q = {k: v[0] for k, v in parse_qs(u.query).items()}
            try:
                if u.path == "/":
                    with open(os.path.join(HERE, "index.html"), encoding="utf-8") as f:
                        self.send(200, f.read().replace("/*UI*/null", page_choices(store), 1), "text/html")
                elif u.path == "/api/summary": self.send(200, summary(store, q))
                elif u.path == "/api/flows": self.send(200, flows(store, q))
                elif u.path == "/api/map": self.send(200, usage_map(store, q))
                elif u.path == "/api/live":
                    self.send(200, {**status(mon), **({"view": live_view(mon, q["device"])} if q.get("device") else {})})
                elif u.path == "/api/devices": self.send(200, devices_report(mon, q))
                elif u.path == "/api/cap":
                    c = cap_status(store)
                    self.send(200, {**c, "driver": driver(store, c["start"]), "driver_today": driver(store, str(dt.date.today())), "settings": store.settings(), "alerts": [
                        {"time": t, "text": x, "app": k[15:] if k.startswith(("app-", "odd-")) else k[4:] if k.startswith("new-") else None} for t, x, k in store.q("SELECT time,text,key FROM alert ORDER BY time DESC LIMIT 20")]})
                elif u.path == "/api/trend": self.send(200, trend(store, q))
                elif u.path == "/api/site": self.send(200, site_info(mon, q))
                elif u.path == "/api/blocks": self.send(200, blocks(mon))
                elif u.path == "/api/running": self.send(200, running(q.get("name")))
                elif u.path == "/api/boost": self.send(200, boost_state(mon))
                elif u.path == "/api/boost/plan": self.send(200, boost_plan(mon, q, viewer(self.client_address[1])))
                elif u.path == "/api/guard": self.send(200, mon.guard.state())
                elif u.path == "/api/bar": self.send(200, mon.guard.bar_state())
                elif u.path == "/api/week": self.send(200, guard.week(store))
                elif u.path == "/api/outages": self.send(200, guard.outages(store))
                elif u.path == "/api/outages.csv":
                    self.send(200, guard.outages_csv(store, 90), "text/csv", (("Content-Disposition", 'attachment; filename="line-problems.csv"'),))
                elif u.path == "/api/programs": self.send(200, programs(store, q))
                elif u.path == "/api/stopped": self.send(200, verify(store))
                elif u.path == "/api/export.csv":
                    self.send(200, export(store, q), "text/csv",
                              (("Content-Disposition", 'attachment; filename="internet-usage.csv"'),))
                else: self.send(404, {"error": "Not found"})
            except (ValueError, OverflowError) as e:
                self.send(400, {"error": str(e)})

        def do_POST(self):
            if not self.allowed(): return
            try:
                if self.path not in ("/api/settings", "/api/stop", "/api/disconnect", "/api/reconnect", "/api/device", "/api/boost", "/api/boost/end",
                                     "/api/rule", "/api/rule/delete", "/api/allow", "/api/saver") or self.headers.get("Content-Type") != "application/json":
                    return self.send(404, {"error": "Not found"})
                n = int(self.headers.get("Content-Length", 0))
                if n > 10000:
                    raise ValueError("Too long")
                d = json.loads(self.rfile.read(n))
                if self.path == "/api/stop":
                    return self.send(200, stop_processes(store, d["name"], [(int(p), int(s)) for p, s in d["processes"]],
                                                         d.get("force") is True))
                if self.path == "/api/disconnect": return self.send(200, disconnect(mon, d))
                if self.path == "/api/reconnect": return self.send(200, reconnect(mon, d["id"]))
                if self.path == "/api/boost": return self.send(200, boost_start(mon, d, viewer(self.client_address[1])))
                if self.path == "/api/boost/end":
                    boost_end(mon); return self.send(200, boost_state(mon))
                if self.path in ("/api/rule", "/api/rule/delete", "/api/allow", "/api/saver"):
                    g = mon.guard
                    if self.path == "/api/rule": g.save_rule(d)
                    elif self.path == "/api/rule/delete": g.drop_rule(d["id"])
                    elif self.path == "/api/allow": g.allow(d["kind"], d["name"])
                    else: g.set_saver(d)
                    return self.send(200, g.state())
                if self.path == "/api/device": name_device(store, d)
                else:
                    save_settings(store, d)
                    if "awake" in d: mon.guard.beat(time.time())
                    if "menubar" in d: mon.guard.bar_at = 0
                self.send(200, {"ok": True})
            except (ValueError, TypeError, KeyError, PermissionError) as e:
                self.send(400, {"error": str(e)})
    return H


def main():
    os.umask(0o077)  # browsing history: readable by this user only
    os.makedirs(DATA, exist_ok=True)
    mon = Monitor(Store(os.path.join(DATA, "usage.db")))
    server = ThreadingHTTPServer(("127.0.0.1", PORT), handler(mon))
    server.daemon_threads = True

    def stop(*_):
        for p, started, _ in (mon.boost or {"pids": ()})["pids"]:
            signal_process(p, signal.SIGCONT)  # never leave a program frozen; the next start tidies up the rest
        for p, _, _ in mon.store.settings()["held"]:
            signal_process(p, signal.SIGCONT)
        for p in list(mon.children):
            p.terminate()
        mon.store.commit()
        os._exit(0)
    mon.guard.let_go()
    boost_end(mon)  # left by a monitor that stopped in the middle of one
    signal.signal(signal.SIGTERM, stop); signal.signal(signal.SIGINT, stop)
    for f in (mon.run_programs, mon.run_network, mon.run_housekeeping, mon.guard.run):
        threading.Thread(target=f, daemon=True).start()
    log("running at http://127.0.0.1:%d" % PORT)
    server.serve_forever()


if __name__ == "__main__":
    main()
