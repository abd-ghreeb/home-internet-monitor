# SPDX-License-Identifier: GPL-3.0-or-later
"""Run: python3 app/test_monitor.py"""
import datetime as dt, json, os, tempfile, time
os.environ["MONITOR_QUIET"] = "1"
import monitor as m, names

# counting: growth, resets, home traffic, closing connections
net, home = ("tcp", "1", "1.1.1.1", "443"), ("tcp", "2", "192.168.1.9", "445")
p = m.Programs()
assert p.update({"a.1": [(500, 5), {net: (500, 5)}]}) == {}, "first sample is only a baseline"
assert p.update({"a.1": [(700, 9), {net: (600, 7), home: (100, 2)}]}) == {"a.1": (100, 7 - 5)}
assert p.update({"a.1": [(950, 9), {net: (600, 7)}]}) == {}, "last bytes of a closed home connection are not internet"
assert p.update({"a.1": [(1950, 9), {}]}) == {"a.1": (1000, 0)}, "last bytes of a closed internet connection count"
assert p.update({"a.1": [(40, 1), {}], "b.2": [(70, 0), {}]}) == {"a.1": (40, 1), "b.2": (70, 0)}, "reset and new process"
assert m.parse_conn("quic4 192.168.1.2:50784<->142.251.155.7:443") == ("udp", "50784", "142.251.155.7", "443")
assert m.parse_conn("tcp6 2001:db8::1.500<->2606:4700::1111.443") == ("tcp", "500", "2606:4700::1111", "443")
got = list(m.read_samples([",bytes_in,bytes_out,\n", "a,b.7,10,2,\n", "udp4 *:5353<->*:*,1,1,\n", "udp4 *:5353<->*:*,2,1,\n", "udp4 *:*<->*:*,,,\n", ",bytes_in,bytes_out,\n"]))
assert got[0]["a,b.7"][0] == (10, 2) and got[0]["a,b.7"][1][("udp", "5353", "*", "*")] == (3, 2)
assert m.conn_is_local(("udp", "5353", "*", "*")) and not m.conn_is_local(("udp", "999", "*", "*"))

assert m.is_local("239.255.255.250") and m.is_local("fe80::1%en0") and not m.is_local("1.1.1.1")

# names
C = "/Applications/Google Chrome.app/Contents/Frameworks/X.framework/Helpers/Google Chrome Helper.app/Contents/MacOS/Google Chrome Helper"
assert m.classify(C, "Google Chrome H") == ("Google Chrome", "Google Chrome Helper")
W = "/System/Library/Frameworks/WebKit.framework/XPCServices/com.apple.WebKit.Networking.xpc/Contents/MacOS/com.apple.WebKit.Networking"
assert m.classify(W, "com.apple.WebKi", "/Applications/Safari.app/Contents/MacOS/Safari")[0] == "Safari"
assert names.app(m.classify("/usr/libexec/cloudd", "cloudd")[0])[0] == "iCloud sync"
assert m.classify("/usr/local/bin/node", "node", "", "node --token=secret /x/server.js --key abc") == ("node", "node server.js")
assert m.classify("/Users/u/.local/share/tool/versions/2.1.0", "2.1.0")[0] == "tool"
assert names.app("macos/mDNSResponder")[0] == "Website address lookup"
assert names.site("rr3---sn-x.googlevideo.com") == "YouTube" and names.site("www.bbc.co.uk") == "bbc.co.uk"
assert names.site("notyoutube.com") == "notyoutube.com" and names.site("") == names.site("1.2.3.4") == "Unknown website"

assert m.classify("/x/Python.app/Contents/MacOS/Python", "Python", "", "/x/Python /Users/u/My Files/app/run.py --pw x") == ("python", "Python run.py")

# billing cycle
D = dt.date
assert m.cycle(D(2027, 1, 1), 1) == (D(2027, 1, 1), D(2027, 2, 1))
assert m.cycle(D(2027, 1, 5), 10) == (D(2026, 12, 10), D(2027, 1, 10))
assert m.cycle(D(2028, 2, 29), 28) == (D(2028, 2, 28), D(2028, 3, 28))

with tempfile.TemporaryDirectory() as t:
    s = m.Store(t + "/u.db"); mon = m.Monitor(s)
    start, _ = m.cycle(dt.date.today(), 1)
    s.add("agent", "Safari", "x", "", 60 * m.GB, 0); s.add("net", "Safari", "x", "www.youtube.com", 50 * m.GB, 0)
    c = m.cap_status(s)
    assert c["used"] == 60 * m.GB, "larger source, not the sum"
    m.save_settings(s, {"provider_gb": 90}); s.add("agent", "Safari", "x", "", 10 * m.GB, 0)
    c = m.cap_status(s); assert (c["used"], c["other"]) == (100 * m.GB, 30 * m.GB)
    m.check_alerts(s); m.check_alerts(s)
    assert len(s.q("SELECT * FROM alert")) == 2, "one cap alert and one program alert, not repeated"
    # connections: cumulative counts, direction, owner
    mon.mine = {"192.168.1.2"}; mon.owner[("tcp", "5", "1.1.1.1", "443")] = ("Slack", "Slack Helper", time.time())
    f = dict(kind="flow", uid="u", proto="tcp", a="192.168.1.2", ap=5, b="1.1.1.1", bp=443, ab=10, bb=100, name="slack.com", src="handshake", done=False)
    mon.on_flow(f, time.time()); mon.on_flow({**f, "ab": 15, "bb": 300, "done": True}, time.time())
    mon.on_flow({**f, "uid": "v", "b": "192.168.1.9"}, time.time())
    assert s.q("SELECT SUM(inb),SUM(outb) FROM usage WHERE app='Slack'") == [(300, 15)]
    r = m.summary(s, {"range": "today", "app": "Slack"}); assert r["sites"][0]["name"] == "Slack"
    r = m.summary(s, {"range": "month", "site": "YouTube"}); assert r["apps"][0]["name"] == "Safari" and r["sites"][0]["in"] == 50 * m.GB
    assert len(m.flows(s, {"q": "slack"})) == 1
    assert m.safe_cell("=1+1") == "'=1+1"; assert m.safe_cell("") == ""
    for bad in ({"cap_gb": -1}, {"reset_day": 31}, {"provider_gb": "nan"}):
        try: m.save_settings(s, bad)
        except ValueError: pass
        else: raise AssertionError(bad)
# stopping: a polite program, one that ignores the request, one that comes back, and what must be refused
import subprocess, sys
with tempfile.TemporaryDirectory() as t:
    s = m.Store(t + "/u.db")
    def script(name, body):
        open(t + "/" + name, "w").write(body)
        # started by another process, so it is not our own child (which the monitor refuses to stop)
        pid = int(subprocess.run(["/bin/sh", "-c", '"$0" "$1" >/dev/null 2>&1 & echo $!', sys.executable, t + "/" + name],
                                 capture_output=True, text=True).stdout)
        time.sleep(.7)
        return next((r["pid"], r["started"]) for r in m.running("Python") if r["pid"] == pid)
    assert not any(r["main"] for r in m.running("Python")), "scripts must never be pre-selected together"
    polite = script("polite_zz.py", "import time; time.sleep(60)")
    stubborn = script("stubborn_zz.py", "import signal,time; signal.signal(15, signal.SIG_IGN); time.sleep(60)")
    r = m.stop_processes(s, "Python", [polite], False)["items"]
    assert len(r) == 1 and r[0]["state"] == "stopped" and r[0]["asked"] == 1, r
    r = m.stop_processes(s, "Python", [stubborn], False, wait=1)["items"][0]
    assert r["state"] == "running" and r["alive"][0]["pid"] == stubborn[0], r
    r = m.stop_processes(s, "Python", [stubborn], True)["items"][0]
    assert r["state"] == "stopped", r
    again = script("polite_zz.py", "import time; time.sleep(60)")
    old = [i for i in m.verify(s)["items"] if i["asked"] == 1][-1]
    assert old["state"] == "back" and old["back"][0]["pid"] == again[0], old
    for name, wanted in (("Safari", [again]), ("Python", [(again[0], again[1] - 5)]), ("macOS core", [(1, m.process_table()[1]["started"])])):
        try: m.stop_processes(s, name, wanted, True)
        except ValueError: pass
        else: raise AssertionError("should be refused: " + name)
    assert m.still_there(*again)
    m.stop_processes(s, "Python", [again], True)
    table = m.process_table()
    me = {"pid": 9, "ppid": 1, "uid": os.getuid()}
    for app, path in (("XProtect", "/Library/Apple/System/Library/CoreServices/XProtect.app/Contents/MacOS/XProtect"), ("cloudphotod", "cloudphotod"),
                      ("Finder", "/System/Library/CoreServices/Finder.app/Contents/MacOS/Finder")):
        assert m.why_not({**me, "app": app, "path": path}, {}), app
    assert not m.why_not({**me, "app": "Slack", "path": "/Applications/Slack.app/Contents/MacOS/Slack"}, {})
    assert table[os.getpid()]["why_not"] and table[1]["why_not"]
    assert names.app("Claude")[0] != names.app("claude")[0]
# disconnecting: which addresses, warnings, refusals, following, expiry
with tempfile.TemporaryDirectory() as t:
    m.BLOCK_FILE, m.HELPER, m.HELPER_ANSWER = t + "/b", t + "/h", t + "/a"
    s = m.Store(t + "/u.db"); mon = m.Monitor(s); mon.mine = {"192.168.1.2"}; now = time.time()
    def see(uid, ip, host): mon.on_flow(dict(kind="flow", uid=uid, proto="tcp", a="192.168.1.2", ap=7, b=ip, bp=443, ab=9, bb=99, name=host, src="dns", done=True), time.time())
    mon.owner[("tcp", "7", "8.8.4.4", "443")] = ("Google Chrome", "Google Chrome Helper", now)
    see("1", "8.8.4.4", "www.youtube.com"); see("2", "8.8.4.4", "mail.google.com"); see("3", "9.9.9.9", "github.com")
    i = m.site_info(mon, {"site": "YouTube"})
    assert i["addresses"] == 1 and i["shared"] == ["Gmail"] and i["programs"][0]["name"] == "Google Chrome" and i["hosts"] == ["www.youtube.com"]
    m.socket = type("FakeDNS", (), {"SOCK_STREAM": 1, "getaddrinfo": staticmethod(lambda h, *a, **k: [(0, 0, 0, "", (ip, 443)) for ip in ("8.8.4.4", "8.8.8.9", "192.168.1.1")])})
    def refused(d):
        try: m.disconnect(mon, d, wait=0)
        except ValueError: return True
    assert refused({"site": "YouTube"}), "helper missing"
    open(m.HELPER, "w").close()
    assert all(map(refused, ({"site": "Unknown website"}, {"ip": "192.168.1.1"}, {"ip": "0.0.0.0/0"}, {"site": "nope"}, {"site": "YouTube", "seconds": -1})))
    def answer(text): open(m.HELPER_ANSWER, "w").write(m.hashlib.md5(open(m.BLOCK_FILE, "rb").read()).hexdigest() + " " + text + "\n")
    r = m.disconnect(mon, {"site": "YouTube", "seconds": 0}, wait=0)["items"]; assert r[0]["state"] == "failed", "no answer is not success"
    assert "8.8.8.9\n" in open(m.BLOCK_FILE).read() and "192.168.1.1" not in open(m.BLOCK_FILE).read(), "addresses not used yet are blocked too"
    answer("ok"); assert m.blocks(mon)["items"][0]["state"] == "off"
    c = ("tcp", "7", "8.8.4.4", "443"); mon.open = {c: "x.1"}
    assert m.blocks(mon)["items"][0]["state"] == "open"
    mon.open = {}; see("4", "8.8.8.8", "rr1.googlevideo.com")
    assert "8.8.8.8\n" in open(m.BLOCK_FILE).read() and "9.9.9.9" not in open(m.BLOCK_FILE).read()
    assert m.blocks(mon)["items"][0]["state"] == "failed", "an old answer does not confirm the new list"
    answer("The firewall refused"); assert m.blocks(mon)["items"][0]["problem"] == "The firewall refused"
    m.reconnect(mon, r[0]["id"], wait=0); assert not m.blocks(mon)["items"] and open(m.BLOCK_FILE).read().count("\n") == 1
    m.disconnect(mon, {"ip": "9.9.9.9", "seconds": 60}, wait=0); mon.end_old_blocks(time.time() + 61); assert not m.blocks(mon)["items"]
    s.add("agent", "Google Chrome", "Google Chrome Helper", "", 500, 0)
    r = m.summary(s, {"range": "hour", "app": "Google Chrome"})
    assert {x["name"] for x in r["sites"]} == {"YouTube", "Gmail"} and r["apps"][0]["roles"]["Google Chrome Helper"][0] == "Page loader"
    t30 = m.trend(s, {"app": "Google Chrome"}); assert len(t30) == 30 and t30[-1]["in"] == 500 and not t30[0]["recorded"]
    assert sum(m.trend(s, {"site": "YouTube"})[-1][k] for k in ("in", "out")) == 2 * 108  # both YouTube connections
    assert m.driver(s, "2000-01-01") == {"name": "Google Chrome", "bytes": 500} and m.driver(s, "9999") is None
# what is behind a process: the tool's own description, its folder, and never its other arguments
import explain as ex
with tempfile.TemporaryDirectory() as t:
    t = os.path.realpath(t); d = t + "/my project/node_modules/tool"; os.makedirs(d)
    open(d + "/package.json", "w").write(json.dumps({"name": "tool", "description": "Builds\nwebsites"})); open(d + "/cli.js", "w").write("")
    assert ex.script_of("node --env-file=/a b/x.env ../my project/node_modules/tool/cli.js --key SECRET", d + "/../../../my project") == (d + "/cli.js", "")
    assert ex.script_of("python3 -m http.server 8000", t) == ("", "http.server") and ex.script_of("node --token SECRET", t) == ("", "")
    assert ex.package(d + "/cli.js") == ("tool", "Builds websites")
    open(t + "/srv.py", "w").write("import socket,time\ns=socket.socket();s.bind(('127.0.0.1',0));s.listen();print(s.getsockname()[1],flush=True);time.sleep(60)")
    c = subprocess.Popen(["/bin/sh", "-c", "/usr/bin/python3 srv.py --password SECRET & echo $!; wait"], cwd=t, stdout=subprocess.PIPE, text=True); pid = int(c.stdout.readline())
    try:
        port = int(c.stdout.readline()); got = next(p for p in m.running("Python") if p["pid"] == pid)
        assert got["title"] == "srv.py" and got["ports"] == [port] and got["folder"] == ex.short(t) and not got["orphan"], got
        s = m.Store(t + "/u.db"); s.add("agent", "Safari", "x", "", 5, 1); s.add("agent", "macos/cloudd", "cloudd", "", 5, 1); all_ = m.programs(s, {"range": "today"})
        by = {r["name"]: r for r in all_}; assert by["Python"]["kind"] == "tool" and by["iCloud sync"]["kind"] == "macos" and by["Safari"]["in"] == 5
        assert pid in [b["pid"] for b in by["Python"]["behind"]] and "SECRET" not in json.dumps(all_) + json.dumps(got)
    finally: os.kill(pid, 9); c.wait()

# rules: hours over midnight, limits, letting go, low-data mode, alerts, week, outages
import guard as g
for bad in ({"kind": "x"}, {"gb": 0}, {"per": "year"}, {"do": "rm"}, {"name": ""}, {"name": "Google Chrome"}, {"type": "time", "mode": "only", "from": "25:00", "to": "06:00", "days": [1]}, {"type": "time", "mode": "only", "from": "23:00", "to": "06:00", "days": [9]}):
    try: g.clean_rule({"type": "limit", "kind": "program", "name": "Dropbox", "gb": 1, "per": "day", "do": "hold", **bad}); raise AssertionError(bad)
    except ValueError: pass
night = {"from": "23:00", "to": "06:00", "days": [4]}; at = lambda *a: dt.datetime(2027, 1, *a).timestamp()  # Friday night, into Saturday
assert g.window(night, at(1, 22, 59)) == (False, at(1, 23)) and g.window(night, at(2, 5, 59)) == (True, at(2, 6)) and g.window(night, at(2, 23, 30)) == (False, at(8, 23))
with tempfile.TemporaryDirectory() as t:
    m.BLOCK_FILE = t + "/blocked.txt"; m.HELPER = t + "/none"; m.AWAKE_FILE = t + "/awake.txt"
    s = m.Store(t + "/u.db"); mon = m.Monitor(s); G = mon.guard
    c = subprocess.Popen(["/usr/bin/python3", "-c", "import time\nwhile 1: time.sleep(.05)"]); time.sleep(.3); real = m.process_table
    m.process_table = lambda: {p: {**r, "why_not": "" if p == c.pid else "not ours"} for p, r in real().items()}
    stat = lambda: real()[c.pid]["paused"]; n = real()[c.pid]["name"]; app = real()[c.pid]["app"]
    try:
        s.add("agent", app, "x", "", int(9e8), 0); G.totals.clear()
        rule = {"type": "limit", "kind": "program", "name": n, "gb": 1, "per": "day", "do": "hold"}
        G.save_rule(rule); assert not stat() and "near" in s.q("SELECT key FROM alert")[0][0], "under the limit it only warns"
        s.add("agent", app, "x", "", int(2e8), 0); G.totals.clear(); G.tick(); assert stat() and s.settings()["held"][0][0] == c.pid
        assert G.state()["rules"][0]["held"] and G.state()["held"][0]["name"] == n
        again = m.Monitor(s); again.guard.let_go(); assert not stat() and not s.settings()["held"], "a restart lets go"
        G.tick(); assert stat(); G.allow("program", n); assert not stat(); G.tick(); assert not stat(), "allowed until the period ends"
        G.tick(time.time() + 2 * 86400); assert not stat(), "a new day starts from nothing"
        G.forget(1); G.totals.clear(); G.tick(); assert stat(); G.save_rule({**rule, "id": 1, "do": "tell"}); assert not stat(), "telling only never pauses"
        G.drop_rule(1); G.set_saver({"programs": [n]}); assert not stat(); G.set_saver({"on": True}); assert stat()
        mon.boost = {"pids": [(c.pid, real()[c.pid]["started"], n)]}; G.set_saver({"on": False}); assert stat(), "a boost keeps its own hold"
        mon.boost = None; os.kill(c.pid, 18)
        s.set("cap_gb", 1); s.set("reset_day", dt.date.today().day); G.set_saver({"pct": 90}); assert stat(), "turns on by itself near the limit"
        G.set_saver({"on": False}); assert not stat(); G.tick(); assert not stat(), "turned off by hand stays off"
        assert not any("rm" in str(r) for r in s.settings()["rules"])
    finally:
        m.process_table = real; c.kill(); c.wait()
    # a website rule writes the block list, and allowing or deleting it takes it out again
    open(t + "/helper", "w").close(); m.HELPER = t + "/helper"; look, m.current_addresses = m.current_addresses, lambda *_: []
    cols = [c[1] for c in s.q("PRAGMA table_info(flow)")]; v = {"ip": "203.0.113.9", "name": "www.netflix.com", "last": int(time.time())}
    s.q("INSERT INTO flow(%s) VALUES(%s)" % (",".join(cols), ",".join("?" * len(cols))), [v.get(c, 1) for c in cols])
    listed = lambda: "203.0.113.9" in open(m.BLOCK_FILE).read()
    now = dt.datetime.now(); hours = {"type": "time", "kind": "website", "name": "Netflix", "mode": "never", "from": (now - dt.timedelta(minutes=5)).strftime("%H:%M"), "to": (now + dt.timedelta(minutes=5)).strftime("%H:%M"), "days": list(range(7))}
    G.save_rule(hours); assert listed() and not G.state()["held"][0]["problem"]; G.tick(); assert len(mon.active_blocks()) == 1
    G.allow("website", "Netflix"); assert not listed() and not G.state()["held"]
    G.forget(1); G.tick(); assert listed(); G.let_go(); assert not listed(); G.tick(); assert listed(); G.drop_rule(1); assert not listed() and not mon.active_blocks()
    m.current_addresses = look; m.HELPER = t + "/none"
    G.beat(5); assert not os.path.exists(m.AWAKE_FILE); s.set("awake", True); G.beat(5); assert open(m.AWAKE_FILE).read() == "on 5\n"; s.set("awake", False); G.beat(6); assert open(m.AWAKE_FILE).read() == "off 6\n"
    # usual is 10 MB a day; today 900 MB stands out, and is told once
    day0 = dt.date.today()
    for i in range(1, 14): s.q("INSERT INTO daily VALUES(?,?,?,?,?)", (str(day0 - dt.timedelta(days=i)), "agent", "zoom.us", int(1e7), 0))
    s.q("INSERT INTO daily VALUES(?,?,?,?,?)", (str(day0), "agent", "zoom.us", int(9e8), 0))
    G.find_odd(time.time()); G.find_odd(time.time()); odd = s.q("SELECT text FROM alert WHERE key LIKE 'odd-%Zoom'"); assert len(odd) == 1 and "90 times" in odd[0][0], odd
    w = g.week(s); assert w["change"] is not None and w["days_recorded"] == 7 and w["programs"][0]["bytes"] > 1e8, w
    now = int(time.time() // 60); s.q("INSERT OR REPLACE INTO tick(minute, net, line_ms, router_ms) VALUES(?,1,20,2)", (now - 5000,))
    G.seen_ready = False; G.find_new(time.time(), True); assert not s.q("SELECT 1 FROM alert WHERE key LIKE 'new-%'"), "what is already known is not news"
    s.add("agent", "Brand New", "x", "", 10, 10); s.commit(); G.find_new(time.time(), True); G.find_new(time.time(), True); assert len(s.q("SELECT 1 FROM alert WHERE key LIKE 'new-%'")) == 1
    for i in range(60, 0, -1):
        line, router = (None, 2) if 50 >= i > 40 else (None, None) if 30 >= i > 27 else (None, 2) if i == 20 else (900, 2) if 15 >= i > 10 else (20, 2)
        s.q("INSERT OR REPLACE INTO tick(minute, net, line_ms, router_ms) VALUES(?,1,?,?)", (now - i, line, router))
    o = g.outages(s); assert [(i["kind"], i["minutes"]) for i in o["items"]] == [("slow", 5), ("home", 3), ("provider", 10)] and o["provider"] == {"count": 1, "minutes": 10, "longest": 10} and o["brief"] == 1, o
    assert len(g.outages_csv(s, 30).splitlines()) == 4
    # boost advice: a slowing transfer may be finishing; a download in progress is named
    f = open(t + "/big.iso.part", "wb"); f.truncate(150_000_000); f.write(os.urandom(125_000_000)); f.flush(); os.fsync(f.fileno())
    rows = real(); me = os.getpid(); who = rows[me]["name"]; old = dict(rows[me], started=0, app="zoom.us", path="/Applications/zoom.us.app/x")
    a = g.advise(mon, {me: old}, {who: [me]}, {who: 1e6}); assert a[who]["do"] == "keep" and "big.iso.part is 83% downloaded" in a[who]["why"], a
    f.close()
    for i in range(100, 0, -1): mon.live.append((time.time() - i, 1, 1, {"zoom.us": 2e6 if i > 15 else 1e5}))
    a = g.advise(mon, {me: old}, {"Zoom": [me]}, {"Zoom": 1e5}); assert "finishing" in a["Zoom"]["why"], a

# boost: others are really paused and come back; what shows the page, what it runs inside and macOS stay untouched
with tempfile.TemporaryDirectory() as t:
    m.BLOCK_FILE = t + "/blocked.txt"; m.HELPER = t + "/none"
    s = m.Store(t + "/u.db"); mon = m.Monitor(s)
    def spawn(n):
        open(t + "/" + n, "w").write("import time\nwhile 1: time.sleep(.05)")
        c = subprocess.Popen(["/bin/sh", "-c", "exec >/dev/null; /usr/bin/python3 %s & echo $! >&2; wait" % n], cwd=t, stderr=subprocess.PIPE, text=True); return c, int(c.stderr.readline())
    real = m.process_table; A, B = spawn("keep.py"), spawn("other.py"); ours = {A[1], B[1]}
    def table():  # only our own two processes, so nothing else on this Mac can be touched
        return {p: {**r, "why_not": "" if p in ours else "not ours"} for p, r in real().items()}
    m.process_table = table; stat = lambda p: real()[p]["paused"]
    try:
        s.add("agent", "python", "x", "", 9000, 1); mon.live.append((time.time(), 9, 9, {"python": 6e6}))
        q = {"name": "Python", "pid": A[1]}; plan = m.boost_plan(mon, q)
        assert plan["label"] == "keep.py" and [p["name"] for p in plan["programs"]] == ["Python"], plan
        assert plan["programs"][0]["tip"]["do"] == "keep" and not plan["programs"][0]["tick"], "a short job is left to finish"
        assert not m.boost_plan(mon, {"name": "Python"})["programs"], "the boosted program is never on the list"
        r = m.boost_start(mon, {**q, "how": "pause", "seconds": 60, "programs": ["Python"]})
        assert stat(B[1]) and not stat(A[1]) and r["programs"] == [{"name": "Python", "done": 1, "of": 1}], r
        again = m.Monitor(s); assert again.boost is None; m.boost_end(again); assert not stat(B[1]), "a restarted monitor resumes everything"
        mon.boost = None; m.boost_start(mon, {**q, "how": "pause", "seconds": 60, "programs": ["Python"]}); assert stat(B[1]); m.boost_end(mon); assert not stat(B[1]) and not m.boost_state(mon)["active"]
        for bad in ({"how": "x"}, {"how": "pause", "seconds": 9}, {"how": "pause", "name": "Python", "programs": ["Python"]}, {"how": "pause", "pid": 1}):
            try: m.boost_start(mon, {**q, "pid": None, **bad}); raise AssertionError(bad)
            except ValueError: pass
        try: m.boost_start(mon, {**q, "how": "pause", "programs": ["Python"]}, "python"); raise AssertionError("page's own program")
        except ValueError: pass
        m.boost_start(mon, {**q, "how": "pause", "seconds": 60, "programs": ["Python"]})
        m.stop_processes(s, "Python", [(B[1], real()[B[1]]["started"])], False); assert B[1] not in real(), "a paused program can still be closed"
        m.boost_end(mon)
    finally:
        m.process_table = real
        for c, p in (A, B):
            for g in (18, 9):
                try: os.kill(p, g)
                except ProcessLookupError: pass
            c.wait()
import devices as _d
assert [_d.guess(x) for x in ("Sara's iPhone", "Living room TV", "MacBook Pro", "PS5", "Device at 192.168.1.8", "HP LaserJet")] == ["phone", "tv", "laptop", "game", "", "printer"]

# devices: finding them, and counting only traffic that passes through this Mac, once
import devices as dv
assert dv.neighbours("? (192.168.1.50) at a:83:0:1:2:3 on en0 ifscope [ethernet]\n? (192.168.1.60) at (incomplete) on en0\n? (224.0.0.251) at 1:0:5e:0:0:fb on en0") == {"192.168.1.50": "0a:83:00:01:02:03"}
assert str(dv.network("inet 192.168.1.2 netmask 0xffffff00 broadcast 192.168.1.255")[1]) == "192.168.1.0/24" and dv.network("") is None
with tempfile.TemporaryDirectory() as t:
    s = m.Store(t + "/u.db"); mon = m.Monitor(s); mon.mine = {"192.168.1.2"}; now = time.time(); tv = "0a:83:00:01:02:03"
    s.q("INSERT INTO device(id,ip,host,name,first,last) VALUES(?,'192.168.1.50','TV','',1,?)", (tv, int(now))); mon.devices.ips = {"192.168.1.50": tv}
    base = dict(kind="flow", proto="tcp", b="1.1.1.1", bp=443, name="nflxvideo.net", src="handshake")
    def see(uid, a, ap, i, done=True): mon.on_flow({**base, "uid": uid, "a": a, "ap": ap, "ab": 10, "bb": i, "done": done}, time.time())
    see("a", "192.168.1.50", 5000, 1000); assert not s.q("SELECT * FROM usage"), "not recorded while the mode is off"
    mon.devices.state["on"] = True
    see("b", "192.168.1.50", 5000, 400, False); see("b", "192.168.1.50", 5000, 1000); see("c", "192.168.1.2", 20500, 1000)
    mon.on_flow({**base, "uid": "d", "a": "192.168.1.50", "ap": 1, "b": "192.168.1.9", "ab": 1, "bb": 5, "done": True}, time.time())
    see("e", "192.168.1.2", 50000, 300)
    assert s.q("SELECT source, SUM(inb) FROM usage GROUP BY 1") == [("dev", 1000), ("net", 300)], "device once, home traffic never, this Mac apart"
    s.add("agent", "Safari", "x", "", 300, 10)
    R = lambda **k: m.summary(s, {"range": "today", **k})["total"]["in"]
    assert (R(device=tv), R(device="mac"), R()) == (1000, 300, 1300)
    r = m.summary(s, {"range": "today", "site": "Netflix"}); assert {x["name"] for x in r["apps"]} >= {"TV"} and r["total"]["in"] == 1300
    assert m.summary(s, {"range": "today", "device": tv})["apps"] == [] and len(m.flows(s, {"device": tv})) == 1
    c = m.cap_status(s); assert (c["mac"], c["devices"], c["used"]) == (310, 1010, 1320)
    m.save_settings(s, {"provider_gb": 1}); assert m.cap_status(s)["other"] == m.GB - 1320
    d = m.devices_report(mon, {"range": "today"}); assert [(x["name"], x["in"], sum(x["bars"])) for x in d["devices"]] == [("This Mac", 300, 310), ("TV", 1000, 1010)]
    m.name_device(s, {"id": tv, "name": " Living room\x00 "}); assert m.device_names(s)[tv] == "Living room"
    try: m.name_device(s, {"id": "x", "name": "y"}); raise AssertionError("unknown device")
    except ValueError: pass
    v = m.live_view(mon, "all"); assert next(x for x in v["devices"] if x["id"] == tv)["now"] == 101 and len(v["speed"]) == 120
    assert sum(x[1] for x in m.live_view(mon, tv)["speed"]) > 0 and m.trend(s, {"device": tv})[-1]["in"] == 1000
    assert m.site_info(mon, {"site": "Netflix"})["programs"][0]["name"] in ("Living room", names.app("?")[0]) and "Living room" in m.export(s, {})
# map: who is linked to whom, and what is left out
with tempfile.TemporaryDirectory() as t:
    s = m.Store(t + "/u.db")
    for row in (("agent", "Code", "Code Helper", "", 50, 0), ("agent", "node", "node a.js", "", 900, 100), ("agent", "node", "node b.js (started by %s)" % names.app("Code")[0], "", 90, 10), ("agent", "curl", "curl", "", 10, 0), ("agent", "?", "?", "", 7, 0),
                ("net", "node", "node a.js", "api.github.com", 800, 0), ("net", "curl", "curl", "github.com", 5, 0), ("net", "curl", "curl", "", 3, 0), ("net", "?", "?", "only-unmatched.example", 9, 0), ("dev", "aa:bb", "", "github.com", 40, 0)):
        s.add(*row)
    d = m.usage_map(s, {"range": "today"}, {}, {}); N = {n["id"]: n for n in d["nodes"]}; L = {(l["from"], l["to"]): (l["kind"], l["bytes"]) for l in d["links"]}
    code, hub, node = "p:" + names.app("Code")[0], "s:" + names.site("github.com"), "p:" + names.app("node")[0]
    assert N[node]["in"] + N[node]["out"] == 1100 and N["x:%s/node a.js" % node[2:]]["in"] == 900, N
    assert L[node, "x:%s/node a.js" % node[2:]] == ("part", 1000) and L["x:%s/node a.js" % node[2:], hub] == ("data", 800)
    assert L[code, "x:%s/node b.js" % node[2:]] == ("started", 0) and N[hub]["in"] == 845 and L["d:aa:bb", hub] == ("data", 40)
    assert N["p:curl"]["proc"] == "curl" and ("p:curl", hub) in L and not any(i.startswith("x:curl") for i in N), "one process is drawn once"
    assert d["left"] == {"program": 7, "website": 3} and not any("only-unmatched" in i or "nknown" in i or "Not matched" in i for i in N)
    assert all(l["from"] in N and l["to"] in N for l in d["links"])
# languages: every file is complete in itself, and the alerts speak it
import i18n, re
for l in i18n.languages()[1:]:
    f = i18n.load(l["code"]); assert f["dir"] in ("ltr", "rtl") and f["name"]
    for key, value in f["strings"].items():
        have = set(re.findall(r"\{(\w+)\}", key)); forms = value if isinstance(value, dict) else {"other": value}
        assert "other" in forms and all(v.strip() and set(re.findall(r"\{(\w+)\}", v)) <= have for v in forms.values()), (l["code"], key)
        assert isinstance(value, dict) or set(re.findall(r"\{(\w+)\}", value)) == have, (l["code"], "lost a value", key)
assert i18n.tr("Dropbox reached its daily limit of 2 GB.", "ar") == "بلغ \u2068Dropbox\u2069 حده اليومي (2 جيجابايت)."
assert i18n.tr("No such sentence here", "ar") == "No such sentence here" == i18n.tr("No such sentence here", "en") and i18n.load("../x") is i18n.ENGLISH
with tempfile.TemporaryDirectory() as t:
    s = m.Store(t + "/u.db"); m.save_settings(s, {"lang": "ar", "look": {"theme": "dark", "hue": 400, "junk": "</script>"}})
    assert s.settings()["look"] == {"theme": "dark", "hue": 40} and m.language(s) == "ar" and '"dir": "rtl"' in m.page_choices(s) and "</" not in m.page_choices(s)
    for bad in ({"lang": "xx"}, {"look": {"theme": "pink"}}):
        try: m.save_settings(s, bad); assert False, bad
        except ValueError: pass
print("all checks passed")
