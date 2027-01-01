# SPDX-License-Identifier: GPL-3.0-or-later
"""Acts on the user's rules: limits, schedules and low-data mode. Also finds unusual use, and sums up weeks and outages.

Every few seconds it works out what should be held back now, pauses or blocks exactly that, and lets go of everything else.
What it holds is written down first, so a restart always lets go too."""
import collections, datetime as dt, json, os, re, signal, statistics, subprocess, sys, threading, time

import i18n, names

m = None  # the monitor module, set by the monitor itself
SYNC = re.compile(r"dropbox|google drive|onedrive|backblaze|steam|creative cloud|docker|epic games|box sync|nextcloud|synology|carbonite|arq|plex|battle\.net|spotify", re.I)
RULE_MOST = 40


def size(b):
    for unit, d in (("KB", 1e3), ("MB", 1e6), ("GB", 1e9)):
        if b < d * 999.5 or unit == "GB":
            return "%.*f %s" % (1 if b / d < 10 else 0, b / d, unit)


def notify(store, key, text, loud=True):
    """Adds an alert once per key, and shows a macOS notification for it."""
    with store.lock:
        new = store.db.execute("INSERT OR IGNORE INTO alert VALUES(?,?,?)", (key, int(time.time()), text)).rowcount
    if new and loud and not os.environ.get("MONITOR_QUIET"):
        # Text is passed as an argument, never as script.
        lang = m.language(store); text = i18n.tr(text, lang)
        subprocess.run(["/usr/bin/osascript", "-e", "on run a", "-e", 'display notification (item 1 of a) with title (item 2 of a)',
                        "-e", "end run", text, i18n.tr("Internet Monitor", lang)], capture_output=True)
    return bool(new)


# ---------------------------------------------------------------- rules

def clock(text):
    f = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", str(text))
    if not f: raise ValueError("Enter a time such as 23:00")
    return int(f[1]), int(f[2])


def clean_rule(d, old=()):
    """Only known fields with sensible values are ever stored."""
    kind, name, type_ = d.get("kind"), str(d.get("name", "")).strip()[:120], d.get("type")
    if kind not in ("program", "website") or type_ not in ("limit", "time"): raise ValueError("Unknown kind of rule")
    if not name or name in (names.site(""), names.app("?")[0]): raise ValueError("Choose a program or website")
    r = {"id": int(d["id"]) if d.get("id") else 1 + max([x["id"] for x in old], default=0), "type": type_, "kind": kind, "name": name, "on": d.get("on", True) is True}
    if type_ == "limit":
        gb = float(d.get("gb", 0))
        if not .01 <= gb <= 100000: raise ValueError("The limit must be between 0.01 and 100000 GB")
        if d.get("per") not in ("day", "month") or d.get("do") not in ("hold", "tell"): raise ValueError("Unknown choice")
        r.update(gb=gb, per=d["per"], do=d["do"])
    else:
        if d.get("mode") not in ("only", "never"): raise ValueError("Unknown choice")
        a, b = clock(d.get("from")), clock(d.get("to"))
        if a == b: raise ValueError("The start and end must be different")
        days = sorted({int(x) for x in d.get("days", [])})
        if not days or days[0] < 0 or days[-1] > 6: raise ValueError("Choose at least one day")
        r.update(mode=d["mode"], **{"from": d["from"], "to": d["to"]}, days=days)
    if kind == "program" and (type_ == "time" or r["do"] == "hold"):
        why = cannot_hold(name)
        if why: raise ValueError(why)
    return r


def cannot_hold(name):
    if name in names.BROWSERS: return "Pausing a browser would freeze this page too. Set a rule for a website instead, or choose to be told only"
    if m.VPN.search(name): return name + " may carry your connection, so it is never paused"
    return ""


def window(r, now):
    """(inside the hours of the rule, when that next changes)"""
    t, a, b = dt.datetime.fromtimestamp(now), clock(r["from"]), clock(r["to"])
    nxt = None
    for n in range(-1, 9):
        day = t.date() + dt.timedelta(days=n)
        if day.weekday() not in r["days"]: continue
        start = dt.datetime.combine(day, dt.time(*a))
        end = dt.datetime.combine(day + dt.timedelta(days=b <= a), dt.time(*b))
        if start <= t < end: return True, end.timestamp()
        if start > t and (nxt is None or start < nxt): nxt = start
    return False, nxt.timestamp()


class Guard:
    def __init__(self, mon):
        self.mon, self.store, self.lock = mon, mon.store, threading.RLock()
        self.holds, self.totals, self.seen_ready, self.bar, self.bar_at = {}, {}, False, None, 0
        self.lid = None

    # ---- what each rule has used

    def used(self, kind, name, per, now):
        """Bytes in the running day or data-plan month. Worked out again at most every 10 (programs) or 30 seconds (websites)."""
        today = dt.date.fromtimestamp(now)
        first = today if per == "day" else m.cycle(today, self.store.settings()["reset_day"])[0]
        at, key, got = self.totals.get((kind, per), (0, None, None))
        if key != first or not 0 <= now - at < (10 if kind == "program" else 30):
            got = collections.Counter()
            if kind == "program":
                for app, b in self.store.q("SELECT app, SUM(inb+outb) FROM daily WHERE day>=? AND source='agent' GROUP BY app", (str(first),)):
                    got[names.app(app)[0]] += b
            else:
                start = int(dt.datetime.combine(first, dt.time()).timestamp() // 60)
                for site, b in self.store.q("SELECT name, SUM(inb+outb) FROM usage WHERE minute>=? AND source='net' GROUP BY name", (start,)):
                    got[names.site(site)] += b
            self.totals[kind, per] = (now, first, got)
        return got[name]

    def period_end(self, per, now):
        today = dt.date.fromtimestamp(now)
        end = today + dt.timedelta(days=1) if per == "day" else m.cycle(today, self.store.settings()["reset_day"])[1]
        return dt.datetime.combine(end, dt.time()).timestamp()

    # ---- what should be held back now

    def hotspot(self):
        return any(a.startswith("172.20.10.") for a in self.mon.mine)  # the addresses an iPhone hotspot gives out

    def saver(self, s, now):
        """(why low-data mode is on or '', the automatic reason)"""
        v, auto = s["saver"], ""
        if v["hotspot"] and self.hotspot(): auto = "You are on a phone hotspot"
        elif v["pct"]:
            c = m.cap_status(self.store, dt.datetime.fromtimestamp(now))
            if c["cap"] and c["used"] >= c["cap"] * v["pct"] / 100: auto = "%d%% of your data plan is used" % v["pct"]
        return ("You turned it on" if v["on"] else auto if auto and v["mute"] != auto else ""), auto

    def saver_list(self):
        """Programs low-data mode could pause, with a sensible first choice."""
        first, got = str(dt.date.today() - dt.timedelta(days=30)), collections.Counter()
        kinds = {}
        for app, b in self.store.q("SELECT app, SUM(inb+outb) FROM daily WHERE day>=? AND source='agent' GROUP BY app", (first,)):
            got[names.app(app)[0]] += b; kinds.setdefault(names.app(app)[0], m.kind_of(app))
        return [{"name": n, "bytes": b, "sync": bool(SYNC.search(n))} for n, b in got.most_common(60) if kinds[n] == "app" and not cannot_hold(n)][:20]

    def wanted(self, now):
        """{(kind, name): {why, until, rules}}"""
        s, out = self.store.settings(), {}
        skip = {k: v for k, v in s["skip"].items() if v > now}

        def want(kind, name, why, until, rule):
            h = out.setdefault((kind, name), {"why": why, "until": until, "rules": []})
            h["rules"].append([rule, until])
            if until and (h["until"] or 0) < until: h["why"], h["until"] = why, until
        for r in s["rules"]:
            if not r["on"]: continue
            if r["type"] == "limit":
                used, end = self.used(r["kind"], r["name"], r["per"], now), self.period_end(r["per"], now)
                word = "daily" if r["per"] == "day" else "monthly"
                key = "rule%d-%d-" % (r["id"], int(end))
                if used >= r["gb"] * m.GB:
                    if r["do"] == "tell":
                        notify(self.store, key + "over", "%s reached its %s limit of %g GB." % (r["name"], word, r["gb"]))
                    elif str(r["id"]) not in skip:
                        want(r["kind"], r["name"], "%s limit of %g GB reached" % (word.capitalize(), r["gb"]), end, r["id"])
                elif used >= r["gb"] * m.GB * .8:
                    notify(self.store, key + "near", "%s has used %s of its %s limit of %g GB." % (r["name"], size(used), word, r["gb"]))
            else:
                inside, change = window(r, now)
                if inside == (r["mode"] == "never") and str(r["id"]) not in skip:
                    want(r["kind"], r["name"], "Not allowed from %s to %s" % (r["from"], r["to"]) if r["mode"] == "never" else "Allowed only from %s to %s" % (r["from"], r["to"]), change, r["id"])
        why, auto = self.saver(s, now)
        if not auto and s["saver"]["mute"]: self.store.set("saver", {**s["saver"], "mute": ""})
        if why:
            chosen = s["saver"]["programs"]
            for n in ([x["name"] for x in self.saver_list() if x["sync"]] if chosen is None else chosen):
                if n not in s["saver"]["spare"] and not cannot_hold(n): want("program", n, "Low-data mode", None, "saver")
        return out

    # ---- holding back and letting go

    def tick(self, now=None):
        with self.lock:
            now = now or time.time()
            want, s, st = self.wanted(now), self.store.settings(), self.store
            held, progs = [tuple(h) for h in s["held"]], {n for k, n in want if k == "program"}
            if progs or held:
                rows = m.process_table()
                boosted = {(p, t) for p, t, _ in (self.mon.boost or {"pids": ()})["pids"]}
                todo = [(p, r["started"], r["name"]) for p, r in rows.items() if r["name"] in progs and not r["why_not"]]
                free = [h for h in held if h[2] not in progs]
                keep = sorted(set(todo) | {h for h in held if h[2] in progs and m.still_there(h[0], h[1], rows)})
                if keep != sorted(held) or free:
                    st.set("held", keep + free)  # written down before anything is paused
                for p, t, _ in todo:
                    if not rows[p]["paused"]: m.signal_process(p, signal.SIGSTOP)
                for p, t, _ in free:
                    if m.still_there(p, t, rows) and (p, t) not in boosted: m.signal_process(p, signal.SIGCONT)
                if free: st.set("held", keep)
            blocks = dict(s["held_sites"]); sites = {n: h for (k, n), h in want.items() if k == "website"}
            active = {b["label"]: b["id"] for b in self.mon.active_blocks()} if sites or blocks else {}
            for n in [n for n in blocks if n not in sites]:
                with self.mon.block_lock:
                    st.q("UPDATE blocked SET ended=? WHERE id=? AND ended IS NULL", (now, blocks.pop(n))); st.set("held_sites", blocks); self.mon.write_blocks()
            for n, h in sites.items():
                if n in active: continue
                if not os.path.exists(m.HELPER): h["problem"] = "Blocking needs the admin step"; continue
                try: ips = list(dict.fromkeys(m.target(st, {"site": n})[2] + m.current_addresses(st, n)))
                except ValueError as e: h["problem"] = str(e); continue
                with self.mon.block_lock:
                    with st.lock:
                        blocks[n] = st.db.execute("INSERT INTO blocked(time,until,label,kind,ips) VALUES(?,?,?,'site',?)", (now, h["until"], n, json.dumps(ips))).lastrowid
                    st.set("held_sites", blocks); self.mon.write_blocks()
            for (k, n), h in want.items():
                if (k, n) not in self.holds and not h.get("problem"):
                    until = " until " + time.strftime("%H:%M" if h["until"] - now < 86400 else "%-d %b", time.localtime(h["until"])) if h["until"] else ""
                    notify(st, "hold-%s-%s-%s" % (k, n, int(h["until"] or now // 3600)), "%s is %s%s. %s." % (n, "paused" if k == "program" else "blocked", until, h["why"]))
            self.holds = want

    def let_go(self):
        """At start and when stopping: nothing stays paused or blocked without the monitor watching it."""
        s = self.store.settings()
        if s["held"]:
            rows = m.process_table()
            for p, t, _ in s["held"]:
                if m.still_there(p, t, rows): m.signal_process(p, signal.SIGCONT)
            self.store.set("held", [])
        if s["held_sites"]:
            with self.mon.block_lock:
                for i in s["held_sites"].values(): self.store.q("UPDATE blocked SET ended=? WHERE id=? AND ended IS NULL", (time.time(), i))
                self.store.set("held_sites", {}); self.mon.write_blocks()

    def allow(self, kind, name):
        """Lets one thing run again although a rule holds it, until that rule would have ended anyway."""
        with self.lock:
            h = self.holds.get((kind, name)) or self.wanted(time.time()).get((kind, name))
            if not h: raise ValueError(name + " is not held back")
            s = self.store.settings()
            for rule, until in h["rules"]:
                if rule == "saver": s["saver"]["spare"] = sorted({*s["saver"]["spare"], name})
                else: s["skip"][str(rule)] = until
            self.store.set("skip", {k: v for k, v in s["skip"].items() if v > time.time()}); self.store.set("saver", s["saver"])
            self.tick()

    def save_rule(self, d):
        with self.lock:
            rules = self.store.settings()["rules"]; r = clean_rule(d, rules)
            if not d.get("id") and len(rules) >= RULE_MOST: raise ValueError("You have the most rules possible. Delete one first")
            if d.get("id") and r["id"] not in [x["id"] for x in rules]: raise ValueError("That rule no longer exists")
            self.store.set("rules", [x for x in rules if x["id"] != r["id"]] + [r]); self.forget(r["id"]); self.tick()

    def drop_rule(self, i):
        with self.lock:
            self.store.set("rules", [x for x in self.store.settings()["rules"] if x["id"] != int(i)]); self.forget(int(i)); self.tick()

    def forget(self, i):
        self.store.set("skip", {k: v for k, v in self.store.settings()["skip"].items() if k != str(i)})

    def set_saver(self, d):
        with self.lock:
            s = self.store.settings(); v = s["saver"]
            if "on" in d:
                v["on"], v["spare"] = d["on"] is True, []
                v["mute"] = "" if v["on"] else self.saver(s, time.time())[1]  # turned off by hand: stays off until the reason has passed
            if "programs" in d: v["programs"] = [str(n)[:120] for n in d["programs"]][:60]
            if "pct" in d:
                if int(d["pct"]) not in (0, 50, 75, 80, 90, 95): raise ValueError("Unknown choice")
                v["pct"] = int(d["pct"])
            if "hotspot" in d: v["hotspot"] = d["hotspot"] is True
            self.store.set("saver", v); self.tick()

    def state(self):
        now, s = time.time(), self.store.settings()
        with self.lock:
            rules = []
            for r in s["rules"]:
                x = {**r, "skipped": s["skip"].get(str(r["id"]), 0) > now, "held": any(r["id"] == i for h in self.holds.values() for i, _ in h["rules"])}
                if r["type"] == "limit": x["used"], x["until"] = self.used(r["kind"], r["name"], r["per"], now), self.period_end(r["per"], now)
                else: x["inside"], x["until"] = window(r, now)
                rules.append(x)
            why, _ = self.saver(s, now); v = s["saver"]; sug = self.saver_list()
            chosen = [x["name"] for x in sug if x["sync"]] if v["programs"] is None else v["programs"]
            return {"rules": sorted(rules, key=lambda r: (r["name"].lower(), r["id"])), "helper": os.path.exists(m.HELPER),
                    "held": [{"kind": k, "name": n, "why": h["why"], "until": h["until"], "problem": h.get("problem", "")} for (k, n), h in sorted(self.holds.items())],
                    "saver": {"active": bool(why), "why": why, "on": v["on"], "pct": v["pct"], "hotspot": v["hotspot"], "programs": chosen, "suggest": sug, "first": v["programs"] is None},
                    "alerts": s["alerts"], "menubar": s["menubar"], "awake": self.awake(s), "week": week(self.store)["days_recorded"]}

    # ---- lid closed

    def awake(self, s):
        try: answer = open(m.AWAKE_ANSWER).read().strip()
        except OSError: answer = ""
        return {"laptop": m.LAPTOP, "on": s["awake"], "helper": os.path.exists(m.AWAKE_HELPER), "state": answer if s["awake"] else ""}

    def beat(self, now):
        """The admin helper keeps the Mac awake only while this file says so and stays fresh."""
        on = self.store.settings()["awake"]
        if on or os.path.exists(m.AWAKE_FILE):
            with open(m.AWAKE_FILE + ".new", "w") as f: f.write("%s %d\n" % ("on" if on else "off", now))
            os.replace(m.AWAKE_FILE + ".new", m.AWAKE_FILE)

    def watch_lid(self):
        """Staying awake must not leave the screen unlocked: the display sleeps as usual when the lid closes, so the Mac locks as set."""
        if not (m.LAPTOP and self.store.settings()["awake"]): return
        shut = '"AppleClamshellState" = Yes' in subprocess.run(["/usr/sbin/ioreg", "-r", "-k", "AppleClamshellState", "-d", "1"], capture_output=True, text=True).stdout
        if shut and self.lid is False: subprocess.run(["/usr/bin/pmset", "displaysleepnow"], capture_output=True)
        self.lid = shut

    # ---- menu bar

    def watch_bar(self):
        on, alive = self.store.settings()["menubar"] and not os.environ.get("MONITOR_QUIET"), self.bar and self.bar.poll() is None
        if on and not alive and time.time() - self.bar_at > 60:
            self.bar_at = time.time()
            self.bar = subprocess.Popen(["/usr/bin/osascript", "-l", "JavaScript", os.path.join(m.HERE, "menubar.js"), str(m.PORT)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            self.mon.children.append(self.bar)
        elif alive and not on:
            self.bar.terminate(); self.bar.wait(); self.mon.children.remove(self.bar); self.bar, self.bar_at = None, 0
        elif self.bar and not alive:
            if self.bar in self.mon.children: self.mon.children.remove(self.bar)
            self.bar = None

    def bar_state(self):
        st, c, s = m.status(self.mon), m.cap_status(self.store), self.store.settings()
        k = 1e-6 if s["look"].get("unit") == "bytes" else 8e-6; t = lambda x: i18n.tr(x, m.language(self.store))
        rate = lambda b: "%.*f" % (0 if b * k >= 10 else 1, b * k)
        b = self.mon.boost
        return {"title": "↓ %s ↑ %s" % (rate(st["in"]), rate(st["out"])), "left": t("%s left of %g GB" % (size(c["left"]), s["cap_gb"])),
                "busy": t("Busiest: " + st["apps"][0][0] if st["apps"] and st["apps"][0][1] * 8 >= 5e4 else "Nothing much is using the internet"),
                "words": {"open": t("Open Internet Monitor"), "saver": t("Low-data mode"), "end": t("End boost of " + b["label"]) if b else ""},
                "saver": bool(self.saver(s, time.time())[0]), "boost": b["label"] if b else "",
                "held": [{"kind": k, "name": n, "text": t("Allow %s now" % n)} for k, n in sorted(self.holds)][:8]}

    # ---- alerts

    def each_minute(self, minute, now):
        a = self.store.settings()["alerts"]
        if minute % 5 == 0 or not self.seen_ready: self.find_new(now, a["new"])
        if minute % 10 == 0 and a["odd"]: self.find_odd(now)
        t = dt.datetime.fromtimestamp(now)
        if a["week"] and t.weekday() == 0 and t.hour >= 9:
            w = week(self.store, t.date() - dt.timedelta(days=1))
            if w["days_recorded"] >= 4:
                top = w["programs"][0]["name"] if w["programs"] else ""
                more = "" if w["change"] is None else ", %d%% %s than the week before" % (abs(w["change"]), "more" if w["change"] >= 0 else "less")
                notify(self.store, "week-" + w["to"], "Last week: %s%s.%s" % (size(w["total"]), more, " Most by %s." % top if top else ""))

    def find_new(self, now, tell):
        st = self.store
        first = (st.q("SELECT MIN(minute) FROM tick")[0][0] or now / 60) * 60
        have = {(a, n) for a, n in st.q("SELECT app, name FROM seen")}
        since = 0 if not have else int(now // 60) - 15
        fresh = set()
        for app, name in st.q("SELECT DISTINCT app, name FROM usage WHERE minute>=? AND source IN ('agent','net')", (since,)):
            n = names.app(app)[0]
            if app == "?": continue
            fresh.add((n, "", m.kind_of(app)))
            s = names.site(name) if name else ""
            if s and s != names.site("") and "used by many apps" not in s and n not in names.BROWSERS and m.kind_of(app) != "macos": fresh.add((n, s, ""))
        known = {a for a, _ in have}
        for n, s, kind in sorted(fresh):
            if (n, s) in have: continue
            st.q("INSERT OR IGNORE INTO seen VALUES(?,?,?)", (n, s, int(now)))
            if not have or not tell or kind == "macos": continue
            if not s and now - first > 86400: notify(st, "new-" + n, "%s used the internet for the first time." % n)
            elif s and n in known and now - first > 3 * 86400: notify(st, "site-%s-%s" % (n, s), "%s contacted %s for the first time." % (n, s), loud=False)
        self.seen_ready = True

    def find_odd(self, now):
        today = dt.date.fromtimestamp(now); first = str(today - dt.timedelta(days=14)); per = collections.defaultdict(collections.Counter)
        for day, app, b in self.store.q("SELECT day, app, SUM(inb+outb) FROM daily WHERE day>=? AND source='agent' GROUP BY 1,2", (first,)):
            per[day][names.app(app)[0]] += b
        now_day = per.pop(str(today), {})
        if len(per) < 5: return  # too little to know what is usual
        for n, b in now_day.items():
            usual = statistics.median(d[n] for d in per.values())
            if b >= 5 * usual and b >= (300e6 if usual >= 1e6 else 500e6):
                notify(self.store, "odd-%s-%s" % (today, n), "%s has used %s today, %s." % (n, size(b), "about %d times its usual %s" % (round(b / usual), size(usual)) if usual >= 1e6 else "but it usually uses almost nothing"))

    def run(self):
        last = 0
        while True:
            try:
                now = time.time(); self.tick(now); self.watch_lid(); self.watch_bar()
                b = self.mon.boost
                if b and now - b["time"] > 30 and m.boost_gone(self.mon):  # what was boosted has closed: nothing left to wait for
                    b["gone"] = b.get("gone", 0) + 1
                    if b["gone"] >= 4: m.boost_end(self.mon); notify(self.store, "boost-%d" % b["time"], "%s has closed, so the boost ended." % b["label"])
                if int(now // 60) != last:
                    last = int(now // 60); self.beat(now); self.each_minute(last, now)
            except Exception as e:
                m.log("rules:", repr(e))
            time.sleep(5)


# ---------------------------------------------------------------- a week in short

def week(store, end=None):
    end = end or dt.date.today(); start, before = end - dt.timedelta(days=6), end - dt.timedelta(days=13)
    now, old, days, old_days = collections.Counter(), collections.Counter(), collections.Counter(), set()
    for day, app, b in store.q("SELECT day, app, SUM(inb+outb) FROM daily WHERE day>=? AND day<=? AND source='agent' GROUP BY 1,2", (str(before), str(end))):
        n = names.app(app)[0]
        if day >= str(start): now[n] += b; days[day] += b
        else: old[n] += b; old_days.add(day)
    full = len(old_days) == 7 and len(days) == 7  # only whole weeks can be compared
    a = int(dt.datetime.combine(start, dt.time()).timestamp() // 60); z = int(dt.datetime.combine(end + dt.timedelta(days=1), dt.time()).timestamp() // 60)
    sites, night = collections.Counter(), collections.Counter()
    for n, b in store.q("SELECT name, SUM(inb+outb) FROM usage WHERE minute>=? AND minute<? AND source='net' GROUP BY name", (a, z)): sites[names.site(n)] += b
    off = time.localtime(a * 60).tm_gmtoff // 60
    for app, b in store.q("SELECT app, SUM(inb+outb) FROM usage WHERE minute>=? AND minute<? AND source='agent' AND (minute+?)%1440<360 GROUP BY app", (a, z, off)):
        if m.kind_of(app) != "macos": night[names.app(app)[0]] += b
    total, tips = sum(now.values()), []
    sites.pop(names.site(""), None)
    if sites and total and sites.most_common(1)[0][1] > .25 * total:
        n, b = sites.most_common(1)[0]
        tips.append({"text": "%s was %d%% of your use. A daily limit would keep it in check." % (n, min(100, 100 * b / total)), "kind": "website", "name": n, "gb": max(.1, round(b / max(1, len(days)) / 1e9 * .7, 1))})
    for n, b in night.most_common(2):
        if b > max(.05 * total, 100e6): tips.append({"text": "%s used %s between midnight and 6 AM, when you probably were not using it." % (n, size(b)), "kind": "program", "name": n, "gb": max(.1, round(now[n] / max(1, len(days)) / 1e9 * .5, 1))})
    if full:
        up = max(now, key=lambda n: now[n] - old[n], default=None)
        if up and now[up] - old[up] > max(.1 * total, 200e6): tips.append({"text": "%s grew the most: %s, up from %s." % (up, size(now[up]), size(old[up])), "kind": "program", "name": up, "gb": max(.1, round((old[up] or now[up] / 2) / 7e9, 1))})
    return {"from": str(start), "to": str(end), "total": total, "days_recorded": len(days), "before": sum(old.values()) if full else None,
            "change": round(100 * (total / max(1, sum(old.values())) - 1)) if full else None,
            "programs": [{"name": n, "bytes": b, "before": old[n] if full else None} for n, b in now.most_common(5)],
            "sites": [{"name": n, "bytes": b} for n, b in sites.most_common(5)],
            "days": [{"day": str(start + dt.timedelta(days=i)), "bytes": days.get(str(start + dt.timedelta(days=i)))} for i in range(7)], "tips": tips[:3]}


# ---------------------------------------------------------------- line problems, as a record for the provider

def outages(store, days=30, now=None):
    now = now or time.time(); a = int(now // 60) - days * 1440
    ticks = store.q("SELECT minute, line_ms, router_ms FROM tick WHERE minute>=? AND minute<? ORDER BY minute", (a, int(now // 60)))
    busy = {k for k, in store.q("SELECT minute FROM usage WHERE minute>=? AND source='agent' GROUP BY minute HAVING SUM(inb)>200000", (a,))}
    usual = statistics.median([t[1] for t in ticks if t[1] is not None] or [0]); slow = max(150, 3 * usual)

    def what(line, router, minute):
        if line is None: return "" if minute in busy else "provider" if router is not None else "home"  # data still arrived: not an outage
        return "slow" if line > slow else ""
    runs = []
    for minute, line, router in ticks:
        k = what(line, router, minute)
        if not k: continue
        if runs and runs[-1]["kind"] == k and minute - runs[-1]["last"] == 1: runs[-1]["last"] = minute; runs[-1]["ms"].append(line or 0)
        else: runs.append({"kind": k, "first": minute, "last": minute, "ms": [line or 0]})
    out = [{"kind": r["kind"], "start": r["first"] * 60, "end": (r["last"] + 1) * 60, "minutes": r["last"] - r["first"] + 1, "ms": round(max(r["ms"])) or None}
           for r in runs if r["last"] - r["first"] >= (2 if r["kind"] == "slow" else 1)]
    bad = [r for r in out if r["kind"] == "provider"]
    return {"from": (ticks[0][0] if ticks else int(now // 60)) * 60, "to": int(now), "watched": len(ticks), "usual": round(usual), "items": out[::-1][:200],
            "provider": {"count": len(bad), "minutes": sum(r["minutes"] for r in bad), "longest": max([r["minutes"] for r in bad], default=0)},
            "brief": sum(r["kind"] == "provider" and r["first"] == r["last"] for r in runs), "slow": sum(r["minutes"] for r in out if r["kind"] == "slow")}


def outages_csv(store, days):
    word = {"provider": "No answer from the internet, router working", "home": "Router or Wi-Fi not answering", "slow": "Very slow answers"}
    stamp = lambda t: time.strftime("%Y-%m-%d %H:%M", time.localtime(t))
    return "start,end,minutes,problem,highest delay ms\n" + "".join("%s,%s,%d,%s,%s\n" % (stamp(r["start"]), stamp(r["end"]), r["minutes"], '"%s"' % word[r["kind"]], r["ms"] or "") for r in outages(store, days)["items"])


# ---------------------------------------------------------------- boost: what is worth pausing, and what should finish first

PART = re.compile(r"\.(crdownload|part|partial|opdownload|aria2|download)(/|$)|/(downloads|\.?cache|tmp)/.*\.(zip|dmg|pkg|iso|tar|t?gz|xz|mp4|mkv|mov)$", re.I)


def writing(pids):
    """{pid: [(path, bytes written, full size or 0)]}: larger files these processes are writing now"""
    out, pid, f = collections.defaultdict(list), None, {}
    try: lines = subprocess.run(["/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(map(str, pids)), "-d", "0-9999", "-Ffatsn"], capture_output=True, text=True, errors="replace", timeout=4).stdout.splitlines() if pids else []
    except (OSError, subprocess.TimeoutExpired): return out
    for l in lines:
        k, v = l[:1], l[1:]
        if k == "p": pid = int(v)
        elif k == "f": f = {}
        elif k == "n" and f.get("t") == "REG" and f.get("a") in ("w", "u"):
            # A downloader that reserves the full size first shows its progress: reserved size against what is really on disk.
            try: st = os.stat(v); real, full = st.st_blocks * 512, st.st_size
            except OSError: real = full = int(f.get("s") or 0)
            if full >= 5e6: out[pid].append((v, min(real, full), full if real < full * .98 else 0))
        else: f[k] = v
    return out


def advise(mon, rows, groups, rates, now=None):
    """{program: {do: keep|care|ok, why}}. Only signs that can be seen from outside, so the words say how sure it is."""
    now, out = now or time.time(), {}
    busy = {n: [p for p in groups[n] if p in rows] for n in groups if rates[n] * 8 >= 5e3}
    files = writing([p for ps in busy.values() for p in ps][:400])
    live = [s for s in list(mon.live) if s[0] > now - 120]
    per = {n: [0.0] * 120 for n in busy}
    for s in live:
        i = 119 - min(119, max(0, int(now - s[0])))
        for app, b in s[3].items():
            n = names.app(app)[0]
            if n in per: per[n][i] += b
    talk = collections.defaultdict(lambda: [0, 0])
    for t, dev, _, i, o, app in list(mon.recent):
        if dev == "mac" and t > now - 60: x = talk[names.app(app)[0]]; x[0] += i; x[1] += o
    for n, pids in busy.items():
        smooth = [sum(per[n][i:i + 10]) / 10 for i in range(0, 120, 10)]; peak, cur = max(smooth[:-1], default=0), smooth[-1]
        i, o = talk[n]; mine = [f for p in pids for f in files.get(p, ()) if PART.search(f[0]) or f[2] or m.kind_of(rows[p]["app"], rows[p]["path"]) == "tool"]
        part = max((f for f in mine if f[2]), key=lambda f: f[2], default=None); big = max(mine, key=lambda f: f[1], default=None)
        young = min((now - rows[p]["started"] for p in pids), default=1e9)
        if part:
            done, left = part[1] / part[2], (part[2] - part[1]) / max(1, rates[n])
            name = os.path.basename(part[0])[:50]
            near = done >= .8 or left < 180
            out[n] = {"do": "keep" if near else "care", "done": round(done * 100), "why": "%s is %d%% downloaded%s" % (name, done * 100, ", about %s left" % ("%d min" % max(1, round(left / 60)) if left >= 60 else "a minute") if left < 7200 else "")}
        elif min(i, o) * 8 / 60 >= 15e4 and min(i, o) > .3 * max(i, o): out[n] = {"do": "keep", "why": "Looks like a call: it sends and receives steadily"}
        elif peak * 8 >= 1e6 and 0 < cur < .25 * peak: out[n] = {"do": "keep", "why": "May be finishing: it slowed to %d%% of its top speed" % max(1, 100 * cur / peak)}
        elif big: out[n] = {"do": "care", "why": "Downloading %s, %s so far. Pausing may interrupt it" % (os.path.basename(big[0].rstrip("/"))[:50], size(big[1]))}
        elif all(m.kind_of(rows[p]["app"], rows[p]["path"]) == "tool" for p in pids) and young < 600 and len(pids) <= 3:
            out[n] = {"do": "keep", "why": "Short job, started %s ago. These usually finish by themselves" % ("%d min" % (young // 60) if young >= 60 else "a moment")}
        elif SYNC.search(n): out[n] = {"do": "ok", "why": "Good to pause: it catches up by itself later"}
    return out
