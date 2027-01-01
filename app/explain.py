# SPDX-License-Identifier: GPL-3.0-or-later
"""Says what is behind a running process: which tool or script it is, in which folder, what started it, and what it serves."""
import functools, json, os, plistlib, re, subprocess

HOME = os.path.expanduser("~")
RUNNER = re.compile(r"/?(python|node|ruby|java|bun|deno)[\d.]*$", re.I)
PASS_THROUGH = {"zsh", "-zsh", "bash", "-bash", "sh", "login", "npm", "npx", "pnpm", "yarn", "env", "caffeinate", "make", "uv", "uvx", "sudo"}


def run(*cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, errors="replace", timeout=6).stdout
    except (OSError, subprocess.TimeoutExpired):
        return ""


def clean(text, most=160):
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()[:most]


def short(path):
    return "~" + path[len(HOME):] if path == HOME or path.startswith(HOME + "/") else path


def lsof(pids, *what):
    """{pid: [names]}"""
    out, pid = {}, None
    for l in run("/usr/sbin/lsof", "-nP", "-a", "-p", ",".join(map(str, pids)), *what, "-Fn").splitlines() if pids else ():
        if l[0] == "p": pid = int(l[1:])
        elif l[0] == "n": out.setdefault(pid, []).append(l[1:])
    return out


def script_of(args, cwd):
    """The script file an interpreter was told to run. Later arguments are never used: they can hold passwords."""
    words = args.split(" ")[1:60]
    for i, w in enumerate(words):
        if w == "-m" and i + 1 < len(words):
            return "", words[i + 1]
        if not w or w.startswith("-") or words[i - 1] in ("-r", "--require", "--import", "--loader", "--experimental-loader") and i:
            continue
        for j in range(i + 1, min(i + 7, len(words)) + 1):  # folders may contain spaces
            p = os.path.join(cwd or "/", " ".join(words[i:j]))
            if os.path.isfile(p):
                return os.path.realpath(p), ""
    return "", ""


def package(path):
    """(name, its own description) of the JavaScript package a script belongs to"""
    folder = os.path.dirname(path)
    for _ in range(8):
        if folder in (HOME, "/", "/tmp", "/private/tmp"):
            break
        f = os.path.join(folder, "package.json")
        try:
            if os.path.getsize(f) < 300000:
                with open(f) as h: d = json.load(h)
                if isinstance(d, dict) and d.get("name"):
                    return clean(d["name"], 60), clean(d.get("description") or "")
        except (OSError, ValueError):
            pass
        folder = os.path.dirname(folder)
    return "", ""


@functools.lru_cache(maxsize=500)
def category(path):
    """What kind of app its maker says it is"""
    try:
        with open(path.split(".app/")[0] + ".app/Contents/Info.plist", "rb") as f:
            c = plistlib.load(f).get("LSApplicationCategoryType") or ""
    except Exception:  # any damaged file: there is simply no description
        return ""
    c = clean(c, 60).replace("public.app-category.", "").replace("-", " ")
    return c.capitalize() + " app" if c else ""


@functools.lru_cache(maxsize=500)
def manual(name):
    """One line from the manual pages built into macOS"""
    if not re.fullmatch(r"[\w.+-]{2,60}", name) or name[0] == "-":
        return ""
    for l in run("/usr/bin/man", "-f", name).splitlines():
        m = re.match(r"(\S+?)\(\w+\)\s+- (.+)", l)
        if m and m[1].lower() == name.lower():
            return clean(m[2][0].upper() + m[2][1:])
    return ""


def explain(rows, pids, deep=False):
    """{pid: {title, what, folder, by, ports, temp, auto, orphan}} for the processes in `pids`"""
    pids = [p for p in pids if p in rows]
    cwd, listen = lsof(pids, "-d", "cwd"), lsof(pids, "-iTCP", "-sTCP:LISTEN")
    jobs = {int(f[0]): f[2] for f in (l.split("\t") for l in run("/bin/launchctl", "list").splitlines()) if len(f) == 3 and f[0].isdigit()}
    out = {}
    for pid in pids:
        r, base = rows[pid], os.path.basename(rows[pid]["path"])
        folder = (cwd.get(pid) or [""])[0]
        title, what, temp = r["proc"], "", False
        if RUNNER.search(r["path"]):
            path, module = script_of(r.get("args", ""), folder)
            pkg, about = package(path) if path else ("", "")
            temp = bool(re.search(r"/(T|tmp)/", path))
            title = module or (os.path.basename(path) if temp or not pkg else pkg if "/node_modules/" in path else "%s (%s)" % (pkg, os.path.basename(path))) or base
            what = about or ("A temporary script that another tool created" if temp else "")
        elif deep:
            what = manual(base)
        # Shells and package managers only pass the work on, so look past them to what really started it.
        up, seen = r["ppid"], set()
        while up in rows and up > 1 and up not in seen and (os.path.basename(rows[up]["path"]) in PASS_THROUGH or rows[up]["name"] == r["name"]):
            seen.add(up); up = rows[up]["ppid"]
        job = next((jobs[p] for p in [pid, *seen] if p in jobs), "")
        ports = sorted({int(n.rsplit(":", 1)[1]) for n in listen.get(pid, ()) if n.rsplit(":", 1)[1].isdigit()})
        out[pid] = {"title": clean(title, 90), "what": what, "folder": short(folder) if folder not in ("", "/", HOME) else "",
                    "by": rows[up]["name"] if up in rows and up > 1 else "", "ports": ports[:6], "temp": temp,
                    "auto": bool(job) and not job.startswith("application."),
                    "orphan": up == 1 and not job and not r["main"] and not r["extra"] and bool(RUNNER.search(r["path"]))}
    return out
