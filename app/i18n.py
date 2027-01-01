# SPDX-License-Identifier: GPL-3.0-or-later
"""Languages. Each file in locales/ is one language: English text on the left, its translation on the right.

The page (index.html) and this file read the same format, so notifications and the menu bar speak the chosen language too.
{n}, {n2}... stand for a number, other {names} for any text. A translation may be a list of plural forms, see locales/README.md."""
import functools, json, os, re, subprocess

FOLDER = os.path.join(os.path.dirname(os.path.abspath(__file__)), "locales")
ENGLISH = {"code": "en", "name": "English", "dir": "ltr", "strings": {}}


@functools.lru_cache(maxsize=None)
def load(code):
    if code == "en" or not re.fullmatch(r"[a-z]{2,3}(-[A-Za-z]{2,4})?", str(code)): return ENGLISH
    try:
        with open(os.path.join(FOLDER, code + ".json"), encoding="utf-8") as f: return {**json.load(f), "code": code}
    except (OSError, ValueError): return ENGLISH


@functools.lru_cache(maxsize=None)
def languages():
    """[{code, name}] of every language there is a file for"""
    found = sorted(f[:-5] for f in (os.listdir(FOLDER) if os.path.isdir(FOLDER) else ()) if f.endswith(".json"))
    return [{"code": "en", "name": "English"}] + [{"code": c, "name": load(c)["name"]} for c in found if load(c) is not ENGLISH]


@functools.lru_cache(maxsize=None)
def system():
    """The first language chosen in macOS that we have"""
    try: out = subprocess.run(["/usr/bin/defaults", "read", "-g", "AppleLanguages"], capture_output=True, text=True, timeout=4).stdout
    except (OSError, subprocess.TimeoutExpired): return "en"
    have = {l["code"] for l in languages()}
    return next((c for c in re.findall(r"\b([a-z]{2,3})(?:-[A-Za-z-]+)?\b", out) if c in have), "en")


@functools.lru_cache(maxsize=None)
def _compiled(code):
    exact, patterns = {}, []
    for keys, value in load(code)["strings"].items():
        for key in keys.split("||"):
            if "{" not in key: exact[key] = value; continue
            rx = "".join("(?P<%s>%s)" % (p, r"[\d.,]+" if re.fullmatch(r"n\d*", p) else ".+?") if i % 2 else re.escape(p)
                         for i, p in enumerate(re.split(r"\{(\w+)\}", key)))
            patterns.append((-len(re.sub(r"\{\w+\}", "", key)), re.compile(rx, re.S), value))
    return exact, sorted(patterns, key=lambda p: p[0])


def tr(text, code):
    """The text in that language, or as it is where there is no translation."""
    if load(code) is ENGLISH or not re.search("[A-Za-z]", text): return text
    exact, patterns = _compiled(code)
    if text in exact: return exact[text]
    for _, rx, value in patterns:
        m = rx.fullmatch(text)
        if m and not any(re.search(r"[.!?] [A-Z]", x) for x in m.groups()):
            if isinstance(value, dict): value = value["other"]
            def part(x):
                t = tr(m[x[1]], code); return "\u2068%s\u2069" % t if re.search("[A-Za-z]", t) else t  # keeps a Latin name in one piece
            return re.sub(r"\{(\w+)\}", part, value)
    if text[0].isupper() and text[0].lower() + text[1:] in exact: return exact[text[0].lower() + text[1:]]
    parts = re.split(r"(?<=[.!?]) (?=[A-Z])", text)
    if len(parts) > 1: return " ".join(tr(p, code) for p in parts)
    return tr(text[:-1], code) + "." if text.endswith(".") and tr(text[:-1], code) != text[:-1] else text
