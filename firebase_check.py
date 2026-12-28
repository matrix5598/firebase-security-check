#!/usr/bin/env python3
"""
firebase-security-check
Scan a Firebase project folder for the security holes that show up again and again in
apps built fast or generated with AI: open Firestore/Storage/RTDB rules, expired test
mode rules, leaked service accounts, committed .env files and secret keys in client code.

Usage:
  python3 firebase_check.py [path]          # default: current folder
  python3 firebase_check.py . --json        # JSON output (for CI)
  python3 firebase_check.py . --fail-on warning   # exit 1 on warnings too

Exit code: 0 = no critical findings, 1 = critical findings (or warnings with --fail-on warning)
Read-only, offline, no dependencies. macOS, Linux and Windows. By Genzlabs, https://genzlabs.de (MIT license)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import stat
import subprocess
import sys
from datetime import datetime

__version__ = "1.1.0"

SKIP_DIRS = {"node_modules", ".git", "build", "dist", ".next", ".dart_tool", "Pods", ".gradle",
             "vendor", "__pycache__", ".venv", "venv", "coverage", ".firebase", "ios/Pods"}
TEXT_EXT = {".js", ".ts", ".jsx", ".tsx", ".mjs", ".cjs", ".dart", ".json", ".env", ".yaml", ".yml",
            ".rules", ".swift", ".kt", ".java", ".py", ".html", ".vue", ".svelte", ".plist", ".xml", ""}
MAX_BYTES = 1_500_000
PRIVATE_COLLECTIONS = ("users", "orders", "payments", "messages", "chats", "profiles", "invoices",
                       "customers", "subscriptions", "admins", "private")

SECRET_PATTERNS = [
    ("Stripe live secret key", re.compile(r"sk_live_[0-9a-zA-Z]{16,}")),
    ("Stripe restricted key", re.compile(r"rk_live_[0-9a-zA-Z]{16,}")),
    ("OpenAI API key", re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{30,}")),
    ("Anthropic API key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{30,}")),
    ("Private key block", re.compile(r"-----BEGIN (?:[A-Z0-9]+ )*PRIVATE KEY(?: BLOCK)?-----")),
    ("Stripe webhook secret", re.compile(r"whsec_[0-9a-zA-Z]{24,}")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|\bgithub_pat_[A-Za-z0-9_]{60,}")),
    ("Slack token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{20,}")),
    ("SendGrid API key", re.compile(r"\bSG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}\b")),
    ("Google OAuth client secret", re.compile(r"\bGOCSPX-[A-Za-z0-9_-]{28}\b")),
    ("Supabase/JWT service role key", re.compile(r"(?i)service_?role[\w\"' ]{0,20}[:=]\s*['\"]eyJ[A-Za-z0-9_-]{20,}\.")),
    ("AWS secret access key", re.compile(r"(?i)aws_secret_access_key\s*[:=]\s*['\"]?[A-Za-z0-9/+]{40}")),
    ("Generic secret assignment", re.compile(r"(?i)\b(?:secret|private)_?key\s*[:=]\s*['\"][A-Za-z0-9_\-/+=]{24,}['\"]")),
]
CLIENT_HINT = re.compile(r"initializeApp\s*\(|firebaseConfig|NEXT_PUBLIC_|VITE_|EXPO_PUBLIC_")


class Report:
    def __init__(self) -> None:
        self.findings: list[dict] = []

    def add(self, level: str, file: str, line: int | None, msg: str, fix: str) -> None:
        self.findings.append({"level": level, "file": file, "line": line, "problem": msg, "fix": fix})

    def count(self, level: str) -> int:
        return sum(1 for f in self.findings if f["level"] == level)


def mask(s: str) -> str:
    return s[:4] + "…" if len(s) > 4 else "…"


def walk(root: str):
    for dirpath, dirnames, filenames in os.walk(root):  # does not follow directory symlinks
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d in (".github",)]
        for name in filenames:
            yield os.path.join(dirpath, name)


def read(path: str) -> str | None:
    """Read a regular file. Symlinks, FIFOs and devices are skipped (a repo could link /dev/zero)."""
    try:
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read(MAX_BYTES)
    except OSError:
        return None


def safe_text(s: object) -> str:
    """Remove terminal control characters so file names cannot fake the report."""
    return re.sub(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u202a-\u202e\u2066-\u2069]", "?", str(s))


def short_scope(scope: str) -> str:
    return re.sub(r"^/databases/\{\w+\}/documents|^/b/\{\w+\}/o", "", scope) or "/"


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def strip_comments(rules: str) -> str:
    # keep string literals intact, replace comments by the same number of newlines
    out, i, n = [], 0, len(rules)
    while i < n:
        c = rules[i]
        if c in "'\"":
            j = i + 1
            while j < n and rules[j] != c and rules[j] != "\n":
                j += 2 if rules[j] == "\\" else 1
            out.append(rules[i:j + 1])
            i = j + 1
        elif rules.startswith("//", i):
            j = rules.find("\n", i)
            i = n if j < 0 else j
        elif rules.startswith("/*", i):
            j = rules.find("*/", i + 2)
            j = n if j < 0 else j + 2
            out.append("\n" * rules.count("\n", i, j))
            i = j
        else:
            out.append(c)
            i += 1
    return "".join(out)


MATCH_RE = re.compile(r"match\s+((?:[^\s{}]|\{[^{}]*\})+)\s*\{")
ALLOW_RE = re.compile(r"\ballow\s+([a-z][a-z, ]*?)\s*(?::\s*if\b\s*(.*?))?\s*(?:;|(?=\n\s*(?:allow\b|match\b|function\b|\}))|(?=\}))",
                      re.S)
FUNC_RE = re.compile(r"function\s+(\w+)\s*\(\s*\)\s*\{\s*return\s+(.*?);?\s*\}", re.S)
AUTH_PART = re.compile(r"request\.auth(?:\.uid)?\s*!=\s*null|null\s*!=\s*request\.auth(?:\.uid)?|"
                       r"request\.auth\.token\.email_verified(?:\s*==\s*true)?|"
                       r"request\.auth\.token\.firebase\.sign_in_provider\s*!=\s*['\"]anonymous['\"]")
RECURSIVE = re.compile(r"\{\w+=\*\*\}")


def allow_scopes(body: str):
    """Yield (match_offset, ops, condition, full_scope) with the scope built from nested match blocks."""
    headers = {m.start(): m for m in MATCH_RE.finditer(body)}
    allows = {m.start(): m for m in ALLOW_RE.finditer(body)}
    stack: list[str | None] = []
    i, n = 0, len(body)
    while i < n:
        if i in headers:
            m = headers[i]
            stack.append(m.group(1))
            i = m.end()
            continue
        if i in allows:
            m = allows[i]
            scope = "".join(p for p in stack if p) or "?"
            yield m.start(), m.group(1), m.group(2), scope
            i = m.end()
            continue
        c = body[i]
        if c == "{":
            stack.append(None)
        elif c == "}" and stack:
            stack.pop()
        i += 1


def simplify(cond: str, funcs: dict[str, str]) -> str:
    c = " ".join(cond.split())
    for _ in range(3):  # inline argument-free helper functions such as isSignedIn()
        c2 = re.sub(r"\b(\w+)\(\s*\)", lambda m: "(" + funcs[m.group(1)] + ")" if m.group(1) in funcs else m.group(0), c)
        if c2 == c:
            break
        c = c2
    while c.startswith("(") and c.endswith(")") and balanced(c[1:-1]):
        c = c[1:-1].strip()
    return c


def balanced(s: str) -> bool:
    depth = 0
    for ch in s:
        depth += (ch == "(") - (ch == ")")
        if depth < 0:
            return False
    return depth == 0


def top_level(cond: str, op: str) -> list[str]:
    parts, depth, cur, i = [], 0, [], 0
    while i < len(cond):
        ch = cond[i]
        depth += (ch == "(") - (ch == ")")
        if depth == 0 and cond.startswith(op, i):
            parts.append("".join(cur).strip())
            cur, i = [], i + len(op)
            continue
        cur.append(ch)
        i += 1
    parts.append("".join(cur).strip())
    return parts


def always_true(cond: str) -> bool:
    for part in top_level(cond, "||"):
        p = part.strip()
        while p.startswith("(") and p.endswith(")") and balanced(p[1:-1]):
            p = p[1:-1].strip()
        if p == "true" or re.fullmatch(r"(\w+|\d+|'[^']*'|\"[^\"]*\")\s*==\s*\1", p) or \
                re.fullmatch(r"!\s*false", p):
            return True
        ands = top_level(p, "&&")
        if len(ands) > 1 and all(always_true(a) for a in ands):
            return True
    return False


def auth_only(cond: str) -> bool:
    parts = top_level(cond, "&&")
    return all(AUTH_PART.fullmatch(p.strip("() ")) for p in parts)


def check_rules(path: str, rel: str, text: str, rep: Report) -> None:
    body = strip_comments(text)
    funcs = {m.group(1): " ".join(m.group(2).split()) for m in FUNC_RE.finditer(body)}
    for pos, ops_raw, cond_raw, scope in allow_scopes(body):
        ops = ops_raw.replace(" ", "")
        cond = simplify(cond_raw or "true", funcs)
        ln = line_of(body, pos)
        writes = any(o in ops for o in ("write", "create", "update", "delete"))
        recursive = bool(RECURSIVE.search(scope))
        private = any(re.search(r"/" + c + r"(/|$|\{)", scope.lower()) for c in PRIVATE_COLLECTIONS)
        if always_true(cond):
            level = "critical" if writes or recursive or private else "warning"
            what = "without any condition" if cond == "true" else f"with a condition that is always true (`{cond[:60]}`)"
            rep.add(level, rel, ln, f"`allow {ops}` {what} on {short_scope(scope)}",
                    "Require auth and ownership, e.g. `allow read, write: if request.auth != null && request.auth.uid == userId;`")
        elif re.search(r"request\.time\s*<\s*timestamp\.date\(", cond):
            dm = re.search(r"timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})", cond)
            until, expired = "a fixed date", False
            if dm:
                y, mo, d = map(int, dm.groups())
                try:
                    expired = datetime(y, mo, d) < datetime.now()
                    until = f"{y}-{mo:02d}-{d:02d}"
                except ValueError:
                    pass
            rep.add("critical", rel, ln,
                    f"Test-mode rule (open to everyone until {until}){', already expired, app is probably broken' if expired else ''}",
                    "Replace test mode with real rules per collection before launch.")
        elif auth_only(cond) and (recursive or (private and not writes)):
            verb = "write" if writes else "read"
            rep.add("critical", rel, ln,
                    f"Any signed-in user can {verb} everything under {short_scope(scope)} (and anyone can create an account)",
                    "Check ownership: `request.auth.uid == resource.data.ownerId` (read/update/delete) and "
                    "`request.resource.data.ownerId == request.auth.uid` (create).")
        elif writes and auth_only(cond):
            rep.add("warning", rel, ln, f"Writes on {short_scope(scope)} only check that a user is signed in, not who owns the data",
                    "Add an ownership check against request.auth.uid.")
    if (rel.endswith("storage.rules") or "firebase.storage" in body) and "request.resource.size" not in body \
            and re.search(r"allow\s+[a-z, ]*(write|create|update)", body):
        rep.add("warning", rel, None, "Storage uploads have no file size limit",
                "Add `request.resource.size < 10 * 1024 * 1024 && request.resource.contentType.matches('image/.*')`.")


def check_rtdb(rel: str, text: str, rep: Report) -> None:
    try:
        data = json.loads(strip_comments(text))
    except Exception:
        rep.add("warning", rel, None, "Realtime Database rules could not be parsed, they were NOT checked",
                "Fix the JSON syntax (the Firebase CLI would reject it too) and run the check again.")
        return
    rules = data.get("rules", {}) if isinstance(data, dict) else {}

    def walk_rules(node, path):
        if not isinstance(node, dict):
            return
        for k in (".read", ".write"):
            v = node.get(k)
            if v is None:
                continue
            expr = " ".join(str(v).split()).lower()
            shown = path or "/"
            if v is True or expr == "true" or always_true(expr):
                level = "critical" if not path or k == ".write" or "$" in path or \
                    any(c in path.lower() for c in PRIVATE_COLLECTIONS) else "warning"
                rep.add(level, rel, None, f"Realtime Database `{k}` is true at {shown}: "
                        + ("the whole database is public" if not path else "this path is public"),
                        "Set it to false and open only specific paths with auth checks.")
            elif re.fullmatch(r"auth\s*!=\s*null|auth\.uid\s*!=\s*null|null\s*!=\s*auth", expr) and \
                    (not path or k == ".write" and path.count("/") <= 1):
                rep.add("critical" if not path else "warning", rel, None,
                        f"Realtime Database `{k}` at {shown} only checks that a user is signed in",
                        "Compare with the owner: `\"$uid\": {\".write\": \"auth != null && auth.uid == $uid\"}`.")
        for k, v in node.items():
            if not k.startswith("."):
                walk_rules(v, f"{path}/{k}")

    walk_rules(rules, "")


def tracked_files(root: str) -> set[str]:
    try:
        # an untrusted repo can set core.fsmonitor to a command: disable it and hooks
        out = subprocess.run(["git", "-c", "core.fsmonitor=false", "-c", "core.hooksPath=" + os.devnull,
                              "-C", root, "ls-files"], capture_output=True, text=True, timeout=10)
        if out.returncode == 0:
            return {os.path.normpath(p) for p in out.stdout.splitlines()}
    except Exception:
        pass
    return set()


def scan(root: str) -> Report:
    rep = Report()
    root = os.path.abspath(root)
    tracked = tracked_files(root)
    in_git = bool(tracked)
    found_rules = False
    rtdb_files = set()
    fj = read(os.path.join(root, "firebase.json"))
    if fj:
        try:
            conf = json.loads(fj)
            dbs = conf.get("database") if isinstance(conf, dict) else None
            for db in (dbs if isinstance(dbs, list) else [dbs]):
                if isinstance(db, dict) and isinstance(db.get("rules"), str):
                    rtdb_files.add(os.path.normpath(db["rules"]))
        except ValueError:
            rep.add("warning", "firebase.json", None, "firebase.json could not be parsed",
                    "Fix the JSON syntax so the rule files it points to can be checked.")
    app_check = False
    has_client_config = False

    for path in walk(root):
        rel = os.path.relpath(path, root)
        name = os.path.basename(path)
        ext = os.path.splitext(name)[1].lower()
        if ext not in TEXT_EXT and not name.startswith(".env"):
            continue
        text = read(path)
        if text is None:
            continue

        if name in ("firestore.rules", "storage.rules") or name.endswith(".rules"):
            found_rules = True
            check_rules(path, rel, text, rep)
        if name == "database.rules.json" or os.path.normpath(rel) in rtdb_files:
            found_rules = True
            check_rtdb(rel, text, rep)

        if "initializeAppCheck" in text or "FirebaseAppCheck" in text or "firebase_app_check" in text:
            app_check = True
        if CLIENT_HINT.search(text):
            has_client_config = True

        if ext == ".json" and re.search(r"[\"']type[\"']\s*:\s*[\"']service_account[\"']", text) and "private_key" in text:
            committed = (not in_git) or (os.path.normpath(rel) in tracked)
            rep.add("critical", rel, None,
                    "Service account key file in the project" + (" and tracked by git" if in_git and committed else ""),
                    "Delete it from the repo AND git history, then rotate the key in Google Cloud > IAM > Service Accounts.")
            continue

        if name.startswith(".env") and name not in (".env.example", ".env.sample", ".env.template"):
            if in_git and os.path.normpath(rel) in tracked:
                rep.add("critical", rel, None, ".env file is committed to git",
                        "Run `git rm --cached " + rel + "`, add it to .gitignore and rotate every key inside.")

        is_client = bool(CLIENT_HINT.search(text)) or "/public/" in rel.replace("\\", "/") or ext in (".dart", ".swift", ".kt", ".jsx", ".tsx", ".vue", ".svelte", ".html")
        for label, pat in SECRET_PATTERNS:
            for m in pat.finditer(text):
                if name.endswith((".example", ".sample")) or "example" in rel.lower() and "your" in m.group(0).lower():
                    continue
                level = "critical" if is_client or (in_git and os.path.normpath(rel) in tracked) else "warning"
                rep.add(level, rel, line_of(text, m.start()), f"{label} found ({mask(m.group(0))})",
                        "Move it to server-side secrets (Secret Manager / functions config), remove from code and git history, rotate it.")
                break

        if ext in (".js", ".ts") and "functions" in rel.replace("\\", "/").split("/")[0:2]:
            for m in re.finditer(r"(?:req\.body|request\.data|data)\.(amount|price|total|role|isAdmin|admin)\b", text):
                rep.add("warning", rel, line_of(text, m.start()),
                        f"Cloud Function trusts `{m.group(1)}` sent by the client",
                        "Look up prices/roles on the server (Firestore/Stripe), never trust client values.")
                break

    if not found_rules:
        rep.add("warning", "-", None, "No firestore.rules / storage.rules found in this folder",
                "Run `firebase init firestore storage` so rules live in git and get reviewed, or check them in the console.")
    if has_client_config and not app_check:
        rep.add("warning", "-", None, "Firebase App Check is not used",
                "Enable App Check (reCAPTCHA Enterprise / DeviceCheck / Play Integrity) to block abuse of your backend.")
    if has_client_config:
        rep.add("ok", "-", None, "Firebase web `apiKey` in client code is fine: it is an identifier, not a secret.",
                "Still restrict the key to your domains/apps in Google Cloud > Credentials.")
    return rep


def print_report(rep: Report, root: str) -> None:
    R, Y, G, B, X = "\033[31m", "\033[33m", "\033[32m", "\033[1m", "\033[0m"
    win_plain = os.name == "nt" and not (os.environ.get("WT_SESSION") or os.environ.get("TERM"))
    if not sys.stdout.isatty() or os.environ.get("NO_COLOR") or win_plain:
        R = Y = G = B = X = ""
    print(f"\n{B}FIREBASE SECURITY CHECK{X}  {os.path.abspath(root)}")
    print(f"{R}Critical: {rep.count('critical')}{X}   {Y}Warnings: {rep.count('warning')}{X}   {G}OK: {rep.count('ok')}{X}\n")
    for level, color, title in (("critical", R, "CRITICAL"), ("warning", Y, "WARNINGS"), ("ok", G, "OK")):
        items = [f for f in rep.findings if f["level"] == level]
        if not items:
            continue
        print(f"{color}{B}{title}{X}")
        for i, f in enumerate(items, 1):
            loc = safe_text(f["file"]) + (f":{f['line']}" if f["line"] else "")
            print(f"  {i}. {loc}  {safe_text(f['problem'])}")
            print(f"     Fix: {f['fix']}")
        print()
    if rep.count("critical") == 0 and rep.count("warning") == 0:
        print(f"{G}No obvious holes found.{X} Automated checks cannot see everything (logic bugs, function auth, payment flows).\n")
    print("Want a human review of rules, Cloud Functions and payments? https://genzlabs.de/en/services/")
    print("Free Claude Code skills (incl. this check as a skill): https://github.com/matrix5598/claude-code-skills-free\n")


def main() -> None:
    for stream in (sys.stdout, sys.stderr):  # Windows consoles: never crash on "…"
        try:
            stream.reconfigure(errors="replace")
        except (AttributeError, ValueError):
            pass
    ap = argparse.ArgumentParser(description="Scan a Firebase project for common security holes.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--version", action="version", version=f"firebase-security-check {__version__}")
    ap.add_argument("--fail-on", choices=["critical", "warning"], default="critical")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        print(f"Not a folder: {a.path}")
        sys.exit(2)
    rep = scan(a.path)
    if a.json:
        print(json.dumps({"version": __version__, "critical": rep.count("critical"), "warnings": rep.count("warning"), "findings": rep.findings}, indent=2))
    else:
        print_report(rep, a.path)
    bad = rep.count("critical") + (rep.count("warning") if a.fail_on == "warning" else 0)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
