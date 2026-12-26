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
Read-only, offline, no dependencies. By Genzlabs, https://genzlabs.de (MIT license)
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from datetime import datetime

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
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC )?PRIVATE KEY-----")),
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
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".") or d in (".github",)]
        for name in filenames:
            yield os.path.join(dirpath, name)


def read(path: str) -> str | None:
    try:
        if os.path.getsize(path) > MAX_BYTES:
            return None
        with open(path, "r", encoding="utf-8", errors="ignore") as fh:
            return fh.read()
    except OSError:
        return None


def line_of(text: str, idx: int) -> int:
    return text.count("\n", 0, idx) + 1


def strip_comments(rules: str) -> str:
    rules = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), rules, flags=re.S)
    return re.sub(r"//[^\n]*", "", rules)


def check_rules(path: str, rel: str, text: str, rep: Report) -> None:
    body = strip_comments(text)
    # allow ...: if true;  or  allow ...;  (no condition)
    for m in re.finditer(r"allow\s+([a-z, ]+?)\s*(?::\s*if\s+(.+?))?;", body, flags=re.S):
        ops = m.group(1).replace(" ", "")
        cond = (m.group(2) or "true").strip()
        ln = line_of(body, m.start())
        writes = any(o in ops for o in ("write", "create", "update", "delete"))
        context = body[max(0, m.start() - 400):m.start()]
        match_paths = re.findall(r"match\s+(/[^\s{]+)", context)
        scope = match_paths[-1] if match_paths else "?"
        if cond == "true":
            level = "critical" if writes or "{document=**}" in scope or "{allPaths=**}" in scope else "warning"
            if not writes and any(c in scope.lower() for c in PRIVATE_COLLECTIONS):
                level = "critical"
            rep.add(level, rel, ln, f"`allow {ops}` without any condition on {scope}",
                    "Require auth and ownership, e.g. `allow read, write: if request.auth != null && request.auth.uid == userId;`")
        elif re.search(r"request\.time\s*<\s*timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})", cond):
            y, mo, d = map(int, re.search(r"timestamp\.date\(\s*(\d{4})\s*,\s*(\d{1,2})\s*,\s*(\d{1,2})", cond).groups())
            expired = datetime(y, mo, d) < datetime.now()
            rep.add("critical", rel, ln,
                    f"Test-mode rule (open to everyone until {y}-{mo:02d}-{d:02d}){' — already expired, app is probably broken' if expired else ''}",
                    "Replace test mode with real rules per collection before launch.")
        elif writes and re.fullmatch(r"request\.auth\s*!=\s*null", cond) and ("{document=**}" in scope or "{allPaths=**}" in scope):
            rep.add("critical", rel, ln, f"Any signed-in user can write everything under {scope}",
                    "Check ownership: `request.auth.uid == resource.data.ownerId` (update/delete) and `request.resource.data.ownerId == request.auth.uid` (create).")
        elif writes and re.fullmatch(r"request\.auth\s*!=\s*null", cond):
            rep.add("warning", rel, ln, f"Writes on {scope} only check that a user is signed in, not who owns the data",
                    "Add an ownership check against request.auth.uid.")
    if rel.endswith("storage.rules") and "request.resource.size" not in body and re.search(r"allow\s+[a-z, ]*write", body):
        rep.add("warning", rel, None, "Storage uploads have no file size limit",
                "Add `request.resource.size < 10 * 1024 * 1024 && request.resource.contentType.matches('image/.*')`.")


def check_rtdb(rel: str, text: str, rep: Report) -> None:
    try:
        data = json.loads(text)
    except Exception:
        return
    rules = data.get("rules", {})
    for k in (".read", ".write"):
        if rules.get(k) in (True, "true"):
            rep.add("critical", rel, None, f"Realtime Database root `{k}` is true: the whole database is public",
                    "Set root rules to false and open only specific paths with auth checks.")


def tracked_files(root: str) -> set[str]:
    try:
        out = subprocess.run(["git", "-C", root, "ls-files"], capture_output=True, text=True, timeout=10)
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
        if name == "database.rules.json":
            found_rules = True
            check_rtdb(rel, text, rep)

        if "initializeAppCheck" in text or "FirebaseAppCheck" in text or "firebase_app_check" in text:
            app_check = True
        if CLIENT_HINT.search(text):
            has_client_config = True

        if ext == ".json" and '"type": "service_account"' in text.replace("'", '"') and '"private_key"' in text:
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
    if not sys.stdout.isatty():
        R = Y = G = B = X = ""
    print(f"\n{B}FIREBASE SECURITY CHECK{X}  {os.path.abspath(root)}")
    print(f"{R}Critical: {rep.count('critical')}{X}   {Y}Warnings: {rep.count('warning')}{X}   {G}OK: {rep.count('ok')}{X}\n")
    for level, color, title in (("critical", R, "CRITICAL"), ("warning", Y, "WARNINGS"), ("ok", G, "OK")):
        items = [f for f in rep.findings if f["level"] == level]
        if not items:
            continue
        print(f"{color}{B}{title}{X}")
        for i, f in enumerate(items, 1):
            loc = f["file"] + (f":{f['line']}" if f["line"] else "")
            print(f"  {i}. {loc}  {f['problem']}")
            print(f"     Fix: {f['fix']}")
        print()
    if rep.count("critical") == 0 and rep.count("warning") == 0:
        print(f"{G}No obvious holes found.{X} Automated checks cannot see everything (logic bugs, function auth, payment flows).\n")
    print("Want a human review of rules, Cloud Functions and payments? https://genzlabs.de/en/services/")
    print("Free Claude Code skills (incl. this check as a skill): https://github.com/matrix5598/claude-code-skills-free\n")


def main() -> None:
    ap = argparse.ArgumentParser(description="Scan a Firebase project for common security holes.")
    ap.add_argument("path", nargs="?", default=".")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--fail-on", choices=["critical", "warning"], default="critical")
    a = ap.parse_args()
    if not os.path.isdir(a.path):
        print(f"Not a folder: {a.path}")
        sys.exit(2)
    rep = scan(a.path)
    if a.json:
        print(json.dumps({"critical": rep.count("critical"), "warnings": rep.count("warning"), "findings": rep.findings}, indent=2))
    else:
        print_report(rep, a.path)
    bad = rep.count("critical") + (rep.count("warning") if a.fail_on == "warning" else 0)
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
