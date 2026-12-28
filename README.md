<div align="center">

# Firebase Security Check

**Built your app with AI? Check if your database is open to the whole internet. In 5 seconds.**

One command scans your Firebase project for open Firestore / Storage / Realtime Database rules, expired test-mode rules, leaked service accounts, committed `.env` files and secret keys in client code.

[![Python](https://img.shields.io/badge/python-3.8+-black)](#install)
[![No dependencies](https://img.shields.io/badge/dependencies-none-ff6b00)](#install)
[![Offline](https://img.shields.io/badge/runs-offline-black)](#what-it-checks)
[![License: MIT](https://img.shields.io/badge/license-MIT-black)](LICENSE)

</div>

```
FIREBASE SECURITY CHECK  ./my-app
Critical: 4   Warnings: 4   OK: 1

CRITICAL
  1. storage.rules:5  Any signed-in user can write everything under /{allPaths=**} (and anyone can create an account)
  2. firestore.rules:6  Test-mode rule (open to everyone until 2026-11-30), already expired, app is probably broken
  3. firestore.rules:9  `allow read` without any condition on /users/{userId}
  4. src/firebase.js:4  Generic secret assignment found (PRIV…)

WARNINGS
  1. storage.rules  Storage uploads have no file size limit
  2. functions/index.js:1  Cloud Function trusts `amount` sent by the client
  ...
```

## Install

macOS / Linux:
```bash
curl -fsSLO https://raw.githubusercontent.com/matrix5598/firebase-security-check/v1.1.0/firebase_check.py
python3 firebase_check.py path/to/your/project
```
Windows (PowerShell):
```powershell
Invoke-WebRequest https://raw.githubusercontent.com/matrix5598/firebase-security-check/v1.1.0/firebase_check.py -OutFile firebase_check.py
py -3 firebase_check.py path\to\your\project
```

No pip install, no account, no network calls. Your code never leaves your machine. The script is a single readable file: look at it before running it, and download a tagged version (`v1.1.0`) instead of `main` so the file cannot change under you. Python 3.8+ on macOS, Linux or Windows.

## What it checks

| Check | Level |
|---|---|
| `allow read, write: if true` / rules with no condition | 🔴 Critical |
| Test-mode rules (`request.time < timestamp.date(...)`), incl. already expired ones | 🔴 Critical |
| Any signed-in user can read or write everything (`{document=**}`, `{allPaths=**}` + `request.auth != null`, also via helper functions like `isSignedIn()`) | 🔴 Critical |
| Conditions that are always true (`true \|\| ...`, `1 == 1`) | 🔴 Critical |
| Public reads on private-looking collections (`users`, `orders`, `payments`, `chats`, …) | 🔴 Critical |
| Realtime Database `.read` / `.write` = true at the root or on private paths (nested too) | 🔴 Critical |
| Service account JSON in the repo | 🔴 Critical |
| `.env` files tracked by git | 🔴 Critical |
| Stripe live keys and webhook secrets, OpenAI / Anthropic keys, GitHub / Slack / SendGrid tokens, Google OAuth secrets, private keys in code | 🔴 Critical (client) / 🟡 Warning (server) |
| Writes without ownership check | 🟡 Warning |
| Storage uploads without size / type limits | 🟡 Warning |
| Cloud Functions trusting `amount`, `price`, `role`, `isAdmin` from the client | 🟡 Warning |
| App Check not used | 🟡 Warning |

It also tells you what is **not** a problem: the Firebase web `apiKey` in your client is an identifier, not a secret.

## Use in CI

```yaml
# .github/workflows/firebase-security.yml
name: Firebase security check
on: [push, pull_request]
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: curl -fsSLO https://raw.githubusercontent.com/matrix5598/firebase-security-check/v1.1.0/firebase_check.py
      - run: python3 firebase_check.py . --fail-on critical
```

`--json` prints machine-readable output. Exit code is `1` when critical findings exist.

## Use it as a Claude Code skill

Copy `SKILL.md` and `firebase_check.py` into `~/.claude/skills/firebase-security-check/`, then ask Claude Code: *"Is my Firebase app secure?"* Claude runs the scanner, then reviews what a script cannot see (function logic, data validation) and offers fixes.

## Try it on the example

```bash
git clone https://github.com/matrix5598/firebase-security-check.git && cd firebase-security-check
python3 firebase_check.py example-insecure
```

## Security of the scanner itself

The scanner only reads files. It skips symlinks, pipes and devices (a malicious repo cannot make it hang or read outside files), never prints secrets in full, strips terminal control characters from file names, and runs `git ls-files` with `core.fsmonitor` and hooks disabled, so a cloned repo cannot run code through its git config. See [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).

## Limits

A static scan finds the common, dangerous mistakes. "No obvious holes found" does not mean secure. It cannot prove your app is secure: business logic, function authorization and payment flows need a review. Rules deployed in the console but not in your repo are not visible to the scanner.

**Want a human review?** Genzlabs reviews Firebase rules, Cloud Functions and Stripe flows before launch: [genzlabs.de/en/services](https://genzlabs.de/en/services/)

## More from Genzlabs

- 🧩 [Free Claude Code skills](https://github.com/matrix5598/claude-code-skills-free) (security, SEO, App Store rejections, launch checklist)
- ⏱️ [Claude Limit Tracker](https://github.com/matrix5598/claude-limit-tracker)
- 🚀 [App Launch Kit for Claude Code](https://genzlabs.de/en/kits/): from idea to App Store with 22 skills
- 📈 [Echte Marge](https://genzlabs.de/en/echte-marge/): profit calculator for marketplace sellers ([Chrome extension](https://chromewebstore.google.com/detail/aljdpnffmdemecpjedihglhbllbhgclc))

---

## Deutsch

Ein Befehl prüft dein Firebase-Projekt auf offene Firestore-, Storage- und Realtime-Database-Regeln, abgelaufene Testmodus-Regeln, Service-Account-Schlüssel im Repo, eingecheckte `.env`-Dateien und geheime Schlüssel im Client-Code. Läuft offline unter macOS, Linux und Windows (`py -3 firebase_check.py <ordner>`), ohne Abhängigkeiten. Version 1.1.0 erkennt deutlich mehr gefährliche Regeln, die vorher fälschlich nur als Warnung oder gar nicht gemeldet wurden. "Keine offensichtlichen Lücken" heißt nicht "sicher": Logik in Cloud Functions und Zahlungsabläufe brauchen eine Prüfung durch einen Menschen.

---

<div align="center">
Made by <a href="https://genzlabs.de/en/">Genzlabs</a> · ⭐ Star it if it found something scary.
</div>
