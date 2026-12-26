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
Critical: 3   Warnings: 5   OK: 1

CRITICAL
  1. firestore.rules:6  Test-mode rule (open to everyone until 2026-11-30) — already expired
  2. firestore.rules:9  `allow read` without any condition on /users/
  3. src/firebase.js:4  Generic secret assignment found (PRIV…)

WARNINGS
  1. storage.rules  Storage uploads have no file size limit
  2. functions/index.js:1  Cloud Function trusts `amount` sent by the client
  ...
```

## Install

```bash
curl -O https://raw.githubusercontent.com/matrix5598/firebase-security-check/main/firebase_check.py
python3 firebase_check.py path/to/your/project
```

No pip install, no account, no network calls. Your code never leaves your machine.

## What it checks

| Check | Level |
|---|---|
| `allow read, write: if true` / rules with no condition | 🔴 Critical |
| Test-mode rules (`request.time < timestamp.date(...)`), incl. already expired ones | 🔴 Critical |
| Any signed-in user can write everything (`{document=**}` + `request.auth != null`) | 🔴 Critical |
| Public reads on private-looking collections (`users`, `orders`, `payments`, `chats`, …) | 🔴 Critical |
| Realtime Database root `.read` / `.write` = true | 🔴 Critical |
| Service account JSON in the repo | 🔴 Critical |
| `.env` files tracked by git | 🔴 Critical |
| Stripe live keys, OpenAI / Anthropic keys, private keys in code | 🔴 Critical (client) / 🟡 Warning (server) |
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
      - run: curl -sO https://raw.githubusercontent.com/matrix5598/firebase-security-check/main/firebase_check.py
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

## Limits

A static scan finds the common, dangerous mistakes. It cannot prove your app is secure: business logic, function authorization and payment flows need a review. Rules deployed in the console but not in your repo are not visible to the scanner.

**Want a human review?** Genzlabs reviews Firebase rules, Cloud Functions and Stripe flows before launch: [genzlabs.de/en/services](https://genzlabs.de/en/services/)

## More from Genzlabs

- 🧩 [Free Claude Code skills](https://github.com/matrix5598/claude-code-skills-free) (security, SEO, App Store rejections, launch checklist)
- ⏱️ [Claude Limit Tracker](https://github.com/matrix5598/claude-limit-tracker)
- 🚀 [App Launch Kit for Claude Code](https://genzlabs.de/en/kits/): from idea to App Store with 22 skills
- 📈 [Echte Marge](https://genzlabs.de/en/echte-marge/): profit calculator for marketplace sellers ([Chrome extension](https://chromewebstore.google.com/detail/aljdpnffmdemecpjedihglhbllbhgclc))

---

<div align="center">
Made by <a href="https://genzlabs.de/en/">Genzlabs</a> · ⭐ Star it if it found something scary.
</div>
