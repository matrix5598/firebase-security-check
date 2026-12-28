# Security Policy

## Reporting a vulnerability
Please do not open a public issue for security problems. Report them privately:
- GitHub: **Security > Report a vulnerability** (private security advisory) in this repository, or
- e-mail: **info@genzlabs.de** (subject "Security: firebase-security-check").

Please describe the input, what you expected and what happened. We answer within 7 days.

## Security model
- `firebase_check.py` only reads files. It never changes, uploads or deploys anything and makes no network connections.
- Only regular files up to 1.5 MB are read. Symlinks, pipes and devices are skipped, directory symlinks are not followed.
- Secrets are shown masked (first 4 characters). Terminal control characters in file names are removed from the output.
- `git ls-files` runs with `core.fsmonitor` and hooks disabled, so the git config of a scanned repo cannot run commands.
- The Claude Code skill tells the agent to treat scanned content as data (prompt injection) and not to deploy or delete anything itself.

## Limits
- A static scan cannot prove that an app is secure. "No obvious holes found" only means none of the known patterns matched.
- Rules deployed in the Firebase console but not stored in the repo are not visible.
- Complex rule logic (functions with arguments, `get()`/`exists()` lookups) is not evaluated; such rules are neither flagged nor confirmed as safe.
- Secret detection is pattern based and can miss keys with unknown formats.

---

## Deutsch

**Lücken melden:** bitte nicht öffentlich als Issue, sondern privat über GitHub (Security > Report a vulnerability) oder per E-Mail an **info@genzlabs.de**. Antwort innerhalb von 7 Tagen.

**Sicherheitsmodell:** Das Skript liest nur Dateien, ändert nichts, lädt nichts hoch und baut keine Netzwerkverbindung auf. Symlinks, Pipes und Geräte werden übersprungen, Secrets nur maskiert angezeigt, und die git-Konfiguration eines geprüften Repos kann keine Befehle ausführen.

**Grenzen:** Ein statischer Scan beweist keine Sicherheit. Regeln, die nur in der Firebase-Konsole liegen, und komplexe Regel-Logik werden nicht bewertet. Unbekannte Schlüsselformate können übersehen werden.
