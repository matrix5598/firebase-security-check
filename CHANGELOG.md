# Changelog

## 1.1.0 (2026-12-28)

Security and accuracy release. Thanks to the community member who reported security problems in our tools.

### Security
- **High (false sense of security):** rules on recursive wildcards (`/{document=**}`, `/{allPaths=**}`) were never recognised because the scope parser stopped at `{`. `allow read, write: if request.auth != null` on the whole database or bucket was reported only as a warning, public reads on `{document=**}` only as a warning. Scopes are now built from the nested `match` blocks and these cases are critical.
- **High (false sense of security):** conditions that are always true (`true || false`, `1 == 1`, `(true)`) and helper functions such as `isSignedIn()` were not evaluated, so open rules passed silently. They are now resolved.
- **High (false sense of security):** Realtime Database rules were only checked at the root, nested `".read": true` on `users` passed. Unparseable rule files were skipped silently. Now the whole tree is checked, rule files named in `firebase.json` are included and parse errors are reported.
- **Medium:** a scanned repo could make the scanner hang or read files outside the project via symlinks to `/dev/zero`, FIFOs or other files. Only regular files are read now.
- **Medium:** `git ls-files` ran with the scanned repo's config, where `core.fsmonitor` can name a command. fsmonitor and hooks are now disabled.
- **Low:** file names with terminal escape sequences could fake the report output. Control characters are removed.
- **Low:** comments inside strings (`'https://...'`) broke rule parsing; rules without a trailing `;` were skipped. Both fixed.

### Added
- More secret patterns: Stripe webhook secrets, GitHub, Slack, SendGrid, Google OAuth client secrets, Supabase service role keys, OpenSSH and encrypted private keys. Service account detection works with compact JSON.
- Windows: install command for PowerShell, UTF-8 safe output, colours only where supported. `--version`, `version` in JSON output.
- Test suite (`python3 -m unittest discover tests` or pytest).
- SKILL.md: prompt-injection and no-destructive-action rules.

### Changed
- README install and CI examples download a tagged version instead of `main`.
- More findings are critical than before, so CI runs with `--fail-on critical` can now fail on projects that passed with 1.0.

## 1.0.0
- First release.
