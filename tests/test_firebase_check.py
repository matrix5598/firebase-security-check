"""Tests for firebase_check.py (stdlib unittest, also runs under pytest)."""
import atexit
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, REPO)
import firebase_check as fc  # noqa: E402

HEAD = "rules_version = '2';\nservice cloud.firestore {\n  match /databases/{database}/documents {\n"
TAIL = "\n  }\n}\n"


def scan_files(files):
    d = tempfile.mkdtemp(prefix="fbc-")
    atexit.register(shutil.rmtree, d, True)
    for name, content in files.items():
        p = os.path.join(d, name)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "w", encoding="utf-8") as fh:
            fh.write(content)
    return d, fc.scan(d)


def levels(rep, level="critical"):
    return [f["problem"] for f in rep.findings if f["level"] == level]


class RulesTest(unittest.TestCase):
    def fs(self, inner):
        return scan_files({"firestore.rules": HEAD + inner + TAIL})[1]

    def test_recursive_wildcard_auth_only_write_is_critical(self):
        rep = self.fs("match /{document=**} { allow read, write: if request.auth != null; }")
        self.assertTrue(any("Any signed-in user" in p for p in levels(rep)), rep.findings)

    def test_recursive_wildcard_public_read_is_critical(self):
        rep = self.fs("match /{path=**} { allow read: if true; }")
        self.assertTrue(levels(rep))

    def test_tautologies(self):
        for cond in ["true || false", "(true)", "1 == 1", "request.auth != null || true", "false || (true)"]:
            rep = self.fs("match /posts/{id} { allow write: if %s; }" % cond)
            self.assertTrue(levels(rep), cond)

    def test_helper_function_inlined(self):
        rep = self.fs("function isSignedIn() { return request.auth != null; }\n"
                      "match /{document=**} { allow write: if isSignedIn(); }")
        self.assertTrue(levels(rep))

    def test_comments_and_strings(self):
        rep = self.fs("// allow read, write: if true;\n/* allow write: if true; */\n"
                      "match /links/{id} { allow create: if request.auth.uid == request.resource.data.owner "
                      "&& request.resource.data.url.matches('https://.*'); }")
        self.assertEqual(levels(rep), [])

    def test_missing_semicolon(self):
        rep = self.fs("match /x/{id} {\n allow write: if true\n }")
        self.assertTrue(levels(rep))

    def test_private_collection_auth_only_read(self):
        rep = self.fs("match /users/{uid} { allow read: if request.auth != null; }")
        self.assertTrue(levels(rep))

    def test_secure_rules_no_critical(self):
        rep = self.fs("match /users/{uid} { allow read, write: if request.auth != null && request.auth.uid == uid; }\n"
                      "match /posts/{id} { allow read: if true; allow create: if request.auth.uid == "
                      "request.resource.data.authorId; }")
        self.assertEqual(levels(rep), [])

    def test_test_mode_invalid_date_no_crash(self):
        rep = self.fs("match /{document=**} { allow read, write: if request.time < timestamp.date(2026, 13, 40); }")
        self.assertTrue(levels(rep))

    def test_storage_all_paths(self):
        rules = ("rules_version = '2';\nservice firebase.storage {\n match /b/{bucket}/o {\n match /{allPaths=**} {\n"
                 " allow read, write: if request.auth != null;\n }\n }\n}\n")
        rep = scan_files({"storage.rules": rules})[1]
        self.assertTrue(levels(rep))


class RtdbTest(unittest.TestCase):
    def test_nested_public(self):
        rep = scan_files({"database.rules.json": json.dumps({"rules": {"users": {".read": True}}})})[1]
        self.assertTrue(levels(rep))

    def test_root_auth_only(self):
        rep = scan_files({"database.rules.json": json.dumps({"rules": {".write": "auth != null"}})})[1]
        self.assertTrue(levels(rep))

    def test_parse_error_is_reported(self):
        rep = scan_files({"database.rules.json": "{ rules: oops"})[1]
        self.assertTrue(any("NOT checked" in p for p in levels(rep, "warning")))

    def test_comments_allowed(self):
        rep = scan_files({"database.rules.json": '{\n // c\n "rules": {".read": true}\n}'})[1]
        self.assertTrue(levels(rep))

    def test_custom_file_from_firebase_json(self):
        rep = scan_files({"firebase.json": json.dumps({"database": {"rules": "db/rtdb.json"}}),
                          "db/rtdb.json": json.dumps({"rules": {".read": True}})})[1]
        self.assertTrue(levels(rep))


class SecretsTest(unittest.TestCase):
    def test_compact_service_account(self):
        rep = scan_files({"sa.json": '{"type":"service_account","private_key":"-----BEGIN PRIVATE KEY-----\\nx"}'})[1]
        self.assertTrue(any("Service account" in p for p in levels(rep)))

    def test_new_patterns(self):
        rep = scan_files({"src/app.js": 'const t = "ghp_' + "a" * 36 + '";\nconst k = "-----BEGIN OPENSSH PRIVATE KEY-----";'})[1]
        probs = " ".join(levels(rep) + levels(rep, "warning"))
        self.assertIn("GitHub token", probs)
        self.assertIn("Private key", probs)

    def test_masking(self):
        rep = scan_files({"src/app.js": 'const k = "sk_live_' + "b" * 30 + '";'})[1]
        self.assertNotIn("b" * 10, json.dumps(rep.findings))

    @unittest.skipIf(os.name == "nt", "POSIX special files")
    def test_special_files_do_not_hang(self):
        d = tempfile.mkdtemp(prefix="fbc-")
        atexit.register(shutil.rmtree, d, True)
        os.symlink("/dev/zero", os.path.join(d, "zero.js"))
        os.mkfifo(os.path.join(d, "pipe.js"))
        p = subprocess.run([sys.executable, os.path.join(REPO, "firebase_check.py"), d, "--json"],
                           capture_output=True, text=True, timeout=30)
        self.assertIn('"findings"', p.stdout)

    def test_control_chars_sanitized(self):
        self.assertNotIn("\x1b", fc.safe_text("a\x1b[2Jb"))


class CliTest(unittest.TestCase):
    def test_example_exit_code(self):
        p = subprocess.run([sys.executable, os.path.join(REPO, "firebase_check.py"),
                            os.path.join(REPO, "example-insecure"), "--json"], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 1)
        data = json.loads(p.stdout)
        self.assertGreaterEqual(data["critical"], 4)


if __name__ == "__main__":
    unittest.main()
