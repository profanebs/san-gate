import contextlib
import io
import json
import os
import tempfile
import unittest

from sangate3 import outguard


class OutboundScanTests(unittest.TestCase):
    def run_scan(self, argv, stdin_text=None):
        out = io.StringIO()
        old_stdin = None
        if stdin_text is not None:
            old_stdin = os.sys.stdin
            os.sys.stdin = type("FakeStdin", (), {"buffer": io.BytesIO(stdin_text.encode("utf-8"))})()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
                code = outguard.main(argv)
        finally:
            if old_stdin is not None:
                os.sys.stdin = old_stdin
        return code, out.getvalue()

    def write(self, root, name, text):
        path = os.path.join(root, name)
        os.makedirs(os.path.dirname(path), exist_ok=True) if os.path.dirname(path) != root else None
        with open(path, "w", encoding="utf-8") as fh:
            fh.write(text)
        return path

    def test_clean_file_is_green(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "notes.md", "ordinary notes, nothing sensitive\n")
            code, out = self.run_scan([path, "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "GREEN")

    def test_openai_key_is_red_and_not_echoed(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "key.md", "value: sk-test-1234567890\n")
            code, out = self.run_scan([path, "--json"])
        self.assertEqual(code, 2)
        payload = json.loads(out)
        self.assertEqual(payload["verdict"], "RED")
        self.assertIn("openai-key", [f["rule"] for f in payload["findings"]])
        self.assertNotIn("sk-test-1234567890", out)

    def test_github_token_is_red(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "gh.md", "ghp_0123456789abcdefghijklmnopqrstuvwxyz\n")
            code, out = self.run_scan([path, "--quiet"])
        self.assertEqual(code, 2)
        self.assertEqual(out.strip(), "RED")

    def test_private_key_header_is_red(self):
        header = "-----BEGIN " + "RSA PRIVATE KEY-----"
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "id.txt", header + "\n")
            code, _out = self.run_scan([path, "--quiet"])
        self.assertEqual(code, 2)

    def test_lan_ip_is_yellow(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "net.md", "server 192.168.1.5:7802\n")
            code, out = self.run_scan([path, "--quiet"])
        self.assertEqual(code, 1)
        self.assertEqual(out.strip(), "YELLOW")

    def test_email_list_is_yellow(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "people.md", "a@example.com\nb@example.com\nc@example.com\n")
            code, out = self.run_scan([path, "--json"])
        payload = json.loads(out)
        self.assertEqual(code, 1)
        self.assertIn("email-list", [f["rule"] for f in payload["findings"]])

    def test_env_file_is_red_by_path(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, ".env", "APP_TOKEN=abcdefgh12345678\n")
            code, out = self.run_scan([path, "--json"])
        payload = json.loads(out)
        self.assertEqual(code, 2)
        self.assertIn("path-env-file", [f["rule"] for f in payload["findings"]])

    def test_stdin_scan(self):
        code, out = self.run_scan(["--stdin", "--quiet"], stdin_text="token sk-test-1234567890\n")
        self.assertEqual(code, 2)
        self.assertEqual(out.strip(), "RED")

    def test_force_requires_reason(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "key.md", "sk-test-1234567890\n")
            code, _out = self.run_scan([path, "--force"])
        self.assertEqual(code, 3)

    def test_force_passes_a_red_file(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "key.md", "sk-test-1234567890\n")
            old_allow = os.environ.get("SAN_GATE_OUT_ALLOW")
            old_log = os.environ.get("SAN_GATE_OUT_LOG")
            os.environ["SAN_GATE_OUT_ALLOW"] = os.path.join(root, "allow.jsonl")
            os.environ["SAN_GATE_OUT_LOG"] = os.path.join(root, "log.jsonl")
            try:
                code, out = self.run_scan([path, "--force", "--reason", "synthetic fixture", "--quiet"])
            finally:
                if old_allow is None:
                    os.environ.pop("SAN_GATE_OUT_ALLOW", None)
                else:
                    os.environ["SAN_GATE_OUT_ALLOW"] = old_allow
                if old_log is None:
                    os.environ.pop("SAN_GATE_OUT_LOG", None)
                else:
                    os.environ["SAN_GATE_OUT_LOG"] = old_log
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "FORCED")

    def test_directory_force_is_rejected(self):
        with tempfile.TemporaryDirectory() as root:
            code, _out = self.run_scan([root, "--force", "--reason", "not a file"])
        self.assertEqual(code, 3)

    def test_common_words_are_not_credentials(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "prose.md", "secretary = abcdefgh\ntokenizer = somethinglong\n")
            code, out = self.run_scan([path, "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "GREEN")

    def test_binary_file_is_yellow_not_crash(self):
        with tempfile.TemporaryDirectory() as root:
            path = os.path.join(root, "image.png")
            with open(path, "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n" + b"\x00" * 32)
            code, out = self.run_scan([path, "--quiet"])
        self.assertEqual(code, 1)
        self.assertEqual(out.strip(), "YELLOW")

    def test_quoted_json_secret_is_yellow(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "conf.json", '{"appSecret": "0123456789abcdef0123456789abcdef"}\n')
            code, out = self.run_scan([path, "--json"])
        payload = json.loads(out)
        self.assertEqual(code, 1)
        rules = [f["rule"] for f in payload["findings"]]
        self.assertTrue("secret-assignment" in rules or "secret-camel" in rules)

    def test_force_writes_allow_entry_and_changed_file_is_blocked_again(self):
        with tempfile.TemporaryDirectory() as root:
            path = self.write(root, "key.md", "sk-test-1234567890\n")
            allow = os.path.join(root, "allow.jsonl")
            log = os.path.join(root, "log.jsonl")
            old_allow = os.environ.get("SAN_GATE_OUT_ALLOW")
            old_log = os.environ.get("SAN_GATE_OUT_LOG")
            os.environ["SAN_GATE_OUT_ALLOW"] = allow
            os.environ["SAN_GATE_OUT_LOG"] = log
            try:
                code, _out = self.run_scan([path, "--force", "--reason", "unit test", "--quiet"])
                self.assertEqual(code, 0)
                self.assertTrue(os.path.isfile(allow))

                code, out = self.run_scan([path, "--json"])
                payload = json.loads(out)
                self.assertEqual(code, 0)
                self.assertTrue(payload["allowed"])

                with open(path, "a", encoding="utf-8") as fh:
                    fh.write("changed\n")
                code, _out = self.run_scan([path, "--quiet"])
                self.assertEqual(code, 2)
            finally:
                if old_allow is None:
                    os.environ.pop("SAN_GATE_OUT_ALLOW", None)
                else:
                    os.environ["SAN_GATE_OUT_ALLOW"] = old_allow
                if old_log is None:
                    os.environ.pop("SAN_GATE_OUT_LOG", None)
                else:
                    os.environ["SAN_GATE_OUT_LOG"] = old_log


if __name__ == "__main__":
    unittest.main()
