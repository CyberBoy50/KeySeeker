#!/usr/bin/env python3
"""Tests for KeySeeker.

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

All keys and passwords here are randomly generated fakes
(secrets.token_hex) — no real secrets anywhere.
"""

import json
import os
import secrets
import subprocess
import sys
import tempfile
import unittest

KEYSEEKER = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                         "keyseeker.py")


def fake_key():
    return "fake-" + secrets.token_hex(16)


def fake_password():
    return "pw-" + secrets.token_hex(8)


class KeySeekerTestCase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.vault = os.path.join(self.tmp.name, "vault.enc")
        self.password = fake_password()
        self.env = dict(os.environ)
        self.env["KEYSEEKER_MASTER_PASSWORD"] = self.password
        self.env.pop("KEYSEEKER_NEW_MASTER_PASSWORD", None)

    def tearDown(self):
        self.tmp.cleanup()

    def cli(self, *args, input_text=None, env_extra=None):
        env = dict(self.env)
        if env_extra:
            env.update(env_extra)
        return subprocess.run(
            [sys.executable, KEYSEEKER, "--vault", self.vault, *args],
            input=input_text, capture_output=True, text=True, env=env,
        )

    def init_vault(self):
        result = self.cli("init")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(os.path.exists(self.vault))

    def add_service(self, service, key=None):
        key = key or fake_key()
        result = self.cli("add", service, input_text=key + "\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        return key

    # --- init / open ---

    def test_init_creates_vault_and_opens_with_right_password(self):
        self.init_vault()
        result = self.cli("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Vault is empty", result.stdout)

    def test_init_refuses_to_overwrite_existing_vault(self):
        self.init_vault()
        result = self.cli("init")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("already exists", result.stderr)

    def test_wrong_password_fails(self):
        self.init_vault()
        self.add_service("openai")
        env = dict(self.env)
        env["KEYSEEKER_MASTER_PASSWORD"] = fake_password()
        result = subprocess.run(
            [sys.executable, KEYSEEKER, "--vault", self.vault, "list"],
            capture_output=True, text=True, env=env,
        )
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wrong master password", result.stderr)

    def test_missing_vault_fails_with_clear_error(self):
        result = self.cli("list")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("no vault found", result.stderr)

    # --- add / get / list / remove ---

    def test_add_get_list_remove_round_trip(self):
        self.init_vault()
        key = self.add_service("openai")
        key2 = self.add_service("anthropic")

        result = self.cli("get", "openai")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), key)

        result = self.cli("get", "anthropic")
        self.assertEqual(result.stdout.strip(), key2)

        result = self.cli("list")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("openai", result.stdout)
        self.assertIn("anthropic", result.stdout)
        # list must NEVER print keys
        self.assertNotIn(key, result.stdout)
        self.assertNotIn(key2, result.stdout)

        result = self.cli("remove", "openai")
        self.assertEqual(result.returncode, 0, result.stderr)
        result = self.cli("get", "openai")
        self.assertNotEqual(result.returncode, 0)
        result = self.cli("list")
        self.assertNotIn("openai", result.stdout)
        self.assertIn("anthropic", result.stdout)

    def test_get_unknown_service_errors(self):
        self.init_vault()
        result = self.cli("get", "nosuchservice")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown service", result.stderr)

    def test_remove_unknown_service_errors(self):
        self.init_vault()
        result = self.cli("remove", "nosuchservice")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("unknown service", result.stderr)

    def test_add_empty_key_refused(self):
        self.init_vault()
        result = self.cli("add", "openai", input_text="\n")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("empty key refused", result.stderr)
        result = self.cli("list")
        self.assertIn("Vault is empty", result.stdout)

    def test_add_overwrites_existing_service(self):
        self.init_vault()
        self.add_service("openai", key="fake-first-" + secrets.token_hex(8))
        new_key = self.add_service("openai")
        result = self.cli("get", "openai")
        self.assertEqual(result.stdout.strip(), new_key)

    # --- inject ---

    def test_inject_passes_env_vars_without_printing_keys(self):
        self.init_vault()
        key = self.add_service("openai")
        key2 = self.add_service("my-service")
        result = self.cli(
            "inject", "--", sys.executable, "-c",
            "import os; print(os.environ.get('OPENAI_API_KEY')); "
            "print(os.environ.get('MY_SERVICE_API_KEY'))",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        # child sees the keys...
        self.assertIn(key, result.stdout)
        self.assertIn(key2, result.stdout)

    def test_inject_does_not_leak_keys_in_parent_output(self):
        # inject's own stdout/stderr (apart from the child's) must not
        # contain keys; verified by running a child that prints nothing.
        self.init_vault()
        key = self.add_service("openai")
        result = self.cli("inject", "--", sys.executable, "-c", "pass")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn(key, result.stdout)
        self.assertNotIn(key, result.stderr)

    def test_inject_child_exit_code_propagates(self):
        self.init_vault()
        result = self.cli("inject", "--", sys.executable, "-c",
                          "import sys; sys.exit(7)")
        self.assertEqual(result.returncode, 7)

    # --- cost logging ---

    def test_cost_logging_and_totals(self):
        self.init_vault()
        self.add_service("openai")
        self.add_service("anthropic")
        for amount, service in [("0.002", "openai"), ("0.003", "openai"),
                                ("0.010", "anthropic")]:
            result = self.cli("inject", "--cost", amount, service, "--",
                              sys.executable, "-c", "pass")
            self.assertEqual(result.returncode, 0, result.stderr)
        result = self.cli("cost")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("openai", result.stdout)
        self.assertIn("anthropic", result.stdout)
        # openai: 2 calls, 0.0050 total; anthropic: 1 call, 0.0100 total
        lines = result.stdout.splitlines()
        openai_line = next(l for l in lines if l.startswith("openai"))
        anthropic_line = next(l for l in lines if l.startswith("anthropic"))
        self.assertIn("2", openai_line)
        self.assertIn("0.0050", openai_line)
        self.assertIn("1", anthropic_line)
        self.assertIn("0.0100", anthropic_line)
        self.assertIn("0.0150", result.stdout)  # grand total

    def test_cost_with_no_entries(self):
        self.init_vault()
        result = self.cli("cost")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("No costs logged yet", result.stdout)

    def test_cost_log_file_is_local_json(self):
        self.init_vault()
        self.cli("inject", "--cost", "0.001", "openai", "--",
                 sys.executable, "-c", "pass")
        log_path = os.path.join(self.tmp.name, "cost-log.json")
        self.assertTrue(os.path.exists(log_path))
        with open(log_path, "r", encoding="utf-8") as fh:
            entries = json.load(fh)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]["service"], "openai")
        self.assertAlmostEqual(entries[0]["amount"], 0.001)

    # --- rotate ---

    def test_rotate_old_password_fails_new_works(self):
        self.init_vault()
        key = self.add_service("openai")
        new_password = fake_password()
        result = self.cli(
            "rotate",
            env_extra={"KEYSEEKER_NEW_MASTER_PASSWORD": new_password},
        )
        self.assertEqual(result.returncode, 0, result.stderr)

        # old password now fails
        result = self.cli("list")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("wrong master password", result.stderr)

        # new password works and keys survived
        env = dict(self.env)
        env["KEYSEEKER_MASTER_PASSWORD"] = new_password
        result = subprocess.run(
            [sys.executable, KEYSEEKER, "--vault", self.vault, "get", "openai"],
            capture_output=True, text=True, env=env,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), key)

    # --- encryption at rest ---

    def test_vault_file_on_disk_is_encrypted(self):
        self.init_vault()
        key = self.add_service("openai")
        with open(self.vault, "rb") as fh:
            raw = fh.read()
        self.assertNotIn(key.encode("utf-8"), raw)
        self.assertNotIn(self.password.encode("utf-8"), raw)
        self.assertNotIn(b"openai", raw)  # service names are encrypted too
        blob = json.loads(raw.decode("utf-8"))
        self.assertEqual(blob["format"], "keyseeker-vault-v1")
        self.assertEqual(blob["iterations"], 390000)
        self.assertIn("salt", blob)
        self.assertIn("ciphertext", blob)

    def test_vault_file_permissions_are_private(self):
        self.init_vault()
        mode = oct(os.stat(self.vault).st_mode & 0o777)
        self.assertEqual(mode, "0o600")

    def test_tampered_vault_fails(self):
        self.init_vault()
        self.add_service("openai")
        with open(self.vault, "r", encoding="utf-8") as fh:
            blob = json.load(fh)
        blob["ciphertext"] = blob["ciphertext"][:-4] + "AAAA"
        with open(self.vault, "w", encoding="utf-8") as fh:
            json.dump(blob, fh)
        result = self.cli("list")
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
