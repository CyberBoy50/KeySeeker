#!/usr/bin/env python3
"""
KeySeeker — offline encrypted key manager for one person.

A local Python registry that stores your own API keys encrypted with a
master password, injects them as environment variables for your agents,
and logs per-call cost — all offline, never phoning home.

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

100% original code, MIT licensed. Inspired by the *concept* behind treg
(https://github.com/superdesigndev/treg) — a hosted registry that injects
API keys server-side. KeySeeker is the opposite deployment model: no
server, no database, no hosted service — a single encrypted file on your
own machine. No code was copied from treg.

Usage:
    keyseeker.py init [--vault PATH]
    keyseeker.py add <service> [--vault PATH]
    keyseeker.py get <service> [--vault PATH]
    keyseeker.py list [--vault PATH]
    keyseeker.py remove <service> [--vault PATH]
    keyseeker.py inject [--vault PATH] [--cost AMOUNT SERVICE] -- <command...>
    keyseeker.py cost [--vault PATH]
    keyseeker.py rotate [--vault PATH]

The master password is read from the KEYSEEKER_MASTER_PASSWORD environment
variable when set, otherwise it is prompted for (hidden input). For
`rotate`, the new password comes from KEYSEEKER_NEW_MASTER_PASSWORD when
set, otherwise it is prompted for twice. It is never stored anywhere.
"""

import argparse
import base64
import getpass
import json
import os
import secrets
import subprocess
import sys

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

DISCLAIMER = (
    "AUTHORIZED USE ONLY — only test systems you own or have written "
    "permission to test."
)
ITERATIONS = 390_000
DEFAULT_VAULT = os.path.expanduser("~/.keyseeker/vault.enc")


def _warn(msg):
    print(f"keyseeker: error: {msg}", file=sys.stderr)


def _disclaimer():
    print(f"keyseeker: {DISCLAIMER}", file=sys.stderr)


def _default_vault():
    return os.environ.get("KEYSEEKER_VAULT", DEFAULT_VAULT)


def _cost_log_path(vault_path):
    return os.path.join(os.path.dirname(os.path.abspath(vault_path)),
                        "cost-log.json")


def _derive_key(password, salt):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode("utf-8")))


def _get_password(prompt="Master password: "):
    pw = os.environ.get("KEYSEEKER_MASTER_PASSWORD")
    if pw:
        return pw
    return getpass.getpass(prompt)


def _confirm_password(env_var="KEYSEEKER_MASTER_PASSWORD"):
    pw = os.environ.get(env_var)
    if pw:
        return pw
    pw1 = getpass.getpass("New master password: ")
    pw2 = getpass.getpass("Confirm master password: ")
    if pw1 != pw2:
        _warn("passwords do not match")
        sys.exit(1)
    if not pw1:
        _warn("master password must not be empty")
        sys.exit(1)
    return pw1


def _encrypt(payload, password):
    salt = secrets.token_bytes(32)
    fernet = Fernet(_derive_key(password, salt))
    token = fernet.encrypt(json.dumps(payload).encode("utf-8"))
    return {
        "format": "keyseeker-vault-v1",
        "kdf": "pbkdf2-hmac-sha256",
        "iterations": ITERATIONS,
        "salt": base64.b64encode(salt).decode("ascii"),
        "ciphertext": base64.b64encode(token).decode("ascii"),
    }


def _decrypt(vault, password):
    try:
        salt = base64.b64decode(vault["salt"])
        token = base64.b64decode(vault["ciphertext"])
    except (KeyError, ValueError) as exc:
        _warn(f"vault file is corrupt or not a KeySeeker vault ({exc})")
        sys.exit(1)
    fernet = Fernet(_derive_key(password, salt))
    try:
        plaintext = fernet.decrypt(token)
    except InvalidToken:
        _warn("wrong master password (or vault is corrupt)")
        sys.exit(1)
    try:
        return json.loads(plaintext.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        _warn("vault contents are corrupt")
        sys.exit(1)


def _load_vault(vault_path, password):
    if not os.path.exists(vault_path):
        _warn(f"no vault found at {vault_path} — run 'keyseeker.py init' first")
        sys.exit(1)
    try:
        with open(vault_path, "r", encoding="utf-8") as fh:
            vault = json.load(fh)
    except (ValueError, OSError) as exc:
        _warn(f"cannot read vault file: {exc}")
        sys.exit(1)
    if vault.get("format") != "keyseeker-vault-v1":
        _warn("vault file is not a KeySeeker vault (unknown format)")
        sys.exit(1)
    return _decrypt(vault, password)


def _save_vault(vault_path, payload, password):
    directory = os.path.dirname(os.path.abspath(vault_path))
    os.makedirs(directory, exist_ok=True)
    vault = _encrypt(payload, password)
    tmp_path = vault_path + ".tmp"
    with open(tmp_path, "w", encoding="utf-8") as fh:
        json.dump(vault, fh, indent=2)
    os.chmod(tmp_path, 0o600)
    os.replace(tmp_path, vault_path)
    os.chmod(vault_path, 0o600)


def _env_name(service):
    cleaned = "".join(ch if ch.isalnum() else "_" for ch in service.upper())
    return f"{cleaned}_API_KEY"


def _read_cost_log(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, list) else []
    except (ValueError, OSError):
        return []


def _append_cost(path, service, amount):
    entries = _read_cost_log(path)
    entries.append({"service": service, "amount": amount})
    directory = os.path.dirname(os.path.abspath(path))
    os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(entries, fh, indent=2)
    os.chmod(path, 0o600)


def cmd_init(args):
    if os.path.exists(args.vault):
        _warn(f"vault already exists at {args.vault} — refusing to overwrite")
        return 1
    password = _confirm_password()
    _save_vault(args.vault, {"keys": {}}, password)
    print(f"Vault created at {args.vault}")
    print("Store your keys with: keyseeker.py add <service>")
    return 0


def cmd_add(args):
    password = _get_password()
    payload = _load_vault(args.vault, password)
    key = getpass.getpass(f"API key for '{args.service}': ")
    if not key.strip():
        _warn("empty key refused — nothing stored")
        return 1
    payload.setdefault("keys", {})[args.service] = key
    _save_vault(args.vault, payload, password)
    print(f"Stored key for '{args.service}' (env var: {_env_name(args.service)})")
    return 0


def cmd_get(args):
    password = _get_password()
    payload = _load_vault(args.vault, password)
    keys = payload.get("keys", {})
    if args.service not in keys:
        _warn(f"unknown service '{args.service}' — run 'list' to see stored services")
        return 1
    print(keys[args.service])
    return 0


def cmd_list(args):
    password = _get_password()
    payload = _load_vault(args.vault, password)
    keys = payload.get("keys", {})
    if not keys:
        print("Vault is empty — add a key with: keyseeker.py add <service>")
        return 0
    for service in sorted(keys):
        print(f"{service} ({_env_name(service)})")
    return 0


def cmd_remove(args):
    password = _get_password()
    payload = _load_vault(args.vault, password)
    keys = payload.get("keys", {})
    if args.service not in keys:
        _warn(f"unknown service '{args.service}' — nothing removed")
        return 1
    del keys[args.service]
    _save_vault(args.vault, payload, password)
    print(f"Removed key for '{args.service}'")
    return 0


def cmd_inject(args):
    password = _get_password()
    payload = _load_vault(args.vault, password)
    if not args.cmd:
        _warn("no command given — usage: inject -- <command...>")
        return 1
    env = dict(os.environ)
    for service, key in payload.get("keys", {}).items():
        env[_env_name(service)] = key
    result = subprocess.run(args.cmd, env=env)
    if args.cost:
        amount_str, service = args.cost
        try:
            amount = float(amount_str)
        except ValueError:
            _warn(f"invalid cost amount '{amount_str}' — cost not logged")
            return result.returncode
        if amount < 0:
            _warn("cost amount must not be negative — cost not logged")
            return result.returncode
        _append_cost(_cost_log_path(args.vault), service, amount)
    return result.returncode


def cmd_cost(args):
    entries = _read_cost_log(_cost_log_path(args.vault))
    if not entries:
        print("No costs logged yet.")
        return 0
    totals = {}
    for entry in entries:
        service = entry.get("service", "?")
        try:
            amount = float(entry.get("amount", 0))
        except (TypeError, ValueError):
            continue
        calls, total = totals.get(service, (0, 0.0))
        totals[service] = (calls + 1, total + amount)
    grand_total = 0.0
    print(f"{'Service':<20} {'Calls':>6} {'Total cost':>12}")
    for service in sorted(totals):
        calls, total = totals[service]
        grand_total += total
        print(f"{service:<20} {calls:>6} {total:>12.4f}")
    print(f"{'TOTAL':<20} {sum(c for c, _ in totals.values()):>6} {grand_total:>12.4f}")
    return 0


def cmd_rotate(args):
    old_password = _get_password("Current master password: ")
    payload = _load_vault(args.vault, old_password)
    print("Vault unlocked. Enter a new master password.")
    new_password = _confirm_password("KEYSEEKER_NEW_MASTER_PASSWORD")
    if new_password == old_password:
        _warn("new password is the same as the old one — nothing changed")
        return 1
    _save_vault(args.vault, payload, new_password)
    print("Vault re-encrypted under the new master password.")
    return 0


def build_parser():
    parser = argparse.ArgumentParser(
        prog="keyseeker.py",
        description=(
            "KeySeeker — offline encrypted key manager for one person. "
            f"{DISCLAIMER}"
        ),
    )
    parser.add_argument("--vault", default=None,
                        help="path to the vault file "
                             f"(default: {DEFAULT_VAULT}, or $KEYSEEKER_VAULT)")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("init", help="create a new vault")
    p_add = sub.add_parser("add", help="store a key for a service")
    p_add.add_argument("service")
    p_get = sub.add_parser("get", help="print a stored key")
    p_get.add_argument("service")
    sub.add_parser("list", help="list stored service names (never keys)")
    p_rm = sub.add_parser("remove", help="delete a service's key")
    p_rm.add_argument("service")
    p_inj = sub.add_parser("inject", help="run a command with keys as env vars")
    p_inj.add_argument("--cost", nargs=2, metavar=("AMOUNT", "SERVICE"),
                       help="log a per-call cost, e.g. --cost 0.002 openai")
    p_inj.add_argument("cmd", nargs=argparse.REMAINDER,
                       help="command to run after --")
    sub.add_parser("cost", help="show the per-call cost log")
    sub.add_parser("rotate", help="re-encrypt the vault under a new password")
    return parser


def main(argv=None):
    _disclaimer()
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.vault is None:
        args.vault = _default_vault()
    # argparse REMAINDER keeps a leading "--" — drop it.
    if args.command == "inject" and args.cmd and args.cmd[0] == "--":
        args.cmd = args.cmd[1:]
    handlers = {
        "init": cmd_init,
        "add": cmd_add,
        "get": cmd_get,
        "list": cmd_list,
        "remove": cmd_remove,
        "inject": cmd_inject,
        "cost": cmd_cost,
        "rotate": cmd_rotate,
    }
    return handlers[args.command](args)


if __name__ == "__main__":
    sys.exit(main())
