# KeySeeker

**Offline encrypted key manager for one person.**

AUTHORIZED USE ONLY — only test systems you own or have written permission to test.

KeySeeker is a local Python registry that stores *your own* API keys encrypted
under a master password, injects them as environment variables when your
agents run, and logs per-call cost — all on your own machine, with **no
server, no database, and no network calls ever**.

## What it is

If you run AI agents, every agent needs API keys (OpenAI, Anthropic, …).
Pasting keys into scripts, `.env` files or chat logs is how keys leak.
KeySeeker keeps them in one encrypted vault file (`~/.keyseeker/vault.enc`)
and hands them to a command only as environment variables, only while that
command runs.

## Install

Requires Python 3.10+.

```bash
pip install -r requirements.txt
chmod +x keyseeker.py
```

## Usage

```bash
# Create a vault (you choose a master password; it is never stored)
./keyseeker.py init

# Store a key (hidden input — never typed in the open, never in shell history)
./keyseeker.py add openai

# Print a stored key (after the master password)
./keyseeker.py get openai

# List service names only — keys are NEVER printed by list
./keyseeker.py list

# Delete a key
./keyseeker.py remove openai

# Run a command with all keys injected as env vars (OPENAI_API_KEY, ...)
./keyseeker.py inject -- python3 my_agent.py

# Log a per-call cost for a service (amount in your currency)
./keyseeker.py inject --cost 0.002 openai -- python3 my_agent.py

# Show the cost log: service, calls, total cost
./keyseeker.py cost

# Re-encrypt the vault under a new master password
./keyseeker.py rotate

# Use a different vault file
./keyseeker.py --vault ~/work/vault.enc init
```

Environment variables (for scripts, not for humans to type secrets into):

- `KEYSEEKER_MASTER_PASSWORD` — master password (avoids the prompt)
- `KEYSEEKER_NEW_MASTER_PASSWORD` — new password for `rotate`
- `KEYSEEKER_VAULT` — default vault path

Environment variable naming: a service name is uppercased and suffixed with
`_API_KEY` — `openai` → `OPENAI_API_KEY`, `my-service` → `MY_SERVICE_API_KEY`.

## How the encryption works

- Master password → key via **PBKDF2-HMAC-SHA256, 390,000 iterations**,
  with a fresh random 32-byte salt per vault.
- Vault contents (service names *and* keys) are encrypted with
  **Fernet (AES-128-CBC + HMAC-SHA256)** from the `cryptography` package.
- The master password is **never stored** — lose it and the vault cannot be
  opened, by anyone, including you.
- The vault file is written with `0600` permissions (owner read/write only).
- Cost log (`cost-log.json`, next to the vault) is plain local JSON — it
  holds only service names and amounts, never keys.

## Comparison with treg

| | treg | KeySeeker |
|---|---|---|
| What it is | Hosted registry that injects API keys server-side ("OpenRouter for agent tools") | Offline, single-person encrypted vault on your own machine |
| Author | superdesigndev — https://github.com/superdesigndev/treg (Apache-2.0 with additional terms, 9,854 stars) | Jahanzaib Yousaf |
| Needs a server / database | Yes | No — one local file |
| Network calls | Yes (hosted service) | None, ever |
| Who it is for | Teams / agents sharing keys via a service | One person, his own keys |
| Cost tracking | Server-side metering | Local per-call cost log |
| Licence | Apache-2.0 with additional terms (bars turning it into a competing hosted service) | MIT |

## What is new in KeySeeker

- **Offline-first:** no server, no database, no account, no network.
- **Encrypted at rest:** PBKDF2 + Fernet vault; service names are encrypted too.
- **Inject, don't paste:** keys reach a command only as env vars, only while it runs.
- **Per-call cost log:** `--cost` on inject, `cost` to see calls and totals.
- **Password rotation:** `rotate` re-encrypts under a new master password.
- **Zero external dependencies** beyond `cryptography`; stdlib everything else.

## Originality and licence

**KeySeeker is 100% original code written from the concept only. No code was
copied from treg or any other project.** It is released under the MIT licence
(see `LICENSE`, copyright 2026 Jahanzaib Yousaf).

**KeySeeker is NOT a hosted registry service and will never be offered as
one.** It is a local, single-user, offline tool. It does not compete with
treg's hosted service and respects treg's licence terms.

Credit: the *idea* of a key registry that injects keys for agents is inspired
by [treg](https://github.com/superdesigndev/treg) by superdesigndev.

## Remaining limits

- **Master password loss = vault loss.** There is no recovery, no reset, no
  backdoor. Keep the password somewhere safe (e.g. a password manager).
- **One vault, one person.** No sharing, no teams, no multi-user access.
- **No key generation or validation.** KeySeeker stores whatever you type;
  it does not check a key is real or still valid.
- **Cost logging is manual.** You pass `--cost <amount> <service>` yourself;
  KeySeeker does not know a provider's real price and does not fetch it
  (it never makes network calls).
- **Keys live in the child process's memory and environment** while `inject`
  runs — a malicious command you inject into could read them. Only inject
  into commands you trust.
- **No clipboard, no auto-expiry, no per-key metadata** (notes, expiry dates).
- **The cost log is unencrypted** (service names and amounts only, no keys).
- **PBKDF2 at 390k iterations is deliberately slow** (~0.1–0.3s per unlock);
  that is the point, but it makes rapid repeated calls slightly slower.
- **Not audited by a third party.** Built and tested by its author; use at
  your own risk for your own keys only.
