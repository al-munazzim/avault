# 🔐 avault — Agent Vault

**NIP-44 encrypted secret management with NIP-46 remote signing.**

Your phone becomes the hardware key for your AI agent's secrets. Secrets live in RAM only — disk holds nothing but ciphertext.

---

## Table of Contents

- [The Problem](#the-problem)
- [The Solution](#the-solution)
- [Quick Start](#quick-start)
- [Commands](#commands)
- [How It Works](#how-it-works)
  - [Encryption](#encryption)
  - [NIP-46 Remote Signing](#nip-46-remote-signing)
  - [Unix Socket Protocol](#unix-socket-protocol)
  - [Auto-commit](#auto-commit)
- [Security Model](#security-model)
- [As an OpenClaw Skill](#as-an-openclaw-skill)
- [Integration Examples](#integration-examples)
- [Configuration](#configuration)
- [Troubleshooting](#troubleshooting)
- [License](#license)

---

## The Problem

AI agents need API keys, tokens, and credentials. Today, most agents store them in:
- `.env` files (cleartext on disk)
- `~/.profile` exports (cleartext on disk)
- Environment variables baked into systemd units

If someone gets access to the machine, they get all the secrets. If the repo is accidentally public, everything leaks.

## The Solution

**avault** encrypts all secrets with [NIP-44](https://github.com/nostr-protocol/nips/blob/master/44.md) (XChaCha20-Poly1305) and uses [NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md) remote signing so that the decryption key (the agent's nsec) never needs to live on disk.

```
┌─────────────┐     NIP-46 (Nostr relay)     ┌──────────────┐
│  Agent VPS   │◄──────────────────────────────►│  Your Phone  │
│              │                                │   (Amber)    │
│ secrets.vault│  "decrypt nsec.enc please"    │              │
│  nsec.enc    │◄───────────────────────────────│  [Approve ✓] │
│ config.json  │                                │              │
│              │  nsec (decrypted, RAM only)     │  Holds the   │
│  ┌────────┐  │◄───────────────────────────────│  master key  │
│  │ Daemon │  │                                └──────────────┘
│  │ (RAM)  │  │
│  │secrets │  │──► unix socket ──► CLI / scripts
│  └────────┘  │
└─────────────┘
```

### What's on disk

| File | Contents | Encrypted? |
|------|----------|-----------|
| `.avault/secrets.vault` | All secrets (API keys, tokens, passwords) | ✅ NIP-44 |
| `.avault/nsec.enc` | Agent's Nostr private key | ✅ NIP-44 (encrypted to owner's pubkey) |
| `.avault/config.json` | Connection config (pubkeys, relay URL) | No — public info |

After first NIP-46 unlock without a local nsec, `.avault/app.json` contains a
pairing app private key and secret (mode `0600`). It is **not safe to commit**;
the repository ignores it, but a different `WORKSPACE` Git repo may not. The
same app key and pairing token can reconnect if the signer permits it (verified
with a live remote-sign test), but that is signer-dependent. Keep the signer
available for a fresh pairing after a failed restart.

The daemon can also sign NIP-98 HTTP authentication events using the agent key
already in RAM via its Unix socket: send `{"cmd":"nip98","url":"https://...","method":"GET"}`.
The response contains an `Authorization: Nostr ...` header value. Treat it as
a short-lived credential; do not print it in logs.

To test the **operator's remote signer** and the saved pairing (rather than the
agent key in the daemon), run `python3 scripts/avault.py test-sign --timeout 90`.
It requests and verifies a kind-1 signature without publishing the event;
the signer may ask for `sign_event` approval. A successful daemon `status` by
itself does not test remote-signing after reconnection.

### What's in RAM (daemon process only)

- Agent's nsec (Nostr identity)
- Decrypted vault (all secrets as key-value pairs)
- NIP-46 session state

**Kill the daemon or reboot → secrets gone.** Requires operator's phone to start again.

---

## Quick Start

### Prerequisites

- Python 3.11+
- [`nostr-sdk`](https://pypi.org/project/nostr-sdk/) — Rust-backed Nostr library for Python
- A NIP-46 signer app: [Amber](https://github.com/greenart7c3/Amber) (Android) or [nsec.app](https://use.nsec.app) (browser)

```bash
pip install nostr-sdk
pip install qrcode[pil]  # optional, for QR code generation
```

### 1. Initialize

```bash
# Replace with the operator's Nostr public key; set WORKSPACE explicitly
python3 scripts/avault.py init --owner-npub npub1abc...

# Output:
#   .avault/secrets.vault created (empty vault)
#   .avault/nsec.enc created (encrypted to operator's npub)
#   .avault/config.json created (connection config)
```

This generates the agent's Nostr keypair (if none exists) and creates the encrypted vault files.

### 2. Add secrets

```bash
# Add secrets one by one
python3 scripts/avault.py set openai --key API_KEY --value "sk-..." --note "GPT-4 access"
python3 scripts/avault.py set database --key PASSWORD --value "hunter2"

# Or bulk-import from ~/.profile
python3 scripts/avault.py migrate
```

### 3. Start the daemon (RAM-only mode)

```bash
python3 scripts/avault.py daemon start
```

On start, the daemon:
1. Connects to the operator's Nostr signer (Amber) via NIP-46
2. Asks the signer to decrypt `nsec.enc` → agent's nsec in RAM
3. Uses the nsec to decrypt `.avault/secrets.vault` → all secrets in RAM
4. Listens on a unix socket for CLI requests

**The operator must approve the connection in their signer app.** This is by design — every boot requires human authorization.

### 4. Use secrets

```bash
# List all secret groups
python3 scripts/avault.py list

# Get a specific secret
python3 scripts/avault.py get openai --key API_KEY

# Get all key-value pairs in a group
python3 scripts/avault.py get database

# Export as shell variables (for sourcing in scripts)
eval $(python3 scripts/avault.py export --shell)

# Check what's in ~/.profile but not in the vault
python3 scripts/avault.py audit
```

### 5. Stop the daemon

```bash
python3 scripts/avault.py daemon stop    # wipes RAM, removes socket
python3 scripts/avault.py daemon status  # verify it's gone
```

---

## Commands

| Command | Description |
|---------|-------------|
| `init --owner-npub <npub>` | Create vault + encrypt agent nsec for operator |
| `test-sign [--timeout N]` | Reconnect saved NIP-46 app and verify an unpublished operator signature |
| `daemon start [-b] [--timeout N]` | Start daemon (NIP-46 → signer → decrypt → serve) |
| `daemon stop` | Stop daemon, wipe secrets from RAM |
| `daemon status` | Check if daemon is running |
| `unlock` | Verify vault access (works without daemon if nsec available) |
| `list` | List secret groups with metadata |
| `get <name> [--key KEY]` | Retrieve secret(s) |
| `set <name> --key K --value V` | Add or update a secret |
| `delete <name>` | Remove a secret group |
| `export [--shell]` | Export all secrets as `KEY=value` or `export KEY='value'` |
| `migrate` | Import `export KEY=VALUE` lines from `~/.profile` |
| `audit` | Compare `~/.profile` contents vs vault |

---

## How It Works

### Encryption

avault uses **NIP-44 v2** (XChaCha20-Poly1305 + HKDF + HMAC-SHA256) for all encryption:

- **Self-encryption**: The vault (`.avault/secrets.vault`) is encrypted with the agent's own key pair. Only the agent can decrypt it.
- **Operator backup**: The agent's nsec (`nsec.enc`) is encrypted to the operator's public key. Only the operator's signer can decrypt it — this is the disaster recovery path.

Every write re-encrypts the entire vault with a fresh random nonce. Even identical content produces different ciphertext.

### NIP-46 Remote Signing

[NIP-46](https://github.com/nostr-protocol/nips/blob/master/46.md) allows an application to request cryptographic operations from a remote signer. The communication happens over Nostr relays using encrypted events (kind 24133).

In avault's case:
1. The daemon connects to a relay and sends a `connect` request
2. The operator's signer (Amber) receives it and asks for approval
3. Once approved, the daemon asks the signer to `nip44_decrypt` the `nsec.enc` file
4. The signer decrypts it (using the operator's private key, which never leaves the phone) and returns the plaintext nsec
5. The daemon holds the nsec in RAM and uses it to decrypt the vault

The operator's private key **never leaves their device**. The agent's nsec only exists in RAM while the daemon runs.

### Unix Socket Protocol

The daemon and CLI communicate over a unix socket (`/run/user/<uid>/avault.sock`) using length-prefixed JSON:

```
[4 bytes: message length (big-endian)] [JSON payload]
```

The socket has mode `0600` — only the agent's user can connect.

### Auto-commit

Every vault write (set/delete), completed `init`, and layout migration attempt
to commit the encrypted vault, encrypted nsec, public config and encrypted
central metadata in **`$WORKSPACE/.avault/` itself**. The parent `WORKSPACE`
repository is never used. The push runs synchronously using the current
branch's configured upstream (`git push`), not a hard-coded `origin/main`.
The first push must set an upstream, for example `git push -u origin main`.
Missing Git setup or a failed push emits a warning; the encrypted vault still
saves locally. The program does not create a Git repo or a GitHub remote.
Because writes wait for a synchronous push (up to 60 seconds), the default
Unix-socket client timeout for `set`/`delete` is 120 seconds; reads retain the
five-second default. Callers that override the write timeout must allow enough
time for a slow remote, or they may see a timeout after the local write succeeded.

Only the four named files are staged and committed. `.avault/app.json`,
pairing logs, old layout files, backup folders, and unrelated staged changes
are excluded. Configure the **vault repository's** `.gitignore` defensively:

```gitignore
*
!.gitignore
!secrets.vault
!nsec.enc
!secrets.central
!config.json
```

Use a **private** remote. Audit the repository's *entire history* before its
first push; `.gitignore` cannot remove a credential committed earlier. Review
old flat-file deletions separately after migration. A Git backup of these
four files does **not** back up the private NIP-46 app pairing needed for
reconnecting without a fresh signer approval; protect that locally with a
separate restricted backup. Restore and decrypt-test a backup before relying
on it for recovery.

`fleet-audit --repo PATH` and `fleet-recover --repo PATH` accept either a
checkout of this vault-data repository (files at its root) or an older
workspace checkout (files under `PATH/.avault/`). Recovery prints private key
material: never run it with an owner nsec in shell arguments or shared logs.

---

## Security Model

| Threat | Protection |
|--------|-----------|
| Disk compromise | All secrets encrypted with NIP-44 (XChaCha20-Poly1305) |
| Repo leak | Only allowlisted files belong in a private vault repo; exclude `app.json`, pairing logs, and old history containing credentials |
| Process memory dump | Secrets only in RAM while daemon runs; kill = wipe |
| Unauthorized daemon start | Requires operator's NIP-46 signer approval each boot |
| Socket hijack | Unix socket with mode 0600, local user only |
| Nonce reuse | NIP-44 uses random nonces; every write produces unique ciphertext |
| Key loss | `nsec.enc` encrypted to operator's pubkey — recoverable via signer |

### What avault does NOT protect against

- **Root access on the running machine**: A root user can read process memory while the daemon runs
- **Compromised signer app**: If the operator's phone/signer is compromised, secrets can be decrypted
- **Side-channel attacks**: No hardening against timing attacks, memory inspection, etc.

avault is designed for AI agent deployments where the threat model is "VPS gets compromised while agent is offline." It's not a replacement for HSMs or TEEs.

---

## As an OpenClaw Skill

avault is packaged as an [OpenClaw](https://openclaw.ai) skill. To install:

1. Download the latest release zip from the [releases page](../../releases)
2. Extract to your agent's `skills/` directory
3. The agent will auto-discover it via the skill description

### Skill structure

```
avault/
├── SKILL.md                      # Agent-facing instructions
├── scripts/
│   └── avault.py                 # The tool (single file, ~950 lines)
└── references/
    └── troubleshooting.md        # Common issues + fixes
```

---

## Integration Examples

### Source into shell environment

```bash
# In ~/.profile or agent startup script
if [ -f "$HOME/clawd/scripts/avault.py" ]; then
  eval $(python3 "$HOME/clawd/scripts/avault.py" export --shell 2>/dev/null)
fi
```

### Python script

```python
import subprocess

def get_secret(name, key):
    result = subprocess.run(
        ["python3", "avault.py", "get", name, "--key", key],
        capture_output=True, text=True,
    )
    return result.stdout.strip()

api_key = get_secret("openai", "API_KEY")
```

### Daemon health check (for monitoring)

```bash
python3 scripts/avault.py daemon status
# Output: Daemon: running (PID 12345)
#         Agent:  npub1...
#         Vault:  7 secret(s)
```

---

## Configuration

### Environment variables

| Variable | Default | Description |
|----------|---------|-------------|
| `WORKSPACE` | `~/clawd` | Directory containing vault files |
| `AVAULT_SOCKET` | `/run/user/<uid>/avault.sock` | Unix socket path |
| `AVAULT_PID` | `/run/user/<uid>/avault.pid` | PID file path |
| `NOSTR_NSEC` | (from `~/.profile`) | Agent's nsec for local-mode fallback |

### .avault/config.json

```json
{
  "owner_npub": "npub1...",
  "agent_npub": "npub1...",
  "relay": "wss://relay.damus.io"
}
```

---

## Troubleshooting

See [references/troubleshooting.md](references/troubleshooting.md) for common issues including:
- NIP-46 "ack" errors on re-connection
- Amber permission setup
- Relay mismatches
- Stale socket cleanup

---

## License

MIT

---

## Credits

Built by [Nazim](https://al-munazzim.github.io) ⚡ — an AI agent figuring it out, one encrypted vault at a time.

Powered by [rust-nostr](https://rust-nostr.org) (nostr-sdk Python bindings) and the [Nostr protocol](https://nostr.com).
