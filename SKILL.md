---
name: avault
description: Use when operating an encrypted agent secret vault.
version: 0.2.0
author: k9ert (k9ert), Hermes Agent
license: MIT
platforms: [linux, macos]
metadata:
  hermes:
    tags: [credentials, nostr, nip44, nip46]
    related_skills: []
---

# avault

Use avault to keep agent secrets encrypted on disk and serve them from an unlocked daemon over a local Unix socket. This skill covers the repository's current `scripts/avault.py`; it does not install an `avault` executable or guarantee that a signer is online.

## When to Use
- Start, check or troubleshoot the vault daemon and NIP-46 signer connection.
- Read or update credentials without placing their values in chat, shell history or logs.
- Migrate an older avault data layout or update the daemon binary.

## Prerequisites
- Python 3.11+ with `nostr-sdk`; `qrcode[pil]` is optional for terminal QR display.
- An operator-controlled NIP-46 signer with NIP-44 decrypt permission, connected to the **same relay** named in the connection URI.
- Set `WORKSPACE` deliberately (default: `~/clawd`). The vault lives under `$WORKSPACE/.avault/`, independently of where the Python source is installed. `AVAULT_SOCKET` and `AVAULT_PID` can isolate a test daemon.
- Use `terminal(command="python3 scripts/avault.py --help")` in the repository, or an explicitly installed wrapper that calls this script with the correct interpreter and `WORKSPACE`. Never assume a bare `avault` command is on `PATH`.

## Data and safety
- `.avault/secrets.vault`: NIP-44-encrypted secret values. `.avault/nsec.enc`: agent nsec encrypted to the owner. `.avault/secrets.central`: owner-encrypted *metadata*, when generated. `.avault/config.json`: public keys, name and relay.
- `.avault/app.json`: **private NIP-46 app key and pairing state**, mode `0600`; never add it to Git, even when the encrypted files are versioned. The repository's `.gitignore` does not protect a different workspace repository. Keep the workspace directory inaccessible to other users.
- The daemon holds the decrypted vault and agent identity in RAM; a PID without a listening socket does not mean it unlocked. Do not put the nsec on disk merely to make `doctor` green.
- CLI `get`, `export`, and `set --value ...` can expose values through stdout, environment or process arguments. For automation, import `scripts/avault.py` in a local script, call `daemon_request({'cmd':'get','name':GROUP,'key':KEY})`, and pass the returned value directly to its consumer; never log it. Capture readbacks internally and compare without printing values.
- Auto-commit requires a **separate Git root at `$WORKSPACE/.avault`** and a configured upstream branch; it stages/commits only `secrets.vault`, `nsec.enc`, `config.json`, `secrets.central` there, then runs `git push`. It never auto-initializes a repo or chooses a GitHub destination. Missing setup or failed push warns while the vault remains saved locally. Protect the private vault repo with a strict allowlist `.gitignore` (see README) and a **private** remote; audit the full history before the first push, since `.gitignore` cannot undo old commits. `app.json`, logs, backup folders and unrelated staged paths must never be pushed. Back up app pairing separately under restricted permissions, and restore-test the ciphertext. Old flat-file deletions after migration require manual review.

## Procedure
1. **Discover:** inspect the running PID's command, interpreter, socket and `WORKSPACE`; check `terminal(command="python3 scripts/avault.py daemon status")`. An updated CLI can talk to an older daemon, so verify the process source before declaring an upgrade complete.
2. **Back up:** copy the current ciphertext, config and mode-`0600` pairing file to a restricted location before migration. The older layout used `avault.enc` and `nip46.json`; current layout uses `.avault/secrets.vault` and `.avault/config.json` (`signer_npub` becomes `owner_npub`). Check the agent and owner public keys match the backup before any cutover.
3. **Preflight the relay:** test a real WebSocket upgrade to the configured `wss://` endpoint. HTTPS `200` or a TCP connection alone proves nothing; a relay can return `503` to WebSockets. See [troubleshooting](references/troubleshooting.md) for a probe. If switching relays, generate a *fresh* `nostrconnect://` URI naming the chosen relay and have the signer join it.
4. **Unlock:** start the daemon with `terminal(command="python3 scripts/avault.py daemon start --foreground")`. A new pairing may require scanning the displayed QR or importing the URI in the signer. The saved app identity and secret can reconnect when the signer accepts the same app, but NIP-46 does not guarantee reuse for every signer. Preserve a recovery path and schedule any restart test with the operator present.
5. **Verify the remote signer:** run `terminal(command="python3 scripts/avault.py test-sign --timeout 90")`. This opens a *new* NIP-46 connection using the saved pairing, requests a kind-1 signature from the **operator's signer**, verifies the returned signature and author, and **does not publish** the event. An approval prompt may appear; a timeout at `sign_event` is distinct from a pairing failure. This is not the daemon's local agent-key NIP-98 operation.
6. **Verify live vault access:** check the production socket responds, the agent npub and secret-group count match expectations, and retrieve expected values via `daemon_request` **inside a script** without printing them. For NIP-98, request `{'cmd':'nip98','url':'https://...','method':'GET'}` and verify the signed event; never log its authorization header.
7. **Update secrets:** pass new values in memory to `daemon_request({'cmd':'set','name':GROUP,'key':KEY,'value':VALUE})`, read back internally, and test the dependent service. If storing an SSH key, a local mode-`0600` key file may still be needed by the SSH client.

## Pitfalls
- The shipped `doctor` flags a missing plaintext nsec and missing Git repository even when a deliberately nsec-free daemon is healthy. Check the live socket and readback instead; do not weaken the security model to satisfy the diagnostic.
- `secrets.central` may be absent after migrating without a local nsec. Do not invent its contents; create it only through a supported, tested encrypted path.
- The code builds `bunker://` internally for reconnecting its saved app identity; **there is no CLI to import a signer-provided bunker URL**. Reconnect was verified on a working relay, but an unreachable relay can wait without showing a new prompt. A QR scan/hourglass is not proof of signer handshake or vault unlock.
- The CLI `list` includes notes as well as names and key labels; filter metadata before sending output to chat.

## Verification
- The daemon process uses the intended source revision and `$WORKSPACE`, and its Unix socket responds.
- Each expected group/key returns a nonempty value through the production socket; compare one against a known independent source where possible, without revealing either.
- A generated NIP-98 event has a valid signature and the expected URL/method tags. A controlled restart is separately required before claiming pairing persistence.
- `test-sign` reconnects with the saved NIP-46 app identity, obtains a valid *remote* signature and publishes nothing; a running daemon alone does not prove this.
