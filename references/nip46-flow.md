# NIP-46 signer flow

avault uses the operator's NIP-46 signer to decrypt the agent's encrypted nsec. The **agent** key then decrypts the vault in daemon RAM; the **operator** key stays with the signer. `test-sign` separately tests a remote operator signature and does not publish its event.

## Pairing directions

- `nostrconnect://`: **avault** creates a URI/QR containing a client app public key, relay and fresh pairing token. The operator scans/imports it in Amber or another compatible signer. On successful unlock, avault saves the app key/token to mode-`0600` `.avault/app.json` for later reconnection.
- `bunker://`: in the protocol, a **signer** can provide a URL for a client to import. **avault does not currently accept an externally supplied bunker URL.** Its code constructs a `bunker://` URI internally from the configured owner/relay and saved `.avault/app.json` identity and token when reconnecting. Parsing the URI in `nostr-sdk` does not by itself implement an import workflow or authorize a new app. A signer-provided URL without a token may parse but need not authorize an unknown app.

A signer may recognize the same saved app key/token and allow reuse on a later connection. This internal reconnect was verified with a fresh remote signature on a reachable relay; **importing a new signer-provided `bunker://` URL has not been implemented or tested**. Reuse is signer-dependent: a token for onboarding a *different* app is generally one-time. Do not discard pairing data just because a relay is down.

## Initial setup

In the repository checkout, with a deliberate `WORKSPACE` directory and `nostr-sdk` installed:

```sh
python3 scripts/avault.py init --owner-npub npub1... --agent-name "my-agent"
python3 scripts/avault.py daemon start --foreground
```

`init` creates `$WORKSPACE/.avault/{secrets.vault,nsec.enc,config.json}`. During a nsec-free unlock, the daemon generates a new app identity, displays a `nostrconnect://` QR, asks the operator's signer to decrypt `nsec.enc`, and only then stores the app pairing in `.avault/app.json`. The signer needs to allow NIP-44 decrypt for this app. The daemon decrypts `secrets.vault` in RAM and listens on its Unix socket. If no socket appears, the vault is **not** unlocked, regardless of process state or a scanning spinner.

## Verify connection and reuse

```sh
python3 scripts/avault.py daemon status
python3 scripts/avault.py test-sign --timeout 90
```

`test-sign` reconnects using the saved app identity; it requests a **kind-1 signature from the remote operator signer**, checks the signature and configured owner pubkey, and does **not** publish the test event. A `sign_event` approval prompt may need action. This is separate from daemon-local NIP-98 signing with the agent key; neither alone proves the other works. Verify confidential vault values through the daemon socket without printing them, and test a daemon restart only in a controlled window with the operator available.

## Relay and security checks

The signer must join the relay named in the URI. A successful HTTPS HEAD or TCP connection is insufficient: test a real WebSocket upgrade (see [troubleshooting](troubleshooting.md)). If it fails, pick a relay reachable from both sides and generate a **new** QR; an old QR references the old relay/session. Keep the one-time URI and `.avault/app.json` private. This source repository ignores `app.json`, but a separate `WORKSPACE` Git repository needs its own ignore rule.

On disk, `secrets.vault` and `nsec.enc` are ciphertext, `config.json` is public connection metadata, and `app.json` is a private app key. A root user or compromised signer can still access secrets; the daemon is not an HSM.
