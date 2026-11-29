# Troubleshooting

## Signer shows an hourglass, daemon has no socket

First inspect the *live* daemon source, PID and output. A running Python process and an HTTPS `200` do not prove the NIP-46 relay works. Probe the configured relay with a real WebSocket upgrade (replace HOST):

```sh
curl -sS --http1.1 --max-time 8 -o /dev/null -w '%{http_code}\n' \
  -H 'Connection: Upgrade' -H 'Upgrade: websocket' \
  -H 'Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==' \
  -H 'Sec-WebSocket-Version: 13' https://HOST/
```

`101` means the upgrade succeeded; curl can then time out because the socket stays open. `503` means this relay is not usable for the handshake from this host. Confirm with a WebSocket client if uncertain. The signer must join the relay in the *current* `nostrconnect://` URI; changing only `.avault/config.json` does not move an in-flight pairing. Stop the waiting daemon, choose a reachable relay, generate a fresh URI and scan that URI instead of reusing an earlier QR. Do not publish its bearer token unless the operator explicitly chooses that channel.

## Saved pairing hangs or `connect` returns `ack`

The saved `.avault/app.json` contains a private app key and a pairing secret. A NIP-46 `bunker://` token may be single-use for *new clients*, but the same authorized app key can reconnect when the signer permits it. This was verified by requesting a fresh remote signature over a healthy relay; it is not guaranteed for every signer. If reconnect waits with no request, test the **WebSocket relay** before discarding the pairing. A no-secret `bunker://` URL may parse yet still time out. Preserve the old pairing file privately before using a fresh `nostrconnect://` scan, and do not treat a timeout as proof that the key was lost. A `test-sign` timeout *after* `NIP-46 signer connected` means the signer may still need to approve `sign_event`.

## NIP-44 decrypt timeout

The signer must be online on the chosen relay and allow `nip44_decrypt` for this app. After the connection milestone, check its permission request; absence of a request can instead mean transport or pairing failure.

## Upgrading an older layout

The current paths are `$WORKSPACE/.avault/{secrets.vault,nsec.enc,config.json,app.json}`. An older installation may use `avault.enc`, `nsec.enc`, `nip46.json` and an app pairing file elsewhere. Set `WORKSPACE` explicitly and back up the exact live files before migration. Auto-commit requires `$WORKSPACE/.avault/` itself to be a Git root with an upstream; it does not use or push the parent workspace repository. It commits only four intended public/encrypted files; old flat-file removals require manual review. Keep the private app key and pairing logs ignored in the vault repository and audit its history before the first push. A failed push warns but does not roll back the local vault write. Do not put an unencrypted nsec into the environment just to make `doctor` green.

## Socket permission or stale socket

Check the process associated with `AVAULT_PID` and whether `AVAULT_SOCKET` is actually listening before deleting either file. The default uses `$XDG_RUNTIME_DIR/avault.sock` when available, otherwise a per-user runtime directory. A stale socket may be removed only after confirming the daemon is not running. Start via `python3 scripts/avault.py daemon start --foreground` with the intended `WORKSPACE`; verify `daemon status` and a confidential readback, not just the new PID.
