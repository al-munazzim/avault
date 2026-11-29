"""Tests for avault — Agent Vault."""

import json
import asyncio
import base64
import os
import subprocess
import tempfile
from argparse import Namespace
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch, MagicMock

import pytest
from nostr_sdk import Event

# Import the module under test
import avault


# --- Fixtures ---

@pytest.fixture(autouse=True)
def reset_json_output():
    """Reset global JSON_OUTPUT flag."""
    avault.JSON_OUTPUT = False
    yield
    avault.JSON_OUTPUT = False


@pytest.fixture
def tmp_workspace(tmp_path):
    """Create a temporary workspace with .avault/ directory."""
    old_workspace = avault.WORKSPACE
    old_avault_dir = avault.AVAULT_DIR
    old_vault = avault.VAULT_FILE
    old_nsec_enc = avault.NSEC_ENC_FILE
    old_config = avault.CONFIG_FILE
    old_central = avault.CENTRAL_FILE
    old_profile = avault.PROFILE_FILE
    old_socket = avault.SOCKET_PATH
    old_pid = avault.PID_FILE
    old_legacy_vault = avault._LEGACY_VAULT
    old_legacy_nsec = avault._LEGACY_NSEC_ENC
    old_legacy_nip46 = avault._LEGACY_NIP46

    avault_dir = tmp_path / ".avault"
    avault.WORKSPACE = tmp_path
    avault.AVAULT_DIR = avault_dir
    avault.VAULT_FILE = avault_dir / "secrets.vault"
    avault.NSEC_ENC_FILE = avault_dir / "nsec.enc"
    avault.CONFIG_FILE = avault_dir / "config.json"
    avault.CENTRAL_FILE = avault_dir / "secrets.central"
    avault.PROFILE_FILE = tmp_path / ".profile"
    avault.SOCKET_PATH = tmp_path / "avault.sock"
    avault.PID_FILE = tmp_path / "avault.pid"
    avault._LEGACY_VAULT = tmp_path / "avault.enc"
    avault._LEGACY_NSEC_ENC = tmp_path / "nsec.enc"
    avault._LEGACY_NIP46 = tmp_path / "nip46.json"

    yield tmp_path

    avault.WORKSPACE = old_workspace
    avault.AVAULT_DIR = old_avault_dir
    avault.VAULT_FILE = old_vault
    avault.NSEC_ENC_FILE = old_nsec_enc
    avault.CONFIG_FILE = old_config
    avault.CENTRAL_FILE = old_central
    avault.PROFILE_FILE = old_profile
    avault.SOCKET_PATH = old_socket
    avault.PID_FILE = old_pid
    avault._LEGACY_VAULT = old_legacy_vault
    avault._LEGACY_NSEC_ENC = old_legacy_nsec
    avault._LEGACY_NIP46 = old_legacy_nip46


@pytest.fixture
def mock_keys():
    """Create mock Keys object."""
    keys = Mock()
    keys.secret_key.return_value = Mock()
    keys.public_key.return_value = Mock()
    keys.public_key.return_value.to_bech32.return_value = "npub1test..."
    keys.public_key.return_value.to_hex.return_value = "abc123"
    return keys


@pytest.fixture
def sample_vault():
    """A sample vault dict."""
    return {
        "version": 1,
        "created": "2026-02-20T00:00:00+00:00",
        "secrets": {
            "blink": {
                "values": {"BLINK_API_KEY": "sk-test-123", "BLINK_WALLET": "wallet1"},
                "added": "2026-02-20",
                "rotated": "2026-02-20",
                "note": "Test secret",
            },
            "raindrop": {
                "values": {"RAINDROP_TOKEN": "rd-token-456"},
                "added": "2026-01-15",
                "rotated": "2026-01-15",
                "note": "",
            },
            "old_service": {
                "values": {"OLD_KEY": "old-value"},
                "added": "2025-06-01",
                "rotated": "2025-06-01",
                "note": "Very old",
            },
        },
    }


# --- Tests: Helpers ---

class TestNewVault:
    def test_creates_valid_structure(self):
        v = avault.new_vault()
        assert v["version"] == 1
        assert v["secrets"] == {}
        assert "created" in v

    def test_today_format(self):
        result = avault.today()
        # Should be YYYY-MM-DD
        datetime.strptime(result, "%Y-%m-%d")


class TestParseProfileExports:
    def test_parses_exports(self, tmp_workspace):
        avault.PROFILE_FILE.write_text(
            'export MY_TOKEN="secret123"\n'
            'export ANOTHER_KEY="value456"\n'
        )
        exports = avault.parse_profile_exports()
        assert exports["MY_TOKEN"] == "secret123"
        assert exports["ANOTHER_KEY"] == "value456"

    def test_skips_system_vars(self, tmp_workspace):
        avault.PROFILE_FILE.write_text(
            'export PATH="/usr/bin"\n'
            'export HOME="/home/test"\n'
            'export MY_SECRET="keep"\n'
        )
        exports = avault.parse_profile_exports()
        assert "PATH" not in exports
        assert "HOME" not in exports
        assert exports["MY_SECRET"] == "keep"

    def test_skips_prefixed_vars(self, tmp_workspace):
        avault.PROFILE_FILE.write_text(
            'export NVM_DIR="/home/.nvm"\n'
            'export NODE_PATH="/usr/lib"\n'
            'export SSH_AUTH_SOCK="/tmp/ssh"\n'
            'export REAL_SECRET="yes"\n'
        )
        exports = avault.parse_profile_exports()
        assert "NVM_DIR" not in exports
        assert "NODE_PATH" not in exports
        assert "SSH_AUTH_SOCK" not in exports
        assert exports["REAL_SECRET"] == "yes"

    def test_skips_nostr_nsec(self, tmp_workspace):
        avault.PROFILE_FILE.write_text(
            'export NOSTR_NSEC="nsec1abc"\n'
            'export NOSTR_CONTACTS="abc,def"\n'
        )
        exports = avault.parse_profile_exports()
        assert "NOSTR_NSEC" not in exports
        assert "NOSTR_CONTACTS" in exports

    def test_missing_profile(self, tmp_workspace):
        # Don't create .profile
        exports = avault.parse_profile_exports()
        assert exports == {}

    def test_ignores_comments_and_non_exports(self, tmp_workspace):
        avault.PROFILE_FILE.write_text(
            '# This is a comment\n'
            'MY_VAR="not exported"\n'
            'export REAL_VAR="exported"\n'
        )
        exports = avault.parse_profile_exports()
        assert "MY_VAR" not in exports
        assert exports["REAL_VAR"] == "exported"


class TestGroupExports:
    def test_groups_by_prefix(self):
        exports = {
            "BLINK_API_KEY": "sk1",
            "BLINK_WALLET": "w1",
            "RAINDROP_TOKEN": "rt1",
            "PPQ_API_KEY": "ppq1",
        }
        groups = avault.group_exports(exports)
        assert "blink" in groups
        assert len(groups["blink"]) == 2
        assert "raindrop" in groups
        assert "ppq" in groups

    def test_twitter_special_grouping(self):
        exports = {"AUTH_TOKEN": "at1", "CT0": "ct1"}
        groups = avault.group_exports(exports)
        assert "x_twitter" in groups
        assert groups["x_twitter"]["AUTH_TOKEN"] == "at1"
        assert groups["x_twitter"]["CT0"] == "ct1"

    def test_nostr_excludes_nsec(self):
        exports = {"NOSTR_CONTACTS": "abc,def"}
        groups = avault.group_exports(exports)
        assert "nostr" in groups

    def test_unknown_prefix_uses_first_part(self):
        exports = {"RANDOM_THING": "val"}
        groups = avault.group_exports(exports)
        assert "random" in groups


class TestGetNsecString:
    def test_from_env(self, tmp_workspace):
        with patch.dict(os.environ, {"NOSTR_NSEC": "nsec1fromenv"}):
            assert avault.get_nsec_string() == "nsec1fromenv"

    def test_from_profile(self, tmp_workspace):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NOSTR_NSEC", None)
            avault.PROFILE_FILE.write_text('export NOSTR_NSEC="nsec1fromprofile"\n')
            assert avault.get_nsec_string() == "nsec1fromprofile"

    def test_none_when_missing(self, tmp_workspace):
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NOSTR_NSEC", None)
            # No .profile file
            assert avault.get_nsec_string() is None


# --- Tests: QR Code ---

class TestPrintQR:
    def test_prints_qr(self, capsys):
        avault._print_qr("test data")
        captured = capsys.readouterr()
        # Should have output (Unicode blocks)
        assert len(captured.out) > 0
        # Should contain block characters
        assert any(c in captured.out for c in "▀▄█")

    def test_fallback_without_qrcode(self, capsys):
        old_has = avault.HAS_QRCODE
        avault.HAS_QRCODE = False
        avault._print_qr("test data")
        captured = capsys.readouterr()
        assert "install" in captured.out
        avault.HAS_QRCODE = old_has


# --- Tests: Output helper ---

class TestOutput:
    def test_json_mode(self, capsys):
        avault.JSON_OUTPUT = True
        avault.output({"key": "value"})
        captured = capsys.readouterr()
        parsed = json.loads(captured.out)
        assert parsed["key"] == "value"

    def test_human_mode(self, capsys):
        avault.JSON_OUTPUT = False
        avault.output({"key": "value"}, lambda d: print(f"Key is {d['key']}"))
        captured = capsys.readouterr()
        assert "Key is value" in captured.out

    def test_human_mode_no_fn(self, capsys):
        avault.JSON_OUTPUT = False
        avault.output("plain text")
        captured = capsys.readouterr()
        assert "plain text" in captured.out


# --- Tests: Central Manifest ---

class TestBuildCentralManifest:
    def test_strips_values(self, sample_vault):
        manifest = avault._build_central_manifest(sample_vault)
        assert manifest["version"] == 1
        assert "blink" in manifest["secrets"]
        # Keys listed but no values
        assert "BLINK_API_KEY" in manifest["secrets"]["blink"]["keys"]
        assert "BLINK_WALLET" in manifest["secrets"]["blink"]["keys"]
        assert "values" not in manifest["secrets"]["blink"]
        # Metadata preserved
        assert manifest["secrets"]["blink"]["added"] == "2026-02-20"
        assert manifest["secrets"]["blink"]["note"] == "Test secret"

    def test_empty_vault(self):
        manifest = avault._build_central_manifest(avault.new_vault())
        assert manifest["secrets"] == {}

    def test_all_secrets_represented(self, sample_vault):
        manifest = avault._build_central_manifest(sample_vault)
        assert set(manifest["secrets"].keys()) == {"blink", "raindrop", "old_service"}


# --- Tests: VaultDaemon request handling ---

class TestNip46Boot:
    def test_test_sign_cli_calls_remote_signer(self, tmp_workspace, monkeypatch, capsys):
        async def fake_probe(timeout_secs=30):
            assert timeout_secs == 9
            return "npub-signer"

        monkeypatch.setattr(avault, "remote_sign_probe", fake_probe)
        monkeypatch.setattr("sys.argv", ["avault", "test-sign", "--timeout", "9"])
        avault.main()
        assert "npub-signer" in capsys.readouterr().out

    def test_test_sign_cli_explains_signer_approval_timeout(self, tmp_workspace, monkeypatch):
        async def fake_probe(timeout_secs=30):
            raise RuntimeError("timeout")

        monkeypatch.setattr(avault, "remote_sign_probe", fake_probe)
        monkeypatch.setattr("sys.argv", ["avault", "test-sign"])
        with pytest.raises(SystemExit, match="timed out.*approval"):
            avault.main()

    def test_async_sdk_unlocks_and_reuses_pairing(self, tmp_workspace, monkeypatch):
        """A fresh pairing is saved only after successful decryption and reused."""
        avault.NSEC_ENC_FILE.parent.mkdir()
        avault.NSEC_ENC_FILE.write_text("encrypted-agent-nsec")
        app = Mock()
        app.secret_key.return_value.to_hex.return_value = "app-secret-key"
        app.public_key.return_value.to_hex.return_value = "app-public-key"
        monkeypatch.setattr(avault, "get_nsec_string", lambda: None)
        monkeypatch.setattr(avault.Keys, "generate", lambda: app)
        monkeypatch.setattr(avault.Keys, "parse", lambda value: app if value == "app-secret-key" else "unlocked-agent")
        monkeypatch.setattr(avault, "_print_qr", lambda uri: None)
        uris = []
        monkeypatch.setattr(avault.NostrConnectUri, "parse", lambda uri: uris.append(uri) or uri)
        monkeypatch.setattr(avault.PublicKey, "parse", lambda value: Mock(to_hex=lambda: "owner-hex"))

        class FakeConnect:
            def __init__(self, uri, keys, timeout, _):
                self.uri = uri

            async def get_public_key_async(self):
                return Mock(to_bech32=lambda: "npub-owner")

            async def nip44_decrypt_async(self, pubkey, ciphertext):
                assert ciphertext == "encrypted-agent-nsec"
                return "agent-secret-key"

        monkeypatch.setattr(avault, "NostrConnect", FakeConnect)
        config = {"owner_npub": "npub-owner", "agent_npub": "npub-agent"}
        for _ in range(2):
            assert asyncio.run(avault.VaultDaemon().start_nip46(config)) == "unlocked-agent"
        assert uris[0].startswith("nostrconnect://app-public-key?")
        assert uris[1].startswith("bunker://owner-hex?")
        pairing = avault.AVAULT_DIR / "app.json"
        assert pairing.stat().st_mode & 0o777 == 0o600
        assert json.loads(pairing.read_text())["secret_key"] == "app-secret-key"

    def test_remote_sign_probe_reuses_pairing_and_verifies_signer(self, tmp_workspace, monkeypatch):
        owner = avault.Keys.generate()
        other = avault.Keys.generate()
        avault.AVAULT_DIR.mkdir()
        (avault.AVAULT_DIR / "config.json").write_text(json.dumps({
            "owner_npub": owner.public_key().to_bech32(), "relay": "wss://relay.example"
        }))
        pairing = avault.AVAULT_DIR / "app.json"
        pairing.write_text(json.dumps({"secret_key": other.secret_key().to_hex(), "secret": "saved-token"}))
        pairing.chmod(0o600)
        uris = []
        parse_uri = avault.NostrConnectUri.parse
        monkeypatch.setattr(avault.NostrConnectUri, "parse", lambda raw: uris.append(raw) or parse_uri(raw))

        class FakeConnect:
            def __init__(self, uri, keys, timeout, _):
                assert keys.public_key().to_hex() == other.public_key().to_hex()

            async def get_public_key_async(self):
                return owner.public_key()

            async def sign_event_async(self, unsigned):
                return unsigned.sign(owner)

        monkeypatch.setattr(avault, "NostrConnect", FakeConnect)
        result = asyncio.run(avault.remote_sign_probe())
        assert result == owner.public_key().to_bech32()
        assert uris == [f"bunker://{owner.public_key().to_hex()}?relay=wss://relay.example&secret=saved-token"]

    def test_remote_sign_probe_rejects_unprotected_pairing_file(self, tmp_workspace):
        avault.AVAULT_DIR.mkdir()
        (avault.AVAULT_DIR / "config.json").write_text(json.dumps({"owner_npub": "npub-test", "relay": "wss://relay.example"}))
        pairing = avault.AVAULT_DIR / "app.json"
        pairing.write_text(json.dumps({"secret_key": "private", "secret": "token"}))
        pairing.chmod(0o644)
        with pytest.raises(PermissionError):
            asyncio.run(avault.remote_sign_probe())

    def test_remote_sign_probe_rejects_a_different_signed_event(self, tmp_workspace, monkeypatch):
        owner = avault.Keys.generate()
        app = avault.Keys.generate()
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({
            "owner_npub": owner.public_key().to_bech32(), "relay": "wss://relay.example"
        }))
        pairing = avault.AVAULT_DIR / "app.json"
        pairing.write_text(json.dumps({"secret_key": app.secret_key().to_hex(), "secret": "token"}))
        pairing.chmod(0o600)

        class FakeConnect:
            def __init__(self, *args):
                pass

            async def get_public_key_async(self):
                return owner.public_key()

            async def sign_event_async(self, unsigned):
                return avault.EventBuilder(avault.Kind(1), "different content").finalize(owner)

        monkeypatch.setattr(avault, "NostrConnect", FakeConnect)
        with pytest.raises(ValueError, match="Remote signature verification failed"):
            asyncio.run(avault.remote_sign_probe())


def test_auto_commit_excludes_pairing_and_unrelated_staged_files(tmp_workspace, monkeypatch):
    avault.AVAULT_DIR.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "vault-backup", str(avault.AVAULT_DIR)], check=True)
    for key, value in (("user.name", "Test"), ("user.email", "test@example.org")):
        subprocess.run(["git", "config", key, value], cwd=avault.AVAULT_DIR, check=True)
    remote = tmp_workspace / "backup.git"
    subprocess.run(["git", "init", "--bare", "-q", "-b", "vault-backup", str(remote)], check=True)
    subprocess.run(["git", "remote", "add", "backup", str(remote)], cwd=avault.AVAULT_DIR, check=True)
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "initial"], cwd=avault.AVAULT_DIR, check=True)
    subprocess.run(["git", "push", "-q", "-u", "backup", "vault-backup"], cwd=avault.AVAULT_DIR, check=True)
    for name in ("secrets.vault", "nsec.enc", "config.json", "secrets.central", "app.json"):
        (avault.AVAULT_DIR / name).write_text("test fixture")
    (avault.AVAULT_DIR / "unrelated.txt").write_text("pre-staged")
    subprocess.run(["git", "add", "app.json", "unrelated.txt"], cwd=avault.AVAULT_DIR, check=True)
    avault._auto_commit()
    committed = subprocess.check_output(
        ["git", "show", "--pretty=format:", "--name-only", "HEAD"], cwd=avault.AVAULT_DIR, text=True
    ).splitlines()
    assert committed == ["config.json", "nsec.enc", "secrets.central", "secrets.vault"]
    assert subprocess.check_output(["git", "diff", "--cached", "--name-only"], cwd=avault.AVAULT_DIR, text=True).splitlines() == ["app.json", "unrelated.txt"]
    assert subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=avault.AVAULT_DIR) == subprocess.check_output(
        ["git", "rev-parse", "refs/heads/vault-backup"], cwd=remote
    )


def test_init_pushes_all_completed_vault_files(tmp_workspace, monkeypatch):
    avault.AVAULT_DIR.mkdir()
    subprocess.run(["git", "init", "-q", "-b", "main", str(avault.AVAULT_DIR)], check=True)
    for key, value in (("user.name", "Test"), ("user.email", "test@example.org")):
        subprocess.run(["git", "config", key, value], cwd=avault.AVAULT_DIR, check=True)
    remote = tmp_workspace / "backup.git"
    subprocess.run(["git", "init", "--bare", "-q", "-b", "main", str(remote)], check=True)
    subprocess.run(["git", "remote", "add", "origin", str(remote)], cwd=avault.AVAULT_DIR, check=True)
    subprocess.run(["git", "commit", "-q", "--allow-empty", "-m", "initial"], cwd=avault.AVAULT_DIR, check=True)
    subprocess.run(["git", "push", "-q", "-u", "origin", "main"], cwd=avault.AVAULT_DIR, check=True)
    owner, agent = avault.Keys.generate(), avault.Keys.generate()
    monkeypatch.setattr(avault, "get_keys", lambda: agent)
    monkeypatch.setattr(avault, "get_nsec_string", lambda: agent.secret_key().to_bech32())
    avault.cmd_init(Namespace(owner_npub=owner.public_key().to_bech32(), agent_name="test-agent"))
    names = subprocess.check_output(
        ["git", "--git-dir", str(remote), "ls-tree", "--name-only", "-r", "main"], text=True
    ).splitlines()
    assert names == ["config.json", "nsec.enc", "secrets.central", "secrets.vault"]


class TestDaemonRequests:
    def setup_method(self):
        self.daemon = avault.VaultDaemon()
        self.daemon.keys = Mock()
        self.daemon.keys.public_key.return_value = Mock()
        self.daemon.keys.public_key.return_value.to_bech32.return_value = "npub1test"
        self.daemon.owner_pk = Mock()
        self.daemon.vault = {
            "version": 1,
            "secrets": {
                "blink": {
                    "values": {"BLINK_API_KEY": "sk-123"},
                    "added": "2026-02-20",
                    "rotated": "2026-02-20",
                    "note": "test",
                }
            },
        }

    def test_status(self):
        resp = self.daemon.handle_request({"cmd": "status"})
        assert resp["ok"] is True
        assert resp["data"]["running"] is True
        assert resp["data"]["secrets_count"] == 1

    def test_nip98_signs_url_and_method_with_agent_identity(self):
        self.daemon.keys = avault.Keys.generate()
        resp = self.daemon.handle_request({
            "cmd": "nip98", "url": "https://example.org/api/account", "method": "POST"
        })
        assert resp["ok"] is True
        scheme, token = resp["data"]["header"].split(" ", 1)
        assert scheme == "Nostr"
        event = json.loads(base64.b64decode(token))
        assert event["kind"] == 27235
        assert ["u", "https://example.org/api/account"] in event["tags"]
        assert ["method", "POST"] in event["tags"]
        assert Event.from_json(json.dumps(event)).verify()
        assert resp["data"]["pubkey"] == event["pubkey"]

    def test_nip98_refuses_invalid_url(self):
        self.daemon.keys = avault.Keys.generate()
        resp = self.daemon.handle_request({"cmd": "nip98", "url": "file:///etc/passwd"})
        assert resp["ok"] is False

    def test_list(self):
        resp = self.daemon.handle_request({"cmd": "list"})
        assert resp["ok"] is True
        assert "blink" in resp["data"]
        assert "BLINK_API_KEY" in resp["data"]["blink"]["keys"]

    def test_get_all_keys(self):
        resp = self.daemon.handle_request({"cmd": "get", "name": "blink"})
        assert resp["ok"] is True
        assert resp["data"]["BLINK_API_KEY"] == "sk-123"

    def test_get_specific_key(self):
        resp = self.daemon.handle_request({"cmd": "get", "name": "blink", "key": "BLINK_API_KEY"})
        assert resp["ok"] is True
        assert resp["data"] == "sk-123"

    def test_get_missing_secret(self):
        resp = self.daemon.handle_request({"cmd": "get", "name": "nonexistent"})
        assert resp["ok"] is False
        assert "not found" in resp["error"]

    def test_get_missing_key(self):
        resp = self.daemon.handle_request({"cmd": "get", "name": "blink", "key": "NOPE"})
        assert resp["ok"] is False
        assert "not found" in resp["error"]

    @patch("avault.save_vault")
    def test_set_new_secret(self, mock_save):
        resp = self.daemon.handle_request({
            "cmd": "set", "name": "new_svc", "key": "API_KEY", "value": "new-val"
        })
        assert resp["ok"] is True
        assert "new_svc" in self.daemon.vault["secrets"]
        assert self.daemon.vault["secrets"]["new_svc"]["values"]["API_KEY"] == "new-val"
        mock_save.assert_called_once()

    @patch("avault.save_vault")
    def test_set_existing_secret(self, mock_save):
        resp = self.daemon.handle_request({
            "cmd": "set", "name": "blink", "key": "BLINK_NEW", "value": "val2"
        })
        assert resp["ok"] is True
        assert self.daemon.vault["secrets"]["blink"]["values"]["BLINK_NEW"] == "val2"
        # Original key still there
        assert self.daemon.vault["secrets"]["blink"]["values"]["BLINK_API_KEY"] == "sk-123"

    @patch("avault.save_vault")
    def test_set_with_note(self, mock_save):
        resp = self.daemon.handle_request({
            "cmd": "set", "name": "blink", "key": "X", "value": "Y", "note": "Updated"
        })
        assert resp["ok"] is True
        assert self.daemon.vault["secrets"]["blink"]["note"] == "Updated"

    def test_set_missing_fields(self):
        resp = self.daemon.handle_request({"cmd": "set", "name": "x"})
        assert resp["ok"] is False

    @patch("avault.save_vault")
    def test_delete(self, mock_save):
        resp = self.daemon.handle_request({"cmd": "delete", "name": "blink"})
        assert resp["ok"] is True
        assert "blink" not in self.daemon.vault["secrets"]
        mock_save.assert_called_once()

    def test_delete_missing(self):
        resp = self.daemon.handle_request({"cmd": "delete", "name": "nope"})
        assert resp["ok"] is False

    def test_export(self):
        resp = self.daemon.handle_request({"cmd": "export"})
        assert resp["ok"] is True
        assert resp["data"]["BLINK_API_KEY"] == "sk-123"

    def test_shutdown(self):
        resp = self.daemon.handle_request({"cmd": "shutdown"})
        assert resp["ok"] is True
        assert self.daemon.running is False

    def test_unknown_command(self):
        resp = self.daemon.handle_request({"cmd": "bogus"})
        assert resp["ok"] is False
        assert "Unknown" in resp["error"]

    def test_list_no_vault(self):
        self.daemon.vault = None
        resp = self.daemon.handle_request({"cmd": "list"})
        assert resp["ok"] is False

    def test_get_no_vault(self):
        self.daemon.vault = None
        resp = self.daemon.handle_request({"cmd": "get", "name": "x"})
        assert resp["ok"] is False

    @patch("avault.save_vault")
    def test_set_passes_owner_pk(self, mock_save):
        """save_vault called with owner_pk from daemon."""
        self.daemon.handle_request({
            "cmd": "set", "name": "svc", "key": "K", "value": "V"
        })
        _, kwargs = mock_save.call_args
        # Called as save_vault(vault, keys, owner_pk)
        args = mock_save.call_args[0]
        assert len(args) == 3
        assert args[2] is self.daemon.owner_pk


# --- Tests: Protocol ---

class TestProtocol:
    def test_send_recv_roundtrip(self):
        """Test length-prefixed JSON protocol."""
        import socket as sock_mod
        server = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
        with tempfile.TemporaryDirectory() as td:
            path = os.path.join(td, "test.sock")
            server.bind(path)
            server.listen(1)

            client = sock_mod.socket(sock_mod.AF_UNIX, sock_mod.SOCK_STREAM)
            client.connect(path)

            conn, _ = server.accept()

            test_msg = {"cmd": "test", "data": "hello world"}
            avault.send_msg(client, test_msg)
            received = avault.recv_msg(conn)

            assert received == test_msg

            client.close()
            conn.close()
            server.close()


# --- Tests: cmd_doctor ---

class TestDoctor:
    def test_git_check_requires_a_separate_avault_repository(self, tmp_workspace, capsys):
        subprocess.run(["git", "init", "-q", str(tmp_workspace)], check=True)
        avault.AVAULT_DIR.mkdir()
        avault.JSON_OUTPUT = True
        with pytest.raises(SystemExit):
            avault.cmd_doctor(Mock())
        checks = json.loads(capsys.readouterr().out)["checks"]
        assert next(c for c in checks if c["check"] == "git_repo")["ok"] is False
        subprocess.run(["git", "init", "-q", str(avault.AVAULT_DIR)], check=True)
        with pytest.raises(SystemExit):
            avault.cmd_doctor(Mock())
        checks = json.loads(capsys.readouterr().out)["checks"]
        assert next(c for c in checks if c["check"] == "git_repo")["ok"] is True

    def test_doctor_checks_structure(self, tmp_workspace, capsys):
        """Doctor should check prerequisites and report."""
        avault.JSON_OUTPUT = True

        # No files exist, nsec not in env
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NOSTR_NSEC", None)
            with pytest.raises(SystemExit):
                avault.cmd_doctor(Mock())

        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert "checks" in result
        assert result["all_ok"] is False
        # nostr-sdk should be OK (we imported it)
        sdk_check = next(c for c in result["checks"] if c["check"] == "nostr-sdk")
        assert sdk_check["ok"] is True

    def test_doctor_checks_avault_dir(self, tmp_workspace, capsys):
        """Doctor checks .avault/ directory existence."""
        avault.JSON_OUTPUT = True
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NOSTR_NSEC", None)
            with pytest.raises(SystemExit):
                avault.cmd_doctor(Mock())

        result = json.loads(capsys.readouterr().out)
        dir_check = next(c for c in result["checks"] if c["check"] == ".avault/")
        assert dir_check["ok"] is False

    def test_doctor_checks_config_json(self, tmp_workspace, capsys):
        """Doctor checks config.json."""
        avault.JSON_OUTPUT = True
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({
            "owner_npub": "npub1test",
            "agent_npub": "npub1agent",
            "relay": "wss://relay.test",
        }))
        with patch.dict(os.environ, {}, clear=False):
            os.environ.pop("NOSTR_NSEC", None)
            with pytest.raises(SystemExit):
                avault.cmd_doctor(Mock())

        result = json.loads(capsys.readouterr().out)
        config_check = next(c for c in result["checks"] if c["check"] == "config.json")
        assert config_check["ok"] is True
        relay_check = next(c for c in result["checks"] if c["check"] == "relay")
        assert relay_check["ok"] is True


# --- Tests: cmd_stale ---

class TestStale:
    @patch("avault.daemon_running", return_value=False)
    @patch("avault.get_keys")
    @patch("avault.load_vault")
    def test_stale_detection(self, mock_load, mock_keys, mock_dr, capsys, tmp_workspace, sample_vault):
        mock_keys.return_value = Mock()
        sample_vault["secrets"]["blink"]["rotated"] = datetime.now(timezone.utc).date().isoformat()
        mock_load.return_value = sample_vault

        avault.JSON_OUTPUT = True
        args = Mock()
        args.days = 30

        avault.cmd_stale(args)

        captured = capsys.readouterr()
        result = json.loads(captured.out)
        assert result["threshold_days"] == 30

        stale_names = [s["name"] for s in result["stale"]]
        fresh_names = [s["name"] for s in result["fresh"]]

        # old_service (2025-06-01) should be stale
        assert "old_service" in stale_names
        # blink (2026-02-20) should be fresh
        assert "blink" in fresh_names

    @patch("avault.daemon_running", return_value=False)
    @patch("avault.get_keys")
    @patch("avault.load_vault")
    def test_all_fresh(self, mock_load, mock_keys, mock_dr, capsys, tmp_workspace):
        mock_keys.return_value = Mock()
        mock_load.return_value = {
            "version": 1,
            "secrets": {
                "fresh": {"values": {"K": "V"}, "added": avault.today(), "rotated": avault.today()},
            },
        }

        avault.JSON_OUTPUT = True
        args = Mock()
        args.days = 90
        avault.cmd_stale(args)

        result = json.loads(capsys.readouterr().out)
        assert len(result["stale"]) == 0
        assert len(result["fresh"]) == 1


# --- Tests: cmd_migrate --dry-run ---

class TestMigrateDryRun:
    @patch("avault.save_vault")
    @patch("avault.get_keys")
    @patch("avault.load_vault")
    def test_dry_run_no_changes(self, mock_load, mock_keys, mock_save, tmp_workspace):
        mock_keys.return_value = Mock()
        vault = avault.new_vault()
        mock_load.return_value = vault

        avault.PROFILE_FILE.write_text('export NEW_SECRET="val"\n')

        args = Mock()
        args.dry_run = True
        avault.cmd_migrate(args)

        # Vault should NOT be saved in dry-run mode
        mock_save.assert_not_called()
        # Vault should still be empty
        assert len(vault["secrets"]) == 0

    @patch("avault.save_vault")
    @patch("avault.get_keys")
    @patch("avault.load_vault")
    def test_real_migrate(self, mock_load, mock_keys, mock_save, tmp_workspace):
        mock_keys.return_value = Mock()
        vault = avault.new_vault()
        mock_load.return_value = vault

        avault.PROFILE_FILE.write_text('export BLINK_API_KEY="sk-test"\n')

        args = Mock()
        args.dry_run = False
        avault.cmd_migrate(args)

        # Vault should be saved
        mock_save.assert_called_once()
        assert "blink" in vault["secrets"]


# --- Tests: cmd_audit ---

class TestAudit:
    @patch("avault.get_keys")
    @patch("avault.load_vault")
    def test_in_sync(self, mock_load, mock_keys, capsys, tmp_workspace):
        mock_keys.return_value = Mock()
        mock_load.return_value = {
            "version": 1,
            "secrets": {
                "svc": {"values": {"MY_KEY": "val"}, "added": "2026-01-01", "rotated": "2026-01-01"},
            },
        }
        avault.PROFILE_FILE.write_text('export MY_KEY="val"\n')

        avault.JSON_OUTPUT = True
        avault.cmd_audit(Mock())

        result = json.loads(capsys.readouterr().out)
        assert result["in_sync"] is True

    @patch("avault.get_keys")
    @patch("avault.load_vault")
    def test_out_of_sync(self, mock_load, mock_keys, capsys, tmp_workspace):
        mock_keys.return_value = Mock()
        mock_load.return_value = {
            "version": 1,
            "secrets": {
                "svc": {"values": {"VAULT_ONLY": "val"}, "added": "2026-01-01", "rotated": "2026-01-01"},
            },
        }
        avault.PROFILE_FILE.write_text('export PROFILE_ONLY="val"\n')

        avault.JSON_OUTPUT = True
        avault.cmd_audit(Mock())

        result = json.loads(capsys.readouterr().out)
        assert result["in_sync"] is False
        assert "PROFILE_ONLY" in result["only_in_profile"]
        assert "VAULT_ONLY" in result["only_in_vault"]


# --- Tests: Auto-migration ---

class TestAutoMigrate:
    def test_migrates_old_flat_files(self, tmp_workspace):
        """Old flat files -> .avault/ directory."""
        # Create old-style files
        (tmp_workspace / "avault.enc").write_text("encrypted-vault-data\n")
        (tmp_workspace / "nsec.enc").write_text("encrypted-nsec-data\n")
        (tmp_workspace / "nip46.json").write_text(json.dumps({
            "signer_npub": "npub1oldowner",
            "agent_npub": "npub1agent",
            "agent_name": "mybot",
            "relay": "wss://relay.test",
        }))

        with patch("avault.get_nsec_string", return_value=None):
            result = avault.auto_migrate_layout()

        assert result is True
        assert avault.AVAULT_DIR.is_dir()
        assert avault.VAULT_FILE.read_text() == "encrypted-vault-data\n"
        assert avault.NSEC_ENC_FILE.read_text() == "encrypted-nsec-data\n"
        # Old files removed
        assert not (tmp_workspace / "avault.enc").exists()
        assert not (tmp_workspace / "nsec.enc").exists()
        assert not (tmp_workspace / "nip46.json").exists()
        # Config renamed signer_npub -> owner_npub
        config = json.loads(avault.CONFIG_FILE.read_text())
        assert config["owner_npub"] == "npub1oldowner"
        assert "signer_npub" not in config

    def test_no_migration_when_avault_dir_exists(self, tmp_workspace):
        """Skip migration if .avault/ already exists."""
        avault.AVAULT_DIR.mkdir()
        (tmp_workspace / "avault.enc").write_text("old-data\n")
        result = avault.auto_migrate_layout()
        assert result is False
        # Old file still there
        assert (tmp_workspace / "avault.enc").exists()

    def test_no_migration_when_no_legacy_files(self, tmp_workspace):
        """Skip migration if no legacy files exist."""
        result = avault.auto_migrate_layout()
        assert result is False


# --- Tests: load_config ---

class TestLoadConfig:
    def test_loads_config(self, tmp_workspace):
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({
            "owner_npub": "npub1test",
            "agent_npub": "npub1agent",
        }))
        config = avault.load_config()
        assert config["owner_npub"] == "npub1test"

    def test_returns_none_when_missing(self, tmp_workspace):
        assert avault.load_config() is None


# --- Tests: Fleet commands ---

def test_daemon_request_waits_for_synchronous_write_push(monkeypatch):
    observed = []

    class FakeSocket:
        def settimeout(self, seconds):
            observed.append(seconds)

        def connect(self, path):
            pass

        def close(self):
            pass

    monkeypatch.setattr(avault.socket, "socket", lambda *args: FakeSocket())
    monkeypatch.setattr(avault, "send_msg", lambda sock, req: None)
    monkeypatch.setattr(avault, "recv_msg", lambda sock: {"ok": True})
    assert avault.daemon_request({"cmd": "set"})["ok"]
    assert observed[-1] >= 65
    assert avault.daemon_request({"cmd": "get"})["ok"]
    assert observed[-1] == 5


class TestFleetAudit:
    @patch("avault.nip44_decrypt")
    def test_fleet_audit_accepts_vault_repo_root(self, mock_decrypt, tmp_workspace, capsys):
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({"agent_npub": "npub1agent"}))
        avault.CENTRAL_FILE.write_text("encrypted-manifest\n")
        mock_decrypt.return_value = json.dumps({"version": 1, "secrets": {}})
        avault.JSON_OUTPUT = True
        args = Mock(owner_nsec="test-owner-key", repo=str(avault.AVAULT_DIR))
        with patch("avault.Keys.parse"), patch("avault.PublicKey.parse"):
            avault.cmd_fleet_audit(args)
        assert json.loads(capsys.readouterr().out)["secrets"] == {}

    @patch("avault.nip44_decrypt")
    def test_fleet_audit_decrypts_central(self, mock_decrypt, tmp_workspace, capsys):
        """fleet-audit decrypts secrets.central and outputs metadata."""
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({
            "owner_npub": "npub1owner",
            "agent_npub": "npub1agent",
        }))
        avault.CENTRAL_FILE.write_text("encrypted-manifest\n")

        manifest = {"version": 1, "secrets": {
            "blink": {"keys": ["API_KEY"], "added": "2026-01-01", "rotated": "2026-01-01", "note": ""},
        }}
        mock_decrypt.return_value = json.dumps(manifest)

        avault.JSON_OUTPUT = True
        args = Mock()
        args.owner_nsec = "nsec1ownerkey"
        args.repo = str(tmp_workspace)

        with patch("avault.Keys.parse") as mock_parse, \
             patch("avault.PublicKey.parse") as mock_pk_parse:
            mock_parse.return_value = Mock(secret_key=Mock(return_value=Mock()))
            mock_pk_parse.return_value = Mock()
            avault.cmd_fleet_audit(args)

        result = json.loads(capsys.readouterr().out)
        assert "blink" in result["secrets"]
        assert "API_KEY" in result["secrets"]["blink"]["keys"]


class TestFleetRecover:
    @patch("avault.nip44_decrypt")
    def test_fleet_recover_accepts_vault_repo_root(self, mock_decrypt, tmp_workspace, capsys):
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({"agent_npub": "npub1agent"}))
        avault.NSEC_ENC_FILE.write_text("encrypted-nsec\n")
        mock_decrypt.return_value = "test-recovered-key"
        avault.JSON_OUTPUT = True
        args = Mock(owner_nsec="test-owner-key", repo=str(avault.AVAULT_DIR), full=False)
        with patch("avault.Keys.parse"), patch("avault.PublicKey.parse"):
            avault.cmd_fleet_recover(args)
        assert json.loads(capsys.readouterr().out)["agent_nsec"] == "test-recovered-key"

    @patch("avault.nip44_decrypt")
    def test_fleet_recover_nsec(self, mock_decrypt, tmp_workspace, capsys):
        """fleet-recover decrypts agent nsec."""
        avault.AVAULT_DIR.mkdir()
        avault.CONFIG_FILE.write_text(json.dumps({
            "owner_npub": "npub1owner",
            "agent_npub": "npub1agent",
        }))
        avault.NSEC_ENC_FILE.write_text("encrypted-nsec\n")

        mock_decrypt.return_value = "nsec1recoveredkey"

        avault.JSON_OUTPUT = True
        args = Mock()
        args.owner_nsec = "nsec1ownerkey"
        args.repo = str(tmp_workspace)
        args.full = False

        with patch("avault.Keys.parse") as mock_parse, \
             patch("avault.PublicKey.parse") as mock_pk_parse:
            mock_parse.return_value = Mock(secret_key=Mock(return_value=Mock()))
            mock_pk_parse.return_value = Mock()
            avault.cmd_fleet_recover(args)

        result = json.loads(capsys.readouterr().out)
        assert result["agent_nsec"] == "nsec1recoveredkey"
        assert result["agent_npub"] == "npub1agent"
        assert "vault" not in result


# --- Tests: save_vault writes central ---

class TestSaveVaultWithCentral:
    @patch("avault._auto_commit")
    @patch("avault.nip44_encrypt")
    def test_save_vault_writes_central(self, mock_encrypt, mock_commit, tmp_workspace):
        """save_vault writes both secrets.vault and secrets.central when owner_pk provided."""
        avault.AVAULT_DIR.mkdir()
        mock_encrypt.return_value = "encrypted-data"

        mock_keys = Mock()
        mock_keys.secret_key.return_value = Mock()
        mock_keys.public_key.return_value = Mock()
        mock_owner_pk = Mock()

        vault = avault.new_vault()
        vault["secrets"]["test"] = {
            "values": {"KEY": "VAL"},
            "added": "2026-01-01",
            "rotated": "2026-01-01",
            "note": "",
        }

        avault.save_vault(vault, mock_keys, mock_owner_pk)

        assert avault.VAULT_FILE.exists()
        assert avault.CENTRAL_FILE.exists()
        # nip44_encrypt called at least twice: vault + central
        assert mock_encrypt.call_count >= 2


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
