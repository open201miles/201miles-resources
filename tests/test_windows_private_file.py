"""Use real Windows ACLs on synthetic files in the test directory."""

import ctypes
import hashlib
import json
import os
from ctypes import wintypes as w
from threading import Thread

import pytest

from ocean_resources import Hold
from ocean_resources.client import HostClient
from ocean_resources.configuration import ConfiguredHost, _turn_journal_key, private_bytes, read_client
from ocean_resources.controller import OverrideCommand

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows file ACLs")


def _set_acl(path, *, wide=False):
    from ocean_resources import windows_private_file as native

    pointer = ctypes.c_void_p
    sid_string = native._api(native._security, "ConvertSidToStringSidW", w.BOOL,
                             pointer, ctypes.POINTER(pointer))
    from_sddl = native._api(native._security, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                            w.BOOL, w.LPCWSTR, w.DWORD, ctypes.POINTER(pointer), ctypes.POINTER(w.DWORD))
    set_security = native._api(native._security, "SetFileSecurityW", w.BOOL, w.LPCWSTR, w.DWORD, pointer)
    user = native._process_user()
    sid = pointer()
    assert sid_string(native._TokenUser.from_buffer(user).sid, ctypes.byref(sid))
    try:
        owner = ctypes.wstring_at(sid)
    finally:
        native._free(sid)
    descriptor = pointer()
    acl = f"O:{owner}D:P(A;;FA;;;{owner})" + ("(A;;FR;;;WD)" if wide else "")
    assert from_sddl(acl, 1, ctypes.byref(descriptor), None), ctypes.get_last_error()
    try:
        protected_dacl = 0x80000000
        flags = protected_dacl | native._OWNER_SECURITY_INFORMATION | native._DACL_SECURITY_INFORMATION
        assert set_security(str(path), flags, descriptor), ctypes.get_last_error()
    finally:
        native._free(descriptor)


@pytest.fixture
def private_file(tmp_path):
    path = tmp_path.resolve() / "operator.bin"
    path.write_bytes(b"synthetic configuration")
    _set_acl(path)
    return path


def test_native_private_file_and_size_limit(private_file):
    assert private_bytes(private_file) == b"synthetic configuration"
    with pytest.raises(Hold, match="exceeds bound"):
        private_bytes(private_file, 1)


def test_native_broad_acl_is_rejected(private_file):
    _set_acl(private_file, wide=True)
    with pytest.raises(Hold, match="owner-only Windows DACL"):
        private_bytes(private_file)


def test_native_private_journal_key_read(private_file):
    synthetic_key = bytes(range(32))
    private_file.write_bytes(synthetic_key)
    config = {"turn_journal_key_file": str(private_file), "clients": []}
    assert _turn_journal_key(config) == synthetic_key
    _set_acl(private_file, wide=True)
    with pytest.raises(Hold, match="owner-only Windows DACL"):
        _turn_journal_key(config)


def test_native_links_are_rejected(private_file):
    alternate = private_file.with_name("hardlink.bin")
    os.link(private_file, alternate)
    with pytest.raises(Hold, match="unlinked"):
        private_bytes(private_file)
    with pytest.raises(Hold, match="unlinked"):
        private_bytes(alternate)


def test_native_symlink_is_rejected(private_file):
    link = private_file.with_name("symlink.bin")
    try:
        link.symlink_to(private_file)
    except OSError as exc:
        if exc.winerror == 1314:
            pytest.skip("Windows symlink creation privilege unavailable")
        raise
    with pytest.raises(Hold, match="unlinked"):
        private_bytes(link)


def test_native_parent_junction_and_alternate_stream_are_rejected(private_file, tmp_path):
    import _winapi

    target = tmp_path / "target"
    target.mkdir()
    moved = private_file.rename(target / private_file.name)
    junction = tmp_path / "junction"
    _winapi.CreateJunction(str(target), str(junction))
    try:
        with pytest.raises(Hold, match="unlinked"):
            private_bytes(junction / moved.name)
    finally:
        junction.rmdir()
    with pytest.raises(Hold, match="unlinked"):
        private_bytes(str(moved) + ":synthetic")


def test_open_handle_prevents_named_replacement(private_file, monkeypatch):
    from ocean_resources import windows_private_file

    replacement = private_file.with_name("replacement.bin")
    replacement.write_bytes(b"other synthetic configuration")
    read_bounded = windows_private_file._read_bounded

    def try_replace(handle, limit):
        with pytest.raises(OSError) as exc_info:
            os.replace(replacement, private_file)
        assert exc_info.value.winerror in {5, 32}
        return read_bounded(handle, limit)

    monkeypatch.setattr(windows_private_file, "_read_bounded", try_replace)
    assert private_bytes(private_file) == b"synthetic configuration"
    assert replacement.exists()


def test_acl_change_while_reading_is_rejected(private_file, monkeypatch):
    from ocean_resources import windows_private_file

    read_bounded = windows_private_file._read_bounded

    def broaden_acl(handle, limit):
        data = read_bounded(handle, limit)
        _set_acl(private_file, wide=True)
        return data

    monkeypatch.setattr(windows_private_file, "_read_bounded", broaden_acl)
    with pytest.raises(Hold, match="owner-only Windows DACL"):
        private_bytes(private_file)


def test_configured_client_read(private_file):
    token_file = private_file.with_name("client.token")
    token_file.write_text("t" * 64, encoding="ascii")
    _set_acl(token_file)
    private_file.write_text(json.dumps({
        "schema": "ocean-host-client-config.v1", "port": 35214, "host_id": "test.host",
        "authority_id": "test.authority", "client_id": "test.client", "token_file": str(token_file),
        "models": [],
    }), encoding="utf-8")
    client, models = read_client(private_file)
    assert client.client_id == "test.client"
    assert models == []
    assert set(private_file.parent.iterdir()) == {private_file, token_file}


@pytest.fixture
def configured_windows(tmp_path, monkeypatch):
    from test_product_host_configuration import configured_inputs

    return configured_inputs(tmp_path, monkeypatch, with_turn_journal=True)


def _start(config, factory):
    return ConfiguredHost(config, hashlib.sha256(config.read_bytes()).hexdigest(), model_port_factory=factory)


def _retired_writer(path):
    payload = json.loads(private_bytes(path)[1:])["payload"]
    result = json.loads(payload)
    assert result["writer_active"] is False
    assert result["unresolved"] is None
    return result["authority_id"]


def test_native_configured_writer_start_stop_restart(configured_windows):
    import platform

    root, config, port = configured_windows
    state = root / (platform.node() + ".writer")
    audit = root / (platform.node() + ".focus-audit.jsonl")
    endpoint = root / "operator.json"
    first_epoch = None
    observed_epochs = []
    for index in range(2):
        host = _start(config, lambda: port)
        thread = Thread(target=host.serve_forever)
        thread.start()
        try:
            client, models = read_client(endpoint)
            assert client.authority_id == host.writer.authority_id
            assert client.authority_id != first_epoch
            assert client.status()["torch"] is None
            assert models[0]["socket_id"] == "model"
            assert "terminal.key" not in private_bytes(endpoint).decode()
            client.override(OverrideCommand(f"clear-{index}", client.host_id, client.authority_id, None,
                                            "synthetic empty override", host.arbiter.now() + 10))
            if first_epoch is not None:
                stale = HostClient(client.port, client.host_id, first_epoch, client.client_id, client.token)
                with pytest.raises(Hold):
                    stale.status()
            with pytest.raises(OSError):
                root.rename(root.with_name(root.name + "-renamed"))
        finally:
            host.close()
            thread.join(5)
        assert not thread.is_alive()
        assert _retired_writer(state) == client.authority_id
        first_epoch = client.authority_id
        observed_epochs.append(first_epoch)
        records = [json.loads(line) for line in private_bytes(audit).splitlines()]
        assert [row["authority_id"] for row in records] == observed_epochs
        assert all(row["event"] == "override-requested" for row in records)
    assert port.calls == []


@pytest.mark.parametrize("target", ["state-directory", "endpoint", "writer", "audit", "endpoint-dir",
                                   "owner-process", "token", "writer-link", "state-junction", "foreign-endpoint"])
def test_windows_rejects_bad_write_paths_before_other_writes(configured_windows, target):
    root, config, _port = configured_windows
    document = json.loads(config.read_bytes())
    paths = {
        "endpoint": root / "bach.json",
        "writer": root / (document["host_id"] + ".writer"),
        "audit": root / (document["host_id"] + ".focus-audit.jsonl"),
    }
    if target == "state-directory":
        _set_acl(root, wide=True)
    elif target == "endpoint-dir":
        bad_dir = root / "unsafe"
        bad_dir.mkdir()
        _set_acl(bad_dir, wide=True)
        document["clients"][1]["endpoint_file"] = str(bad_dir / "bach.json")
    elif target == "owner-process":
        document["executors"][0]["kind"] = "cpu-owned-process"
    elif target == "token":
        _set_acl(root / "bach.token", wide=True)
    elif target == "writer-link":
        unrelated = root / "unrelated.bin"
        unrelated.write_bytes(b"synthetic unrelated file")
        _set_acl(unrelated)
        os.link(unrelated, paths["writer"])
    elif target == "foreign-endpoint":
        paths["endpoint"].write_text(json.dumps({
            "schema": "ocean-host-client-config.v1", "port": 35214, "host_id": "different-host",
            "authority_id": "different-authority", "client_id": "bach", "token_file": str(root / "bach.token"),
            "models": [],
        }), encoding="utf-8")
        _set_acl(paths["endpoint"])
    elif target == "state-junction":
        import _winapi

        real = root / "real-state"
        real.mkdir()
        _set_acl(real)
        junction = root / "state-link"
        _winapi.CreateJunction(str(real), str(junction))
        document["state_directory"] = str(junction)
    else:
        paths[target].write_text("unchanged", encoding="utf-8")
        _set_acl(paths[target], wide=True)
    config.write_text(json.dumps(document), encoding="utf-8")
    before = {path.name: path.read_bytes() for path in root.iterdir() if path.is_file()}
    try:
        with pytest.raises(Hold):
            _start(config, lambda: pytest.fail("backend factory ran before validation"))
        assert {path.name: path.read_bytes() for path in root.iterdir() if path.is_file()} == before
        if target == "state-junction":
            assert list(real.iterdir()) == []
    finally:
        if target == "state-junction":
            junction.rmdir()


def test_failed_retirement_keeps_native_directory_pin_until_retry(configured_windows, monkeypatch):
    root, config, port = configured_windows
    host = _start(config, lambda: port)
    saved_record = host.writer.record
    try:
        def fail_retirement(_):
            raise OSError("synthetic fsync failure")

        monkeypatch.setattr(host.writer, "record", fail_retirement)
        with pytest.raises(Hold, match="retirement unconfirmed"):
            host.close()
        assert host.writer.held
        with pytest.raises(OSError):
            root.rename(root.with_name(root.name + "-renamed"))
    finally:
        monkeypatch.setattr(host.writer, "record", saved_record)
        host.close()
    assert not host.writer.held


def test_endpoint_change_after_preflight_does_not_replace_new_entry(configured_windows):
    root, config, port = configured_windows
    endpoint = root / "operator.json"

    def factory():
        endpoint.write_bytes(b"synthetic new occupant")
        _set_acl(endpoint)
        return port

    with pytest.raises(Hold, match="endpoint changed before publication"):
        _start(config, factory)
    assert private_bytes(endpoint) == b"synthetic new occupant"
    assert not (root / "bach.json").exists()
    assert not list(root.glob(".ocean-endpoint-*.tmp"))
