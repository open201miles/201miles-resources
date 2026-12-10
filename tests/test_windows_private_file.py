"""Use real Windows ACLs on synthetic files in the test directory."""

import ctypes
import hashlib
import json
import os
from ctypes import wintypes as w

import pytest

from ocean_resources import Hold
from ocean_resources.configuration import ConfiguredHost, _turn_journal_key, private_bytes, read_client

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


def test_configured_client_read_and_writer_gate(private_file):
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
    with pytest.raises(Hold, match="native Windows private state and endpoint publication"):
        ConfiguredHost(private_file, hashlib.sha256(private_file.read_bytes()).hexdigest(),
                       model_port_factory=lambda _port: pytest.fail("unexpected model connection"))
    assert set(private_file.parent.iterdir()) == {private_file, token_file}
