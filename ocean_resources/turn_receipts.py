"""Credential-bound terminal evidence in the existing host focus audit."""

from dataclasses import asdict
from hmac import compare_digest, digest
import json
import os
import stat

from .contracts import Hold


AUDIT_LIMIT = 16 * 1024 * 1024
AUDIT_RECORD_LIMIT = 4096
TURN_RECEIPT_EVENT = "model-turn-released"
TURN_OUTCOMES = frozenset({"COMPLETE", "FAILED", "CANCELLED"})


def _encoded(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _fields(host_id, client_id, grant, turn_id):
    return {"schema": "ocean-model-terminal-receipt.v1", "host_id": host_id, "client_id": client_id,
            "grant": asdict(grant), "turn_id": turn_id, "grant_released": True}


def _tag(key, token, receipt):
    subject = digest(key, b"ocean-turn-subject.v1\0" + _encoded((receipt["host_id"], receipt["client_id"], token)), "sha256")
    return digest(key, b"ocean-turn-terminal.v1\0" + subject + _encoded(receipt), "sha256").hex()


def seal_turn_receipt(key, host_id, client, grant, turn_id, outcome):
    receipt = {**_fields(host_id, client.client_id, grant, turn_id), "outcome": outcome}
    return receipt, _tag(key, client.token, receipt)


def _identity(info):
    # Windows path and descriptor stat report different creation/change times.
    change_time = info.st_ctime_ns if os.name != "nt" else None
    return info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_size, info.st_mtime_ns, change_time


def _audit_bytes(path, windows_state=None):
    if windows_state is not None:
        raw = windows_state.read(path, AUDIT_LIMIT)
        if not raw.endswith(b"\n"):
            raise Hold("focus audit is incomplete")
        return raw
    before = path.stat(follow_symlinks=False)
    if (path.is_symlink() or not stat.S_ISREG(before.st_mode) or before.st_nlink != 1 or before.st_size > AUDIT_LIMIT
            or os.name != "nt" and (before.st_uid != os.getuid() or stat.S_IMODE(before.st_mode) & 0o077)):
        raise Hold("focus audit is not a bounded private regular file")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    descriptor = os.open(path, flags)
    with os.fdopen(descriptor, "rb") as stream:
        if _identity(os.fstat(stream.fileno())) != _identity(before):
            raise Hold("focus audit changed while opening")
        raw = stream.read(AUDIT_LIMIT + 1)
        if (len(raw) != before.st_size or not raw.endswith(b"\n")
                or _identity(os.fstat(stream.fileno())) != _identity(before)
                or _identity(path.stat(follow_symlinks=False)) != _identity(before)):
            raise Hold("focus audit is incomplete or changed while reading")
        return raw


def _unique(pairs):
    row = dict(pairs)
    if len(row) != len(pairs):
        raise ValueError("duplicate audit field")
    return row


def _invalid_constant(value):
    raise ValueError("invalid audit constant")


def historical_turn_outcome(path, key, host_id, client, grant, turn_id, *, windows_state=None):
    expected = _fields(host_id, client.client_id, grant, turn_id)
    outcome = None
    release_seen = False
    try:
        for line in _audit_bytes(path, windows_state).split(b"\n")[:-1]:
            if len(line) >= AUDIT_RECORD_LIMIT:
                raise ValueError("focus audit record exceeds bound")
            event = json.loads(line.decode("utf-8"), object_pairs_hook=_unique, parse_constant=_invalid_constant)
            if not isinstance(event, dict):
                raise ValueError("invalid focus audit record")
            if event.get("event") == "released" and event.get("grant") == expected["grant"]:
                if (release_seen or event.get("schema") != "ocean-host-focus-event.v1"
                        or event.get("host_id") != host_id or event.get("authority_id") != grant.authority_id
                        or _encoded(event["grant"]) != _encoded(expected["grant"])):
                    raise ValueError("inconsistent native grant release")
                release_seen = True
            if event.get("event") != TURN_RECEIPT_EVENT:
                continue
            receipt = event.get("receipt")
            if not isinstance(receipt, dict) or set(receipt) != set(expected) | {"outcome"}:
                raise ValueError("invalid model terminal receipt")
            if receipt["grant"] != expected["grant"] or receipt["turn_id"] != turn_id:
                continue
            value = receipt["outcome"]
            tag = event.get("receipt_tag")
            if (not release_seen or outcome is not None or not isinstance(value, str) or value not in TURN_OUTCOMES
                    or event.get("schema") != "ocean-host-focus-event.v1" or event.get("host_id") != host_id
                    or event.get("authority_id") != grant.authority_id
                    or _encoded(receipt) != _encoded({**expected, "outcome": value})
                    or not isinstance(tag, str) or not tag.isascii()
                    or not compare_digest(tag, _tag(key, client.token, receipt))):
                raise ValueError("unverifiable model terminal receipt")
            outcome = value
    except (OSError, ValueError, UnicodeError, RecursionError) as exc:
        raise Hold("historical turn receipt unavailable") from exc
    if outcome is None:
        raise Hold("historical turn receipt unavailable")
    return outcome
