"""Handle-based private-file admission for the Windows reader."""

import ctypes
from contextlib import contextmanager
from ctypes import wintypes as w
from typing import NamedTuple

from .contracts import Hold

_kernel = ctypes.WinDLL("kernel32", use_last_error=True)
_security = ctypes.WinDLL("advapi32", use_last_error=True)
_pointer = ctypes.c_void_p
_pointer_ref = ctypes.POINTER(_pointer)
_dword_ref = ctypes.POINTER(w.DWORD)
_invalid_handle = _pointer(-1).value

_GENERIC_READ = 0x80000000
_READ_CONTROL = 0x00020000
_FILE_SHARE_READ = 1
_OPEN_EXISTING = 3
_OPEN_REPARSE_POINT = 0x00200000
_BACKUP_SEMANTICS = 0x02000000
_FILE_ATTRIBUTE_REPARSE_POINT = 0x400
_FILE_ATTRIBUTE_DIRECTORY = 0x10
_FILE_PERSISTENT_ACLS = 8
_FILE_TYPE_DISK = 1
_FILE_ID_INFO = 18
_DRIVE_FIXED = 3
_SE_FILE_OBJECT = 1
_OWNER_SECURITY_INFORMATION = 1
_DACL_SECURITY_INFORMATION = 4
_TOKEN_QUERY = 8
_TOKEN_USER = 1
_ERROR_INSUFFICIENT_BUFFER = 122
_ACL_SIZE_INFORMATION = 2
_ACCESS_ALLOWED_ACE_TYPE = 0
_INHERITED_ACE = 0x10
_DIRECTORY_ACE_INHERITANCE_FLAGS = 0x0F
_SE_DACL_PROTECTED = 0x1000
_EXTENDED_PATH = "\\\\?\\"


class _FileInformation(ctypes.Structure):
    _fields_ = [
        ("attributes", w.DWORD), ("created", w.FILETIME), ("accessed", w.FILETIME),
        ("written", w.FILETIME), ("volume", w.DWORD), ("size_high", w.DWORD),
        ("size_low", w.DWORD), ("links", w.DWORD), ("index_high", w.DWORD), ("index_low", w.DWORD),
    ]


class _FileIdentity(ctypes.Structure):
    _fields_ = [("volume", ctypes.c_uint64), ("file_id", w.BYTE * 16)]


class _FileSnapshot(NamedTuple):
    volume: int
    identity: bytes
    size: int
    written: int


class _AclSize(ctypes.Structure):
    _fields_ = [("ace_count", w.DWORD), ("bytes_used", w.DWORD), ("bytes_free", w.DWORD)]


class _AceHeader(ctypes.Structure):
    _fields_ = [("type", w.BYTE), ("flags", w.BYTE), ("size", w.WORD)]


class _AllowedAce(ctypes.Structure):
    _fields_ = [("header", _AceHeader), ("mask", w.DWORD), ("sid_start", w.DWORD)]


class _TokenUser(ctypes.Structure):
    _fields_ = [("sid", _pointer), ("attributes", w.DWORD)]


def _api(dll, name, result, *arguments):
    function = getattr(dll, name)
    function.restype = result
    function.argtypes = arguments
    return function


_create_file = _api(_kernel, "CreateFileW", w.HANDLE, w.LPCWSTR, w.DWORD, w.DWORD, _pointer,
                    w.DWORD, w.DWORD, w.HANDLE)
_close = _api(_kernel, "CloseHandle", w.BOOL, w.HANDLE)
_file_type = _api(_kernel, "GetFileType", w.DWORD, w.HANDLE)
_drive_type = _api(_kernel, "GetDriveTypeW", w.UINT, w.LPCWSTR)
_file_info = _api(_kernel, "GetFileInformationByHandle", w.BOOL, w.HANDLE, ctypes.POINTER(_FileInformation))
_file_info_ex = _api(_kernel, "GetFileInformationByHandleEx", w.BOOL, w.HANDLE, ctypes.c_int,
                     _pointer, w.DWORD)
_volume_info = _api(_kernel, "GetVolumeInformationByHandleW", w.BOOL, w.HANDLE, w.LPWSTR, w.DWORD,
                    _dword_ref, _dword_ref, _dword_ref, w.LPWSTR, w.DWORD)
_final_path = _api(_kernel, "GetFinalPathNameByHandleW", w.DWORD, w.HANDLE, w.LPWSTR, w.DWORD, w.DWORD)
_read = _api(_kernel, "ReadFile", w.BOOL, w.HANDLE, _pointer, w.DWORD, _dword_ref, _pointer)
_free = _api(_kernel, "LocalFree", w.HLOCAL, w.HLOCAL)
_process = _api(_kernel, "GetCurrentProcess", w.HANDLE)
_open_token = _api(_security, "OpenProcessToken", w.BOOL, w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE))
_token_info = _api(_security, "GetTokenInformation", w.BOOL, w.HANDLE, ctypes.c_int,
                   _pointer, w.DWORD, _dword_ref)
_security_info = _api(_security, "GetSecurityInfo", w.DWORD, w.HANDLE, ctypes.c_int, w.DWORD,
                      _pointer_ref, _pointer_ref, _pointer_ref, _pointer_ref, _pointer_ref)
_valid_acl = _api(_security, "IsValidAcl", w.BOOL, _pointer)
_acl_info = _api(_security, "GetAclInformation", w.BOOL, _pointer, _pointer, w.DWORD, ctypes.c_int)
_get_ace = _api(_security, "GetAce", w.BOOL, _pointer, w.DWORD, _pointer_ref)
_valid_sid = _api(_security, "IsValidSid", w.BOOL, _pointer)
_sid_length = _api(_security, "GetLengthSid", w.DWORD, _pointer)
_same_sid = _api(_security, "EqualSid", w.BOOL, _pointer, _pointer)
_descriptor_control = _api(_security, "GetSecurityDescriptorControl", w.BOOL, _pointer,
                           ctypes.POINTER(w.WORD), _dword_ref)


def _local_path(path):
    if (len(path.drive) != 2 or ":" in str(path)[2:] or ".." in path.parts
            or _drive_type(path.anchor) != _DRIVE_FIXED):
        raise Hold("explicit unlinked host-local private file required")
    for component in reversed((path, *path.parents)):
        if component.lstat().st_file_attributes & _FILE_ATTRIBUTE_REPARSE_POINT:
            raise Hold("explicit unlinked host-local private file required")
    canonical = path.resolve(strict=True)
    if canonical != path:
        raise Hold("explicit unlinked host-local private file required")
    return str(canonical)


@contextmanager
def _open(path):
    # Keep read sharing only. Concurrent write and rename/delete opens must fail.
    handle = _create_file(
        _EXTENDED_PATH + str(path), _GENERIC_READ | _READ_CONTROL, _FILE_SHARE_READ,
        None, _OPEN_EXISTING, _OPEN_REPARSE_POINT | _BACKUP_SEMANTICS, None,
    )
    if handle == _invalid_handle:
        raise Hold("private file cannot be opened with Windows read-only sharing")
    try:
        yield handle
    finally:
        _close(handle)


def _inspect(handle, canonical_path, limit, *, directory=False):
    info = _FileInformation()
    if (_file_type(handle) != _FILE_TYPE_DISK or not _file_info(handle, ctypes.byref(info))
            or info.attributes & _FILE_ATTRIBUTE_REPARSE_POINT
            or bool(info.attributes & _FILE_ATTRIBUTE_DIRECTORY) != directory
            or (not directory and info.links != 1)):
        raise Hold("explicit unlinked host-local private file required")
    size = (info.size_high << 32) | info.size_low
    if limit is not None and size > limit:
        raise Hold("private configuration exceeds bound")
    actual = ctypes.create_unicode_buffer(32768)
    length = _final_path(handle, actual, len(actual), 0)
    if not 0 < length < len(actual) or actual.value != _EXTENDED_PATH + canonical_path:
        raise Hold("private file path changed while opening")
    identity = _FileIdentity()
    if not _file_info_ex(handle, _FILE_ID_INFO, ctypes.byref(identity), ctypes.sizeof(identity)):
        raise Hold("private file identity unavailable")
    written = (info.written.dwHighDateTime << 32) | info.written.dwLowDateTime
    return _FileSnapshot(identity.volume, bytes(identity.file_id), size, written)


def _process_user():
    handle = w.HANDLE()
    if not _open_token(_process(), _TOKEN_QUERY, ctypes.byref(handle)):
        raise Hold("Windows process owner identity unavailable")
    try:
        needed = w.DWORD()
        if (_token_info(handle, _TOKEN_USER, None, 0, ctypes.byref(needed))
                or ctypes.get_last_error() != _ERROR_INSUFFICIENT_BUFFER
                or not ctypes.sizeof(_TokenUser) <= needed.value <= 4096):
            raise Hold("Windows process owner identity unavailable")
        user = ctypes.create_string_buffer(needed.value)
        if not _token_info(handle, _TOKEN_USER, user, needed, ctypes.byref(needed)):
            raise Hold("Windows process owner identity unavailable")
        return user
    finally:
        _close(handle)


def _owner_access_only(handle, process_sid, *, directory=False):
    owner, dacl, descriptor = _pointer(), _pointer(), _pointer()
    result = _security_info(handle, _SE_FILE_OBJECT, _OWNER_SECURITY_INFORMATION | _DACL_SECURITY_INFORMATION,
                            ctypes.byref(owner), None, ctypes.byref(dacl), None, ctypes.byref(descriptor))
    try:
        acl = _AclSize()
        if (result != 0 or not owner or not _valid_sid(owner) or not _same_sid(owner, process_sid)
                or not dacl or not _valid_acl(dacl)
                or not _acl_info(dacl, ctypes.byref(acl), ctypes.sizeof(acl), _ACL_SIZE_INFORMATION)
                or not acl.ace_count):
            raise Hold("private file requires the Windows process owner and an owner-only DACL")
        allowed_flags = _INHERITED_ACE
        if directory:
            control, revision = w.WORD(), w.DWORD()
            if (not _descriptor_control(descriptor, ctypes.byref(control), ctypes.byref(revision))
                    or not control.value & _SE_DACL_PROTECTED):
                raise Hold("private Windows writer directory requires a protected owner-only DACL")
            allowed_flags |= _DIRECTORY_ACE_INHERITANCE_FLAGS
        for index in range(acl.ace_count):
            entry = _pointer()
            if not _get_ace(dacl, index, ctypes.byref(entry)) or not entry:
                raise Hold("private file has an unsupported Windows DACL")
            header = _AceHeader.from_address(entry.value)
            if (header.type != _ACCESS_ALLOWED_ACE_TYPE or header.flags & ~allowed_flags
                    or header.size < _AllowedAce.sid_start.offset + 8):
                raise Hold("private file has an unsupported Windows DACL")
            trustee = entry.value + _AllowedAce.sid_start.offset
            if (not _valid_sid(trustee) or _sid_length(trustee) != header.size - _AllowedAce.sid_start.offset
                    or not _same_sid(owner, trustee)):
                raise Hold("private file requires an owner-only Windows DACL")
    finally:
        if descriptor:
            _free(descriptor)


def _read_bounded(handle, limit):
    buffer = ctypes.create_string_buffer(min(65536, limit + 1))
    result = bytearray()
    count = w.DWORD()
    while True:
        request = min(len(buffer), limit + 1 - len(result))
        if not _read(handle, buffer, request, ctypes.byref(count), None):
            raise Hold("private file read failed")
        if not count.value:
            return bytes(result)
        result.extend(buffer[:count.value])
        if len(result) > limit:
            raise Hold("private configuration exceeds bound")


def read_private_file(path, limit):
    canonical_path = _local_path(path)
    user = _process_user()
    process_sid = _TokenUser.from_buffer(user).sid
    if not process_sid or not _valid_sid(process_sid):
        raise Hold("Windows process owner identity unavailable")
    with _open(path) as handle:
        before = _inspect(handle, canonical_path, limit)
        flags = w.DWORD()
        if (not _volume_info(handle, None, 0, None, None, ctypes.byref(flags), None, 0)
                or not flags.value & _FILE_PERSISTENT_ACLS):
            raise Hold("private file requires persistent native Windows ACLs")
        _owner_access_only(handle, process_sid)
        data = _read_bounded(handle, limit)
        # Reopen the named entry for identity only. All admitted bytes are from
        # the original handle, whose owner and ACL are also checked again.
        with _open(path) as named:
            if (_local_path(path) != canonical_path or _inspect(named, canonical_path, limit) != before
                    or _inspect(handle, canonical_path, limit) != before or len(data) != before.size):
                raise Hold("private file changed while reading")
            _owner_access_only(handle, process_sid)
        return data
