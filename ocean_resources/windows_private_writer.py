"""Private Windows write roots and handle-bound file creation/publication."""

import ctypes
import msvcrt
import os
import uuid
from contextlib import ExitStack, contextmanager
from ctypes import wintypes as w
from pathlib import Path

from . import windows_private_file as native
from .contracts import Hold

_GENERIC_WRITE = 0x40000000
_DELETE = 0x10000
_FILE_READ_ATTRIBUTES = 0x80
_FILE_ADD_FILE = 2
_FILE_SHARE_WRITE = 2
_CREATE_NEW = 1
_ERROR_FILE_NOT_FOUND = 2
_ERROR_FILE_EXISTS = 80
_ERROR_ALREADY_EXISTS = 183
_FILE_RENAME_INFO = 3
_FILE_DISPOSITION_INFO = 4
_SHARE_WITHOUT_DELETE = native._FILE_SHARE_READ | _FILE_SHARE_WRITE


class _SecurityAttributes(ctypes.Structure):
    _fields_ = [("length", w.DWORD), ("descriptor", ctypes.c_void_p), ("inherit_handle", w.BOOL)]


class _RenameInfo(ctypes.Structure):
    _fields_ = [("replace", w.DWORD), ("directory", w.HANDLE),
                ("name_bytes", w.DWORD), ("name", w.WCHAR * 1)]


_sid_string = native._api(native._security, "ConvertSidToStringSidW", w.BOOL,
                          ctypes.c_void_p, native._pointer_ref)
_from_sddl = native._api(native._security, "ConvertStringSecurityDescriptorToSecurityDescriptorW",
                         w.BOOL, w.LPCWSTR, w.DWORD, native._pointer_ref, native._dword_ref)
_set_info = native._api(native._kernel, "SetFileInformationByHandle", w.BOOL, w.HANDLE,
                        ctypes.c_int, ctypes.c_void_p, w.DWORD)
_write = native._api(native._kernel, "WriteFile", w.BOOL, w.HANDLE, ctypes.c_void_p,
                     w.DWORD, native._dword_ref, ctypes.c_void_p)
_flush = native._api(native._kernel, "FlushFileBuffers", w.BOOL, w.HANDLE)


def _native_open(path, access, share, *, create=False, security=None):
    handle = native._create_file(
        native._EXTENDED_PATH + str(path), access, share, security,
        _CREATE_NEW if create else native._OPEN_EXISTING,
        native._OPEN_REPARSE_POINT | native._BACKUP_SEMANTICS, None,
    )
    if handle != native._invalid_handle:
        return handle
    error = ctypes.get_last_error()
    if error == _ERROR_FILE_NOT_FOUND:
        raise FileNotFoundError("Windows private file is absent")
    if error in {_ERROR_FILE_EXISTS, _ERROR_ALREADY_EXISTS}:
        raise FileExistsError("Windows private file already exists")
    raise Hold("Windows private path cannot be opened with required access and sharing")


@contextmanager
def _owner_security(sid):
    sid_string, descriptor = ctypes.c_void_p(), ctypes.c_void_p()
    if not _sid_string(sid, ctypes.byref(sid_string)):
        raise Hold("Windows private ACL cannot be constructed")
    try:
        owner = ctypes.wstring_at(sid_string)
        if not _from_sddl(f"O:{owner}D:P(A;;FA;;;{owner})", 1, ctypes.byref(descriptor), None):
            raise Hold("Windows private ACL cannot be constructed")
        attributes = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
        yield ctypes.byref(attributes)
    finally:
        if descriptor:
            native._free(descriptor)
        native._free(sid_string)


class WindowsPrivateDirectory:
    """Keep write-root ancestors and the private directory pinned until close."""

    def __init__(self, path, stack: ExitStack):
        self.path = Path(path)
        if (not self.path.is_absolute() or len(self.path.drive) != 2 or ":" in str(self.path)[2:]
                or ".." in self.path.parts or any(p.lower().startswith("onedrive") for p in self.path.parts)
                or native._drive_type(self.path.anchor) != native._DRIVE_FIXED):
            raise Hold("explicit unlinked local Windows writer directory required")
        self._user = native._process_user()
        self._sid = native._TokenUser.from_buffer(self._user).sid
        if not self._sid or not native._valid_sid(self._sid):
            raise Hold("Windows writer owner identity unavailable")
        for component in reversed((self.path, *self.path.parents)):
            access = _FILE_READ_ATTRIBUTES
            if component == self.path:
                access |= native._READ_CONTROL | _FILE_ADD_FILE
            handle = _native_open(component, access, _SHARE_WITHOUT_DELETE)
            stack.callback(native._close, handle)
            canonical = component.resolve(strict=True)
            if canonical != component:
                raise Hold("explicit unlinked local Windows writer directory required")
            native._inspect(handle, str(canonical), None, directory=True)
        self.path, self._handle = canonical, handle
        flags = w.DWORD()
        if (not native._volume_info(handle, None, 0, None, None, ctypes.byref(flags), None, 0)
                or not flags.value & native._FILE_PERSISTENT_ACLS):
            raise Hold("Windows writer requires persistent native ACLs")
        self._check_directory()

    def _check_directory(self):
        native._inspect(self._handle, str(self.path), None, directory=True)
        native._owner_access_only(self._handle, self._sid, directory=True)

    def _child(self, path):
        path = Path(path)
        if (path.parent != self.path or not path.name or ":" in path.name or path.name in {".", ".."}
                or path.name.endswith((".", " ")) or any(p.lower().startswith("onedrive") for p in path.parts)):
            raise Hold("Windows writer entry must be a direct child of its verified private directory")
        return self.path / path.name

    def _inspect(self, handle, path, limit):
        info = native._inspect(handle, str(path.resolve(strict=True)), limit)
        native._owner_access_only(handle, self._sid)
        return info

    def existing(self, path, limit):
        """Check metadata with a handle compatible with an existing writer lock."""
        self._check_directory()
        path = self._child(path)
        try:
            handle = _native_open(path, native._READ_CONTROL | _FILE_READ_ATTRIBUTES, _SHARE_WITHOUT_DELETE)
        except FileNotFoundError:
            return None
        try:
            return self._inspect(handle, path, limit)
        finally:
            native._close(handle)

    def read(self, path, limit):
        self._check_directory()
        return native.read_private_file(self._child(path), limit)

    def _create(self, path, access, share):
        with _owner_security(self._sid) as security:
            return _native_open(path, access, share, create=True, security=security)

    def open_stream(self, path, limit, *, append=False):
        self._check_directory()
        path = self._child(path)
        access = native._GENERIC_READ | native._READ_CONTROL | _GENERIC_WRITE
        share = native._FILE_SHARE_READ if append else _SHARE_WITHOUT_DELETE
        try:
            handle = self._create(path, access, share)
            created = True
        except FileExistsError:
            handle = _native_open(path, access, share)
            created = False
        try:
            self._inspect(handle, path, limit)
            flags = os.O_BINARY | os.O_RDWR | (os.O_APPEND if append else 0)
            descriptor = msvcrt.open_osfhandle(handle, flags)
        except BaseException:
            native._close(handle)
            raise
        try:
            stream = os.fdopen(descriptor, "ab" if append else "r+b", buffering=0)
        except BaseException:
            os.close(descriptor)
            raise
        return stream, created

    def verify_stream(self, stream, path, limit):
        path = self._child(path)
        current = self.existing(path, limit)
        opened = self._inspect(msvcrt.get_osfhandle(stream.fileno()), path, limit)
        if current is None or (opened.volume, opened.identity) != (current.volume, current.identity):
            raise Hold("Windows private stream identity changed")

    def publish(self, path, data, expected, limit):
        self._check_directory()
        path = self._child(path)
        if len(data) > limit:
            raise Hold("Windows private endpoint exceeds bound")
        tmp = self.path / (".ocean-endpoint-" + uuid.uuid4().hex + ".tmp")
        handle = self._create(tmp, native._GENERIC_READ | native._READ_CONTROL | _GENERIC_WRITE | _DELETE, 0)
        published = False
        try:
            self._inspect(handle, tmp, limit)
            written = w.DWORD()
            payload = ctypes.create_string_buffer(data)
            if (not _write(handle, payload, len(data), ctypes.byref(written), None)
                    or written.value != len(data) or not _flush(handle)):
                raise Hold("Windows private endpoint write was not durably flushed")
            if self.existing(path, limit) != expected:
                raise Hold("Windows private endpoint changed before publication")
            name = (native._EXTENDED_PATH + str(path)).encode("utf-16-le")
            offset = _RenameInfo.name.offset
            buffer = ctypes.create_string_buffer(max(ctypes.sizeof(_RenameInfo), offset + len(name) + 2))
            rename = _RenameInfo.from_buffer(buffer)
            rename.replace, rename.name_bytes = expected is not None, len(name)
            ctypes.memmove(ctypes.addressof(buffer) + offset, name, len(name))
            if not _set_info(handle, _FILE_RENAME_INFO, buffer, len(buffer)):
                raise Hold("Windows private endpoint atomic publication failed") from ctypes.WinError(ctypes.get_last_error())
            published = True
            final = self._inspect(handle, path, limit)
            if final.size != len(data):
                raise Hold("Windows private endpoint publication could not be verified")
        finally:
            if not published:
                remove = w.BOOL(True)
                _set_info(handle, _FILE_DISPOSITION_INFO, ctypes.byref(remove), ctypes.sizeof(remove))
            native._close(handle)
