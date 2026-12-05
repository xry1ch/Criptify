"""Safe file transactions and best-effort logical overwriting.

Windows sources and temporary outputs use exclusive native handles.  This is
not a forensic sanitization guarantee: snapshots, SSD remapping, old versions,
and filesystem metadata are outside this module's control.  The POSIX fallback
uses an advisory lock; unrelated processes can ignore it, so its checks do not
provide the same concurrency guarantees as Windows sharing restrictions.
"""

from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import secrets
import stat
from typing import BinaryIO, Iterator


class FileSafetyError(OSError):
    """An operation was refused because its safety conditions were not met."""


class SourceChangedError(FileSafetyError):
    """The source no longer matches the file that was opened."""


_REPARSE = 0x400
_UNSAFE_OVERWRITE_ATTRIBUTES = 0x800 | 0x200 | 0x4000  # compressed, sparse, EFS
_CHUNK_SIZE = 1024 * 1024


if os.name == "nt":
    import ctypes
    from ctypes import wintypes
    import msvcrt

    _kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

    class _SecurityAttributes(ctypes.Structure):
        _fields_ = [
            ("length", wintypes.DWORD),
            ("descriptor", ctypes.c_void_p),
            ("inherit_handle", wintypes.BOOL),
        ]

    class _TokenUser(ctypes.Structure):
        _fields_ = [("sid", ctypes.c_void_p), ("attributes", wintypes.DWORD)]

    class _StreamData(ctypes.Structure):
        _fields_ = [("size", ctypes.c_longlong), ("name", wintypes.WCHAR * 296)]

    class _FileInformation(ctypes.Structure):
        _fields_ = [
            ("attributes", wintypes.DWORD),
            ("creation", wintypes.FILETIME),
            ("access", wintypes.FILETIME),
            ("write", wintypes.FILETIME),
            ("volume", wintypes.DWORD),
            ("size_high", wintypes.DWORD),
            ("size_low", wintypes.DWORD),
            ("links", wintypes.DWORD),
            ("index_high", wintypes.DWORD),
            ("index_low", wintypes.DWORD),
        ]

    class _DispositionInformation(ctypes.Structure):
        _fields_ = [("DeleteFile", ctypes.c_ubyte)]

    class _RenameInformation(ctypes.Structure):
        _fields_ = [
            ("ReplaceIfExists", ctypes.c_ubyte),
            ("RootDirectory", wintypes.HANDLE),
            ("FileNameLength", wintypes.DWORD),
            ("FileName", wintypes.WCHAR * 1),
        ]

    _kernel32.CreateFileW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
        wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE,
    ]
    _kernel32.CreateFileW.restype = wintypes.HANDLE
    _kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    _kernel32.CloseHandle.restype = wintypes.BOOL
    _kernel32.GetCurrentProcess.argtypes = []
    _kernel32.GetCurrentProcess.restype = wintypes.HANDLE
    _kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    _kernel32.LocalFree.restype = ctypes.c_void_p
    _kernel32.GetFileType.argtypes = [wintypes.HANDLE]
    _kernel32.GetFileType.restype = wintypes.DWORD
    _kernel32.GetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.POINTER(_FileInformation),
    ]
    _kernel32.GetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.SetFileInformationByHandle.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
    ]
    _kernel32.SetFileInformationByHandle.restype = wintypes.BOOL
    _kernel32.FindFirstStreamW.argtypes = [
        wintypes.LPCWSTR, ctypes.c_int, ctypes.POINTER(_StreamData), wintypes.DWORD,
    ]
    _kernel32.FindFirstStreamW.restype = wintypes.HANDLE
    _kernel32.FindNextStreamW.argtypes = [wintypes.HANDLE, ctypes.POINTER(_StreamData)]
    _kernel32.FindNextStreamW.restype = wintypes.BOOL
    _kernel32.FindClose.argtypes = [wintypes.HANDLE]
    _kernel32.FindClose.restype = wintypes.BOOL
    _advapi32.OpenProcessToken.argtypes = [
        wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE),
    ]
    _advapi32.OpenProcessToken.restype = wintypes.BOOL
    _advapi32.GetTokenInformation.argtypes = [
        wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD,
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.GetTokenInformation.restype = wintypes.BOOL
    _advapi32.ConvertSidToStringSidW.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(wintypes.LPWSTR),
    ]
    _advapi32.ConvertSidToStringSidW.restype = wintypes.BOOL
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        wintypes.LPCWSTR, wintypes.DWORD, ctypes.POINTER(ctypes.c_void_p),
        ctypes.POINTER(wintypes.DWORD),
    ]
    _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW.restype = wintypes.BOOL


def _checked_path(path: Path) -> Path:
    raw = os.fspath(path)
    if os.name == "nt" and raw.startswith(("\\\\?\\", "\\\\.\\")):
        raise FileSafetyError("Device paths are not supported.")
    result = Path(os.path.abspath(raw))
    if os.name == "nt" and ":" in str(result)[len(result.drive):]:
        raise FileSafetyError("Alternate-stream paths are not supported.")
    return result


def _reject_links(path: Path, *, missing_leaf: bool = False) -> None:
    """Check ancestors from the root down, without following a known link."""
    components = list(reversed(path.parents)) + [path]
    for component in components:
        try:
            info = component.lstat()
        except FileNotFoundError:
            if missing_leaf and component == path:
                return
            raise
        if stat.S_ISLNK(info.st_mode) or getattr(info, "st_file_attributes", 0) & _REPARSE:
            raise FileSafetyError(f"Links and reparse points are not supported: {component}")
        if component != path and not stat.S_ISDIR(info.st_mode):
            raise FileSafetyError(f"The parent is not a directory: {component}")


def _native_handle(file: BinaryIO) -> int:
    return msvcrt.get_osfhandle(file.fileno())


def _windows_information(handle: int):
    info = _FileInformation()
    if not _kernel32.GetFileInformationByHandle(handle, ctypes.byref(info)):
        raise ctypes.WinError(ctypes.get_last_error())
    return info


def _windows_user_sid() -> str:
    token = wintypes.HANDLE()
    if not _advapi32.OpenProcessToken(_kernel32.GetCurrentProcess(), 0x8, ctypes.byref(token)):
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        required = wintypes.DWORD()
        _advapi32.GetTokenInformation(token, 1, None, 0, ctypes.byref(required))
        if ctypes.get_last_error() != 122 or not required.value:  # INSUFFICIENT_BUFFER
            raise ctypes.WinError(ctypes.get_last_error())
        buffer = ctypes.create_string_buffer(required.value)
        if not _advapi32.GetTokenInformation(token, 1, buffer, len(buffer), ctypes.byref(required)):
            raise ctypes.WinError(ctypes.get_last_error())
        user = _TokenUser.from_buffer(buffer)
        sid_text = wintypes.LPWSTR()
        if not _advapi32.ConvertSidToStringSidW(user.sid, ctypes.byref(sid_text)):
            raise ctypes.WinError(ctypes.get_last_error())
        try:
            return sid_text.value
        finally:
            _kernel32.LocalFree(ctypes.cast(sid_text, ctypes.c_void_p))
    finally:
        _kernel32.CloseHandle(token)


@contextmanager
def _windows_private_security():
    """Create a protected DACL granting full access to this user and SYSTEM."""
    sid = _windows_user_sid()
    descriptor = ctypes.c_void_p()
    sddl = f"O:{sid}D:P(A;;FA;;;{sid})(A;;FA;;;SY)"
    if not _advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        sddl, 1, ctypes.byref(descriptor), None,
    ):
        raise ctypes.WinError(ctypes.get_last_error())
    security = _SecurityAttributes(ctypes.sizeof(_SecurityAttributes), descriptor, False)
    try:
        yield security
    finally:
        _kernel32.LocalFree(descriptor)


def _assert_no_alternate_streams(path: Path) -> None:
    """Refuse removal of streams that the encryption layer does not preserve."""
    if os.name != "nt":
        return
    data = _StreamData()
    search = _kernel32.FindFirstStreamW(str(path), 0, ctypes.byref(data), 0)
    if search == ctypes.c_void_p(-1).value:
        error = ctypes.get_last_error()
        if error == 38:  # HANDLE_EOF: no streams
            return
        # Unsupported enumeration must fail closed before an overwrite.
        raise ctypes.WinError(error)
    try:
        while True:
            if data.name != "::$DATA":
                raise FileSafetyError(
                    f"Removal is refused because the source has alternate data streams: {path}"
                )
            if not _kernel32.FindNextStreamW(search, ctypes.byref(data)):
                error = ctypes.get_last_error()
                if error != 38:
                    raise ctypes.WinError(error)
                break
    finally:
        _kernel32.FindClose(search)


def _windows_open(path: Path, *, writable: bool, create: bool = False) -> BinaryIO:
    access = 0x80000000  # GENERIC_READ
    if writable:
        access |= 0x40000000 | 0x10000  # GENERIC_WRITE, DELETE
    if create:
        with _windows_private_security() as security:
            handle = _kernel32.CreateFileW(
                str(path), access, 0, ctypes.byref(security), 1,
                0x00200000 | 0x08000000, None,
            )
            open_error = ctypes.get_last_error()
    else:
        handle = _kernel32.CreateFileW(
            str(path), access, 0, None, 3,
            0x00200000 | 0x08000000, None,  # OPEN_REPARSE_POINT, SEQUENTIAL_SCAN
        )
        open_error = ctypes.get_last_error()
    if handle == ctypes.c_void_p(-1).value:
        raise ctypes.WinError(open_error)
    fd = None
    try:
        if _kernel32.GetFileType(handle) != 1:  # FILE_TYPE_DISK
            raise FileSafetyError("Only regular disk files are supported.")
        fd = msvcrt.open_osfhandle(
            handle, os.O_BINARY | (os.O_RDWR if writable else os.O_RDONLY),
        )
        return os.fdopen(fd, "r+b" if writable else "rb", buffering=0)
    except BaseException:
        if fd is None:
            _kernel32.CloseHandle(handle)
        else:
            os.close(fd)
        raise


def _windows_delete(handle: int) -> None:
    info = _DispositionInformation(1)
    if not _kernel32.SetFileInformationByHandle(
        handle, 4, ctypes.byref(info), ctypes.sizeof(info),
    ):  # FileDispositionInfo
        raise ctypes.WinError(ctypes.get_last_error())


def _windows_rename(handle: int, destination: Path) -> None:
    encoded = str(destination).encode("utf-16-le")
    offset = _RenameInformation.FileName.offset
    size = max(ctypes.sizeof(_RenameInformation), offset + len(encoded) + 2)
    buffer = ctypes.create_string_buffer(size)
    info = _RenameInformation.from_buffer(buffer)
    info.ReplaceIfExists = 0
    info.RootDirectory = None
    info.FileNameLength = len(encoded)
    ctypes.memmove(ctypes.addressof(buffer) + offset, encoded, len(encoded))
    if not _kernel32.SetFileInformationByHandle(handle, 3, buffer, size):  # FileRenameInfo
        raise ctypes.WinError(ctypes.get_last_error())


@dataclass(frozen=True)
class FileSnapshot:
    device: int
    inode: int
    size: int
    mtime_ns: int
    links: int
    attributes: int


def _snapshot(file: BinaryIO) -> FileSnapshot:
    info = os.fstat(file.fileno())
    if not stat.S_ISREG(info.st_mode):
        raise FileSafetyError("Only regular files are supported.")
    attributes = getattr(info, "st_file_attributes", 0)
    links = info.st_nlink
    device, inode = info.st_dev, info.st_ino
    if os.name == "nt":
        native = _windows_information(_native_handle(file))
        attributes = native.attributes
        links = native.links
        device = native.volume
        inode = (native.index_high << 32) | native.index_low
    if attributes & _REPARSE:
        raise FileSafetyError("Reparse-point files are not supported.")
    return FileSnapshot(device, inode, info.st_size, info.st_mtime_ns, links, attributes)


@dataclass
class SourceFile:
    """An opened source. Do not close or modify .file before completing a transaction.

    .snapshot records the original identity, size and modification time.
    assert_unchanged() is intended for checks before any overwrite begins.
    shred_source() consumes this object and closes its file on success.
    """

    file: BinaryIO
    path: Path
    snapshot: FileSnapshot
    writable: bool = False
    exclusive: bool = False
    _disposed: bool = False

    def assert_unchanged(self) -> None:
        if self._disposed or self.file.closed:
            raise SourceChangedError("The source handle is closed or already deleted.")
        current = _snapshot(self.file)
        if current != self.snapshot:
            raise SourceChangedError(f"The source changed during processing: {self.path}")
        if os.name != "nt":
            self._assert_same_path()

    def _assert_same_path(self) -> None:
        _reject_links(self.path)
        current = self.path.lstat()
        if (current.st_dev, current.st_ino) != (self.snapshot.device, self.snapshot.inode):
            raise SourceChangedError(f"The source path was replaced: {self.path}")


@contextmanager
def open_source(path: Path, writable: bool = False) -> Iterator[SourceFile]:
    path = _checked_path(path)
    _reject_links(path)
    if os.name == "nt":
        file = _windows_open(path, writable=writable)
    else:
        import fcntl
        flags = os.O_RDWR if writable else os.O_RDONLY
        flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
        flags |= getattr(os, "O_NONBLOCK", 0)
        fd = os.open(path, flags)
        try:
            file = os.fdopen(fd, "r+b" if writable else "rb", buffering=0)
        except BaseException:
            os.close(fd)
            raise
        try:
            fcntl.flock(file.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BaseException:
            file.close()
            raise
    try:
        snapshot = _snapshot(file)
        if snapshot.links != 1:
            raise FileSafetyError("Files with multiple hard links are not supported.")
        if writable and snapshot.attributes & _UNSAFE_OVERWRITE_ATTRIBUTES:
            raise FileSafetyError("Overwriting compressed, sparse or EFS files is not supported.")
        if writable:
            _assert_no_alternate_streams(path)
        source = SourceFile(file, path, snapshot, writable, os.name == "nt")
        source.assert_unchanged()
        yield source
    finally:
        file.close()


class StagedOutput:
    """A same-directory temporary output; verification is the caller's responsibility.

    Write and verify through .file, then commit(). Publication never replaces
    an existing destination. The file remains open after commit until the
    context exits; on Windows it remains exclusively locked during that time.
    """

    def __init__(self, destination: Path):
        self.destination = _checked_path(destination)
        _reject_links(self.destination, missing_leaf=True)
        if os.path.lexists(self.destination):
            raise FileExistsError(f"The destination already exists: {self.destination}")
        self.committed = False
        self.temporary = self.destination.with_name(
            f".criptify-{secrets.token_hex(16)}.tmp"
        )
        if os.name == "nt":
            self.file = _windows_open(self.temporary, writable=True, create=True)
        else:
            flags = os.O_RDWR | os.O_CREAT | os.O_EXCL
            flags |= getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_CLOEXEC", 0)
            fd = os.open(self.temporary, flags, 0o600)
            try:
                self.file = os.fdopen(fd, "r+b", buffering=0)
            except BaseException:
                os.close(fd)
                self.temporary.unlink()
                raise
        try:
            self._identity = _snapshot(self.file)
        except BaseException:
            try:
                if os.name == "nt":
                    _windows_delete(_native_handle(self.file))
                else:
                    self.temporary.unlink()
            finally:
                self.file.close()
            raise

    def commit(self) -> None:
        if self.committed:
            raise FileSafetyError("The output was already committed.")
        self.file.flush()
        os.fsync(self.file.fileno())
        current = _snapshot(self.file)
        if (current.device, current.inode) != (self._identity.device, self._identity.inode):
            raise FileSafetyError("The temporary output identity changed.")
        if current.links != 1:
            raise FileSafetyError("The temporary output has unexpected hard links.")
        _reject_links(self.destination, missing_leaf=True)
        if os.path.lexists(self.destination):
            raise FileExistsError(f"The destination already exists: {self.destination}")
        if os.name == "nt":
            _windows_rename(_native_handle(self.file), self.destination)
            self.committed = True
            # If this flush fails, keep the published output and raise. The
            # caller must retain the source when commit() does not succeed.
            os.fsync(self.file.fileno())
        else:
            # Hard-link creation is atomic and fails if the destination exists.
            info = self.temporary.lstat()
            if (info.st_dev, info.st_ino) != (current.device, current.inode):
                raise FileSafetyError("The temporary output path was replaced.")
            os.link(self.temporary, self.destination, follow_symlinks=False)
            self.committed = True
            self.temporary.unlink()
            directory = os.open(self.destination.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
            try:
                os.fsync(directory)
            finally:
                os.close(directory)

    def _cleanup(self) -> None:
        if self.committed:
            try:
                # A failed POSIX unlink after publication can leave the
                # temporary name alongside the final, valid output.
                if os.name != "nt" and os.path.lexists(self.temporary):
                    current = self.temporary.lstat()
                    if (current.st_dev, current.st_ino) != (self._identity.device, self._identity.inode):
                        raise FileSafetyError("The temporary output path was replaced; it was not removed.")
                    self.temporary.unlink()
            finally:
                self.file.close()
            return
        if os.name == "nt":
            try:
                _windows_delete(_native_handle(self.file))
            finally:
                self.file.close()
        else:
            try:
                current = self.temporary.lstat()
                if (current.st_dev, current.st_ino) != (self._identity.device, self._identity.inode):
                    raise FileSafetyError("The temporary output path was replaced; it was not removed.")
                self.temporary.unlink()
            finally:
                self.file.close()


@contextmanager
def staged_output(destination: Path) -> Iterator[StagedOutput]:
    output = StagedOutput(destination)
    try:
        yield output
    except BaseException as error:
        try:
            output._cleanup()
        except BaseException as cleanup_error:
            note = f"Temporary output cleanup failed ({output.temporary}): {cleanup_error}"
            if hasattr(error, "add_note"):
                error.add_note(note)
            else:
                raise FileSafetyError(note) from error
        raise
    else:
        output._cleanup()


def _write_all(file: BinaryIO, data: bytes) -> None:
    view = memoryview(data)
    while view:
        written = file.write(view)
        if written is None or written <= 0 or written > len(view):
            raise FileSafetyError("The file did not accept the requested write.")
        view = view[written:]


def _assert_overwrite_target(source: SourceFile) -> None:
    current = _snapshot(source.file)
    original = source.snapshot
    if (current.device, current.inode, current.size) != (
        original.device, original.inode, original.size,
    ):
        raise SourceChangedError("The source identity or size changed during overwriting.")
    if current.links != 1 or current.attributes & (_REPARSE | _UNSAFE_OVERWRITE_ATTRIBUTES):
        raise FileSafetyError("The source is no longer suitable for overwriting.")
    _assert_no_alternate_streams(source.path)
    if os.name != "nt":
        source._assert_same_path()


def shred_source(source: SourceFile, passes: int = 1) -> None:
    """Overwrite a writable source with verified zeros, then delete it.

    Only call after the replacement output is verified and durably committed.
    A failure is always raised and never falls back to ordinary deletion.
    A failed overwrite can already have destroyed part of the original data.
    Windows enforces exclusivity; POSIX locks only coordinate cooperating apps.
    This is a logical overwrite, not a guarantee of physical sanitization.
    """
    if isinstance(passes, bool) or not isinstance(passes, int) or not 1 <= passes <= 3:
        raise ValueError("Overwrite passes must be an integer between 1 and 3.")
    if not source.writable or (os.name == "nt" and not source.exclusive):
        raise FileSafetyError("Overwriting requires a writable, exclusively opened source.")
    source.assert_unchanged()
    _assert_overwrite_target(source)
    zeros = b"\0" * _CHUNK_SIZE
    size = source.snapshot.size
    for _ in range(passes):
        _assert_overwrite_target(source)
        source.file.seek(0)
        remaining = size
        while remaining:
            amount = min(_CHUNK_SIZE, remaining)
            _write_all(source.file, zeros[:amount])
            remaining -= amount
        source.file.flush()
        os.fsync(source.file.fileno())
        _assert_overwrite_target(source)
        source.file.seek(0)
        remaining = size
        while remaining:
            block = source.file.read(min(_CHUNK_SIZE, remaining))
            if not block or len(block) > remaining or any(block):
                raise FileSafetyError("Overwrite verification failed; the source was not deleted.")
            remaining -= len(block)
        if source.file.read(1):
            raise SourceChangedError("The source grew during overwrite verification.")
    _assert_overwrite_target(source)
    if os.name == "nt":
        _windows_delete(_native_handle(source.file))
    else:
        source._assert_same_path()
        source.path.unlink()
    source._disposed = True
    source.file.close()


def shred_file(path: Path, passes: int = 1) -> None:
    """Open a file safely and apply shred_source; propagate every failure."""
    if isinstance(passes, bool) or not isinstance(passes, int) or not 1 <= passes <= 3:
        raise ValueError("Overwrite passes must be an integer between 1 and 3.")
    with open_source(path, writable=True) as source:
        shred_source(source, passes)
