"""Security regressions using only disposable files under cwd/work.

Run ``python -m unittest discover -s <repo>/tests -v`` from a writable workspace.
Set CRIPTIFY_TEST_WORK_DIR to select another scratch directory.
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import struct
import sys
import tempfile
import unittest
from unittest import mock

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bin"))
from cryptography.fernet import Fernet
import crypto_core as crypto
import file_safety as safety
import operations


class ShortWriter(io.BytesIO):
    """A legal stream that only accepts part of each write."""
    def write(self, data):
        return super().write(memoryview(data)[:7])


class BoundedReader(io.BytesIO):
    def read(self, size=-1):
        if size < 0 or size > crypto.CHUNK_SIZE + 64:
            raise AssertionError(f"Unbounded read requested: {size}")
        return super().read(size)


class ShortReader(io.BytesIO):
    def read(self, size=-1):
        return super().read(min(size, 7))


class FileWriterProxy:
    def __init__(self, file, *, discard=False):
        self.file, self.discard = file, discard

    def __getattr__(self, name):
        return getattr(self.file, name)

    def write(self, data):
        if self.discard:
            return len(data)
        return self.file.write(memoryview(data)[:7])


class CryptoTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.key = crypto.Credential("key", crypto.generate_key())
        cls.password = crypto.Credential("password", b"correct horse battery staple")

    def encrypted(self, plaintext, credential=None):
        destination = io.BytesIO()
        digest = crypto.encrypt_stream(io.BytesIO(plaintext), destination, credential or self.key)
        self.assertEqual(digest, hashlib.sha256(plaintext).hexdigest())
        return destination.getvalue()

    def decrypted(self, ciphertext, credential=None):
        destination = io.BytesIO()
        digest = crypto.decrypt_stream(io.BytesIO(ciphertext), destination, credential or self.key)
        self.assertEqual(digest, hashlib.sha256(destination.getvalue()).hexdigest())
        return destination.getvalue()

    def test_key_round_trip_empty_small_exact_chunk_and_multiblock(self):
        for plaintext in (b"", b"\x00secret\xff", b"a" * crypto.CHUNK_SIZE,
                          b"b" * (2 * crypto.CHUNK_SIZE + 19)):
            with self.subTest(size=len(plaintext)):
                self.assertEqual(self.decrypted(self.encrypted(plaintext)), plaintext)

    def test_password_round_trip_empty_and_multiblock(self):
        for plaintext in (b"", b"p" * (crypto.CHUNK_SIZE + 37)):
            with self.subTest(size=len(plaintext)):
                self.assertEqual(self.decrypted(self.encrypted(plaintext, self.password), self.password), plaintext)

    def test_new_encryption_is_randomized(self):
        for credential in (self.key, self.password):
            with self.subTest(mode=credential.mode):
                self.assertNotEqual(self.encrypted(b"same data", credential),
                                    self.encrypted(b"same data", credential))

    def test_wrong_key_and_password_are_authentication_errors(self):
        for credential, wrong in ((self.key, crypto.Credential("key", crypto.generate_key())),
                                  (self.password, crypto.Credential("password", b"wrong password"))):
            with self.subTest(mode=credential.mode):
                with self.assertRaises(crypto.AuthenticationError):
                    self.decrypted(self.encrypted(b"private", credential), wrong)

    def test_legacy_fernet_decryption_and_bad_key(self):
        plaintext = b"old Criptify format\x00\xff"
        ciphertext = Fernet(self.key.value).encrypt(plaintext)
        self.assertEqual(self.decrypted(ciphertext), plaintext)
        with self.assertRaises(crypto.AuthenticationError):
            self.decrypted(ciphertext, crypto.Credential("key", crypto.generate_key()))

    def test_legacy_does_not_accept_password_mode(self):
        with self.assertRaises(ValueError):
            self.decrypted(Fernet(self.key.value).encrypt(b"legacy"), self.password)

    def test_body_and_secretstream_header_tampering_are_rejected(self):
        ciphertext = self.encrypted(b"authenticated message")
        for offset in (40, len(ciphertext) - 1):
            altered = bytearray(ciphertext)
            altered[offset] ^= 1
            with self.subTest(offset=offset), self.assertRaises(ValueError):
                self.decrypted(bytes(altered))

    def test_header_fields_are_strict(self):
        ciphertext = self.encrypted(b"header")
        for offset, value in ((8, 99), (9, 9), (10, 9), (11, 1), (24, 1)):
            altered = bytearray(ciphertext)
            altered[offset] = value
            with self.subTest(offset=offset), self.assertRaises(crypto.FormatError):
                self.decrypted(bytes(altered))

    def test_truncation_and_trailing_data_are_rejected(self):
        ciphertext = self.encrypted(b"content")
        for length in (0, 7, 63, 65, len(ciphertext) - 1):
            with self.subTest(length=length), self.assertRaises(ValueError):
                self.decrypted(ciphertext[:length])
        with self.assertRaises(ValueError):
            self.decrypted(ciphertext + b"unexpected trailing bytes")

    def test_stream_requires_authenticated_final_frame(self):
        ciphertext = self.encrypted(b"a" * (2 * crypto.CHUNK_SIZE + 7))
        first_length = struct.unpack(">I", ciphertext[64:68])[0]
        with self.assertRaises(ValueError):
            self.decrypted(ciphertext[:68 + first_length])

    def test_oversized_and_undersized_frame_lengths_are_rejected(self):
        ciphertext = self.encrypted(b"content")
        for invalid in (0, 1, crypto.CHUNK_SIZE + 18, 0xFFFFFFFF):
            altered = ciphertext[:64] + struct.pack(">I", invalid) + ciphertext[68:]
            with self.subTest(size=invalid), self.assertRaises(ValueError):
                self.decrypted(altered)

    def test_hostile_kdf_parameters_rejected_before_derivation(self):
        ciphertext = self.encrypted(b"password content", self.password)
        for offset, value in ((12, 0xFFFFFFFF), (16, 0xFFFFFFFF), (20, 0xFFFFFFFF),
                              (12, 0), (16, 0), (20, 0)):
            altered = bytearray(ciphertext)
            altered[offset:offset + 4] = struct.pack(">I", value)
            with self.subTest(offset=offset, value=value):
                with mock.patch.object(crypto, "_derive_password_key") as derive:
                    with self.assertRaises(crypto.FormatError):
                        self.decrypted(bytes(altered), self.password)
                    derive.assert_not_called()

    def test_legacy_size_limit_applies_before_authentication(self):
        # Reduce the limit in this regression to avoid allocating 64 MiB.
        ciphertext = Fernet(self.key.value).encrypt(b"legacy content")
        with mock.patch.object(crypto, "LEGACY_MAX_BYTES", len(ciphertext) - 1):
            with self.assertRaises(crypto.FormatError):
                self.decrypted(ciphertext)

    def test_short_writes_are_completed(self):
        plaintext = b"short writes\x00\xff" * 200
        encrypted, decrypted = ShortWriter(), ShortWriter()
        crypto.encrypt_stream(io.BytesIO(plaintext), encrypted, self.key)
        crypto.decrypt_stream(io.BytesIO(encrypted.getvalue()), decrypted, self.key)
        self.assertEqual(decrypted.getvalue(), plaintext)

    def test_short_reads_are_completed(self):
        plaintext = b"short reads\x00\xff" * 200
        encrypted, decrypted = io.BytesIO(), io.BytesIO()
        crypto.encrypt_stream(ShortReader(plaintext), encrypted, self.key)
        crypto.decrypt_stream(ShortReader(encrypted.getvalue()), decrypted, self.key)
        self.assertEqual(decrypted.getvalue(), plaintext)

    def test_new_format_reads_remain_bounded(self):
        plaintext = b"a" * (2 * crypto.CHUNK_SIZE + 1)
        encrypted, decrypted = io.BytesIO(), io.BytesIO()
        crypto.encrypt_stream(BoundedReader(plaintext), encrypted, self.key)
        crypto.decrypt_stream(BoundedReader(encrypted.getvalue()), decrypted, self.key)
        self.assertEqual(decrypted.getvalue(), plaintext)

    def test_invalid_credentials_are_rejected(self):
        for credential in (crypto.Credential("unknown", b"x"),
                           crypto.Credential("key", b"invalid-key"),
                           crypto.Credential("password", b"")):
            with self.subTest(mode=credential.mode), self.assertRaises(ValueError):
                crypto.validate_credential(credential)


class FileTests(unittest.TestCase):
    def setUp(self):
        scratch = os.environ.get("CRIPTIFY_TEST_WORK_DIR", str(Path.cwd() / "work"))
        work = Path(scratch).resolve()
        work.mkdir(parents=True, exist_ok=True)
        self.temporary = tempfile.TemporaryDirectory(prefix="criptify-tests-", dir=work)
        self.directory = Path(self.temporary.name)
        self.addCleanup(self.temporary.cleanup)
        self.key = crypto.Credential("key", crypto.generate_key())

    def source(self, name="original.txt", content=b"private\x00\xff"):
        path = self.directory / name
        path.write_bytes(content)
        return path

    def result(self, mode, path, **kwargs):
        return operations.process_file(mode, path, self.key, **kwargs)

    def assert_no_staging_files(self, expected_names):
        self.assertEqual({p.name for p in self.directory.iterdir()}, set(expected_names))

    def test_encryption_preserves_original_by_default(self):
        original = self.source()
        result = self.result("encrypt", original)
        self.assertTrue(result.success, result.error)
        self.assertFalse(result.source_deleted)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assertEqual(result.output, original.with_suffix(".txt.enc"))
        plaintext = io.BytesIO()
        crypto.decrypt_stream(io.BytesIO(result.output.read_bytes()), plaintext, self.key)
        self.assertEqual(plaintext.getvalue(), original.read_bytes())

    def test_decryption_preserves_ciphertext_by_default(self):
        original = self.source()
        encrypted = self.result("encrypt", original).output
        original.unlink()
        ciphertext = encrypted.read_bytes()
        result = self.result("decrypt", encrypted)
        self.assertTrue(result.success, result.error)
        self.assertEqual(result.output.read_bytes(), b"private\x00\xff")
        self.assertEqual(encrypted.read_bytes(), ciphertext)
        self.assertFalse(result.source_deleted)

    def test_encrypt_and_decrypt_never_overwrite_destinations(self):
        original = self.source()
        encrypted = original.with_suffix(".txt.enc")
        encrypted.write_bytes(b"valuable existing file")
        result = self.result("encrypt", original, delete_original=True)
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assertEqual(encrypted.read_bytes(), b"valuable existing file")
        encrypted.unlink()
        self.assertTrue(self.result("encrypt", original).success)
        result = self.result("decrypt", encrypted, delete_original=True)
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assertTrue(encrypted.exists())
        self.assert_no_staging_files((original.name, encrypted.name))

    def test_bad_authentication_never_publishes_plaintext(self):
        original = self.source(content=b"private" * (crypto.CHUNK_SIZE // 7 + 20))
        encrypted = self.result("encrypt", original).output
        original.unlink()
        ciphertext = bytearray(encrypted.read_bytes())
        ciphertext[-1] ^= 1
        encrypted.write_bytes(ciphertext)
        result = self.result("decrypt", encrypted, delete_original=True)
        self.assertFalse(result.success)
        self.assertIsNone(result.output)
        self.assertTrue(encrypted.exists())
        self.assert_no_staging_files((encrypted.name,))

    def test_fsync_failure_preserves_original_and_removes_staging(self):
        for boundary in (0, 1):
            with self.subTest(successful_fsyncs=boundary):
                original = self.source()
                failures = [None] * boundary + [OSError("simulated flush failure")]
                with mock.patch.object(safety.os, "fsync", side_effect=failures):
                    result = self.result("encrypt", original, delete_original=True)
                self.assertFalse(result.success)
                self.assertIsNone(result.output)
                self.assertEqual(original.read_bytes(), b"private\x00\xff")
                self.assert_no_staging_files((original.name,))

    @unittest.skipUnless(os.name == "nt", "Win32 post-rename synchronization")
    def test_post_publication_fsync_failure_keeps_output_and_original(self):
        original = self.source()
        failures = [None, None, OSError("simulated final synchronization failure")]
        with mock.patch.object(safety.os, "fsync", side_effect=failures):
            with mock.patch.object(operations, "shred_source") as shred:
                result = self.result("encrypt", original, delete_original=True)
                shred.assert_not_called()
        self.assertTrue(result.success, result.error)
        self.assertTrue(result.warning)
        self.assertFalse(result.source_deleted)
        self.assertEqual(result.output, original.with_suffix(".txt.enc"))
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        plaintext = io.BytesIO()
        crypto.decrypt_stream(io.BytesIO(result.output.read_bytes()), plaintext, self.key)
        self.assertEqual(plaintext.getvalue(), original.read_bytes())
        self.assert_no_staging_files((original.name, result.output.name))

    def test_verification_failure_preserves_original(self):
        original = self.source()
        with mock.patch.object(operations, "decrypt_stream", side_effect=crypto.AuthenticationError("simulated verification failure")):
            result = self.result("encrypt", original, delete_original=True)
        self.assertFalse(result.success)
        self.assertIsNone(result.output)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assert_no_staging_files((original.name,))

    def test_deletion_failure_reports_warning_with_valid_output(self):
        original = self.source()
        with mock.patch.object(operations, "shred_source", side_effect=OSError("simulated deletion failure")):
            result = self.result("encrypt", original, delete_original=True)
        self.assertTrue(result.success, result.error)
        self.assertFalse(result.source_deleted)
        self.assertTrue(result.warning)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        plaintext = io.BytesIO()
        crypto.decrypt_stream(io.BytesIO(result.output.read_bytes()), plaintext, self.key)
        self.assertEqual(plaintext.getvalue(), original.read_bytes())

    def test_opt_in_deletion_occurs_after_valid_output(self):
        original = self.source()
        result = self.result("encrypt", original, delete_original=True)
        self.assertTrue(result.success, result.error)
        self.assertTrue(result.source_deleted)
        self.assertFalse(original.exists())
        plaintext = io.BytesIO()
        crypto.decrypt_stream(io.BytesIO(result.output.read_bytes()), plaintext, self.key)
        self.assertEqual(plaintext.getvalue(), b"private\x00\xff")

    def test_source_change_prevents_publication_and_deletion(self):
        original = self.source()
        real_encrypt = operations.encrypt_stream

        def encrypt_then_change(source, destination, credential, progress=None):
            digest = real_encrypt(source, destination, credential, progress)
            source.seek(0, os.SEEK_END)
            source.write(b" changed during processing")
            return digest

        with mock.patch.object(operations, "encrypt_stream", side_effect=encrypt_then_change):
            result = self.result("encrypt", original, delete_original=True)
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff changed during processing")
        self.assert_no_staging_files((original.name,))

    def test_multiple_hardlinks_are_refused_without_data_change(self):
        original, link = self.source(), self.directory / "hardlink.txt"
        try:
            os.link(original, link)
        except OSError as error:
            self.skipTest(f"Hardlinks are unavailable: {error}")
        result = self.result("encrypt", original, delete_original=True)
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assertEqual(link.read_bytes(), b"private\x00\xff")
        self.assert_no_staging_files((original.name, link.name))

    def test_symlinks_are_refused_without_touching_target(self):
        original, link = self.source(), self.directory / "symlink.txt"
        try:
            link.symlink_to(original)
        except OSError as error:
            self.skipTest(f"Symlinks are unavailable: {error}")
        result = self.result("encrypt", link, delete_original=True)
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assertTrue(link.is_symlink())
        self.assert_no_staging_files((original.name, link.name))

    def test_staged_commit_refuses_destination_created_during_processing(self):
        destination = self.directory / "result.enc"
        with safety.staged_output(destination) as staged:
            staged.file.write(b"new")
            destination.write_bytes(b"racing process")
            with self.assertRaises(OSError):
                staged.commit()
        self.assertEqual(destination.read_bytes(), b"racing process")
        self.assert_no_staging_files((destination.name,))

    def test_staged_constructor_failure_removes_created_temporary(self):
        destination = self.directory / "result.enc"
        with mock.patch.object(safety, "_snapshot", side_effect=OSError("simulated snapshot failure")):
            with self.assertRaises(OSError):
                with safety.staged_output(destination):
                    pass
        self.assert_no_staging_files(())

    @unittest.skipUnless(os.name == "nt", "Win32 private output DACL")
    def test_private_output_permissions_survive_publication(self):
        import ctypes
        from ctypes import wintypes

        class ACL(ctypes.Structure):
            _fields_ = [("revision", ctypes.c_ubyte), ("reserved", ctypes.c_ubyte),
                        ("size", wintypes.WORD), ("count", wintypes.WORD),
                        ("reserved2", wintypes.WORD)]

        advapi = ctypes.WinDLL("advapi32", use_last_error=True)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        pointer = ctypes.c_void_p
        advapi.GetSecurityInfo.argtypes = [wintypes.HANDLE, ctypes.c_int, wintypes.DWORD,
                                          ctypes.POINTER(pointer), ctypes.POINTER(pointer),
                                          ctypes.POINTER(pointer), ctypes.POINTER(pointer),
                                          ctypes.POINTER(pointer)]
        advapi.GetSecurityInfo.restype = wintypes.DWORD
        advapi.GetSecurityDescriptorControl.argtypes = [pointer, ctypes.POINTER(wintypes.WORD),
                                                        ctypes.POINTER(wintypes.DWORD)]
        advapi.GetSecurityDescriptorControl.restype = wintypes.BOOL
        advapi.GetAce.argtypes = [pointer, wintypes.DWORD, ctypes.POINTER(pointer)]
        advapi.GetAce.restype = wintypes.BOOL
        advapi.ConvertSidToStringSidW.argtypes = [pointer, ctypes.POINTER(wintypes.LPWSTR)]
        advapi.ConvertSidToStringSidW.restype = wintypes.BOOL
        kernel.LocalFree.argtypes = [pointer]
        kernel.LocalFree.restype = pointer

        def string_sid(sid):
            text = wintypes.LPWSTR()
            if not advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)):
                raise ctypes.WinError(ctypes.get_last_error())
            try:
                return text.value
            finally:
                kernel.LocalFree(ctypes.cast(text, pointer))

        def check_private(file):
            owner, dacl, descriptor = pointer(), pointer(), pointer()
            error = advapi.GetSecurityInfo(safety._native_handle(file), 1, 5,
                                          ctypes.byref(owner), None, ctypes.byref(dacl), None,
                                          ctypes.byref(descriptor))
            if error:
                raise ctypes.WinError(error)
            try:
                control, revision = wintypes.WORD(), wintypes.DWORD()
                self.assertTrue(advapi.GetSecurityDescriptorControl(
                    descriptor, ctypes.byref(control), ctypes.byref(revision)))
                self.assertTrue(control.value & 0x1000, "DACL inheritance must be disabled")
                self.assertTrue(dacl.value, "A NULL DACL grants access to everyone")
                acl = ctypes.cast(dacl, ctypes.POINTER(ACL)).contents
                trustees = set()
                for index in range(acl.count):
                    ace = pointer()
                    self.assertTrue(advapi.GetAce(dacl, index, ctypes.byref(ace)))
                    header = ctypes.string_at(ace, 2)
                    self.assertEqual(header[0], 0, "Only explicit access-allowed ACEs are expected")
                    self.assertFalse(header[1] & 0x10, "Inherited access must not be retained")
                    trustees.add(string_sid(pointer(ace.value + 8)))
                user = safety._windows_user_sid()
                self.assertEqual(string_sid(owner), user)
                self.assertEqual(trustees, {user, "S-1-5-18"})
            finally:
                kernel.LocalFree(descriptor)

        destination = self.directory / "private-output.txt"
        with safety.staged_output(destination) as staged:
            staged.file.write(b"plaintext requiring private access")
            check_private(staged.file)
            staged.commit()
            check_private(staged.file)

    @unittest.skipUnless(os.name == "nt", "Win32 reparse metadata")
    def test_reparse_source_rejected_before_native_open(self):
        original = self.source()
        actual_lstat = Path.lstat

        def lstat_with_reparse(path):
            actual = actual_lstat(path)
            if path == original:
                return mock.Mock(st_mode=actual.st_mode, st_file_attributes=0x400)
            return actual

        with mock.patch.object(Path, "lstat", lstat_with_reparse):
            with mock.patch.object(safety, "_windows_open") as opened:
                result = self.result("encrypt", original, delete_original=True)
                opened.assert_not_called()
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")

    def test_invalid_overwrite_passes_rejected_before_open(self):
        original = self.source()
        for passes in (0, -1, 4, True, "1"):
            with self.subTest(passes=passes), mock.patch.object(safety, "open_source") as opened:
                with self.assertRaises(ValueError):
                    safety.shred_file(original, passes=passes)
                opened.assert_not_called()
        self.assertEqual(original.read_bytes(), b"private\x00\xff")

    @unittest.skipUnless(os.name == "nt", "NTFS alternate data streams")
    def test_alternate_streams_prevent_original_removal(self):
        original = self.source()
        alternate = Path(str(original) + ":private")
        try:
            alternate.write_bytes(b"secret alternate stream")
        except OSError as error:
            self.skipTest(f"Alternate streams are unavailable: {error}")
        result = self.result("encrypt", original, delete_original=True)
        self.assertFalse(result.success)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")
        self.assertEqual(alternate.read_bytes(), b"secret alternate stream")
        self.assert_no_staging_files((original.name,))

    def test_shred_error_does_not_fall_back_to_unlink(self):
        original = self.source()
        with safety.open_source(original, writable=True) as source:
            with mock.patch.object(safety.os, "fsync", side_effect=OSError("simulated flush failure")):
                with self.assertRaises(OSError):
                    safety.shred_source(source)
        self.assertTrue(original.exists())

    def test_shred_completes_short_writes(self):
        original = self.source(content=b"erase this private content" * 100)
        with safety.open_source(original, writable=True) as source:
            source.file = FileWriterProxy(source.file)
            safety.shred_source(source)
        self.assertFalse(original.exists())

    def test_failed_overwrite_verification_keeps_file(self):
        original = self.source()
        with safety.open_source(original, writable=True) as source:
            source.file = FileWriterProxy(source.file, discard=True)
            with self.assertRaises(safety.FileSafetyError):
                safety.shred_source(source)
        self.assertEqual(original.read_bytes(), b"private\x00\xff")

    @unittest.skipUnless(os.name == "nt", "Win32 deletion failure")
    def test_native_deletion_failure_reports_partially_modified_source(self):
        original = self.source()
        with mock.patch.object(safety, "_windows_delete", side_effect=OSError("simulated native deletion failure")):
            result = self.result("encrypt", original, delete_original=True)
        self.assertTrue(result.success, result.error)
        self.assertFalse(result.source_deleted)
        self.assertIn("partially overwritten", result.warning)
        self.assertEqual(original.read_bytes(), b"\x00" * len(b"private\x00\xff"))
        plaintext = io.BytesIO()
        crypto.decrypt_stream(io.BytesIO(result.output.read_bytes()), plaintext, self.key)
        self.assertEqual(plaintext.getvalue(), b"private\x00\xff")

    @unittest.skipUnless(os.name == "nt", "Win32 exclusive handles")
    def test_open_source_blocks_other_read_write_delete_and_rename(self):
        original = self.source()
        for writable in (False, True):
            with self.subTest(writable=writable), safety.open_source(original, writable=writable):
                for mode in ("rb", "r+b"):
                    with self.subTest(mode=mode), self.assertRaises(OSError):
                        with original.open(mode):
                            pass
                with self.assertRaises(OSError):
                    original.unlink()
                with self.assertRaises(OSError):
                    original.rename(self.directory / "renamed.txt")
        self.assertEqual(original.read_bytes(), b"private\x00\xff")

    def test_public_decrypt_wrapper_raises_on_wrong_key(self):
        original = self.source()
        encrypted = operations.encrypt_file(self.key.value, original)
        original.unlink()
        with self.assertRaises(OSError):
            operations.decrypt_file(crypto.generate_key(), encrypted)
        self.assert_no_staging_files((encrypted.name,))


class DialogTests(unittest.TestCase):
    """Credential guards without starting workers or showing dialogs."""

    def setUp(self):
        import criptify
        self.gui = criptify
        FileTests.setUp(self)
        try:
            self.parent = self.gui.tk.Tk()
        except self.gui.tk.TclError as error:
            self.skipTest(f"Tk is unavailable: {error}")
        self.parent.withdraw()
        self.parent.start_operation = mock.Mock()
        self.addCleanup(self.parent.destroy)
        self.error = mock.patch.object(self.gui.messagebox, "showerror").start()
        self.addCleanup(mock.patch.stopall)

    def dialog(self, mode="encrypt"):
        with mock.patch.object(self.gui.KeyDialog, "_center", lambda widget: widget.withdraw()):
            dialog = self.gui.KeyDialog(self.parent, mode, [self.directory / "input.txt"])
        self.addCleanup(lambda: dialog.destroy() if dialog.winfo_exists() else None)
        return dialog

    def test_credentials_are_masked_and_removal_defaults_off(self):
        dialog = self.dialog()
        self.assertEqual(dialog.entry.cget("show"), "*")
        self.assertEqual(dialog.confirm_entry.cget("show"), "*")
        self.assertFalse(dialog.delete_var.get())
        dialog.show_var.set(True)
        dialog._update_mask()
        self.assertEqual(dialog.entry.cget("show"), "")
        self.assertEqual(dialog.confirm_entry.cget("show"), "")

    def test_action_button_fits_in_both_modes_at_different_text_scales(self):
        # Exercise the real centering/layout code; the other dialog tests hide it.
        self.parent.geometry("1x1+10000+10000")
        self.parent.deiconify()
        self.parent.update_idletasks()
        original_scale = self.parent.tk.call("tk", "scaling")
        try:
            for scale in (1.0, 1.5, 2.0):
                self.parent.tk.call("tk", "scaling", scale)
                for mode in ("encrypt", "decrypt"):
                    dialog = self.gui.KeyDialog(self.parent, mode, [])
                    try:
                        for credential_mode in ("key", "password", "key"):
                            with self.subTest(scale=scale, mode=mode, credential=credential_mode):
                                if dialog.credential_mode.get() != credential_mode:
                                    dialog.credential_mode.set(credential_mode)
                                    dialog._credential_changed()
                                dialog.update_idletasks()
                                dialog.update()
                                button = dialog.action_button
                                top = button.winfo_rooty() - dialog.winfo_rooty()
                                left = button.winfo_rootx() - dialog.winfo_rootx()
                                self.assertEqual(button.cget("text"), mode.title())
                                self.assertTrue(button.winfo_ismapped())
                                self.assertGreaterEqual(top, 0)
                                self.assertGreaterEqual(left, 0)
                                self.assertLessEqual(top + button.winfo_height(), dialog.winfo_height())
                                self.assertLessEqual(left + button.winfo_width(), dialog.winfo_width())
                                self.assertGreaterEqual(dialog.winfo_height(), dialog.winfo_reqheight())
                    finally:
                        dialog.destroy()
        finally:
            self.parent.tk.call("tk", "scaling", original_scale)
            self.parent.withdraw()

    def test_pasted_key_runs_without_loading_saving_or_backup_confirmation(self):
        key = crypto.generate_key()
        with mock.patch.object(self.gui.filedialog, "askopenfilename") as load:
            with mock.patch.object(self.gui.filedialog, "asksaveasfilename") as save:
                for mode in ("encrypt", "decrypt"):
                    for remove in (False, True):
                        with self.subTest(mode=mode, remove=remove):
                            self.parent.start_operation.reset_mock()
                            dialog = self.dialog(mode)
                            dialog.key_var.set(key.decode("ascii"))
                            dialog.delete_var.set(remove)
                            with mock.patch.object(self.gui.messagebox, "askyesno", return_value=True):
                                dialog._run()
                            self.parent.start_operation.assert_called_once_with(
                                mode, dialog.files, crypto.Credential("key", key), remove)
        self.error.assert_not_called()
        load.assert_not_called()
        save.assert_not_called()

    def test_generated_key_can_be_kept_in_external_password_manager(self):
        dialog = self.dialog()
        dialog._gen()
        key = dialog.key_var.get().encode("ascii")
        dialog._run()
        self.error.assert_not_called()
        self.parent.start_operation.assert_called_once_with(
            "encrypt", dialog.files, crypto.Credential("key", key), False)

    def test_password_confirmation_guards_encryption(self):
        dialog = self.dialog()
        dialog.credential_mode.set("password")
        with mock.patch.object(dialog, "_center"):
            dialog._credential_changed()
        dialog.key_var.set("a long secret phrase")
        dialog.confirm_var.set("different phrase")
        dialog._run()
        self.error.assert_called_once()
        self.parent.start_operation.assert_not_called()
        dialog.confirm_var.set("a long secret phrase")
        dialog._run()
        self.parent.start_operation.assert_called_once()
        credential = self.parent.start_operation.call_args.args[2]
        self.assertEqual(credential, crypto.Credential("password", b"a long secret phrase"))

    def test_save_and_load_key_preserve_existing_file(self):
        dialog = self.dialog()
        dialog._gen()
        key = dialog.key_var.get()
        key_file = self.directory / "backup.key"
        with mock.patch.object(self.gui.filedialog, "asksaveasfilename", return_value=str(key_file)):
            with mock.patch.object(self.gui.messagebox, "showinfo"):
                dialog._save_key()
        self.assertEqual(dialog.key_file, key_file)
        self.assertEqual(key_file.read_bytes(), key.encode("ascii") + b"\n")
        dialog._gen()
        with mock.patch.object(self.gui.filedialog, "asksaveasfilename", return_value=str(key_file)):
            dialog._save_key()
        self.error.assert_called_once()
        self.assertEqual(key_file.read_bytes(), key.encode("ascii") + b"\n")
        with mock.patch.object(self.gui.filedialog, "askopenfilename", return_value=str(key_file)):
            dialog._load_key()
        self.assertEqual(dialog.key_var.get(), key)
        self.assertEqual(dialog.key_file, key_file)


if __name__ == "__main__":
    unittest.main()
