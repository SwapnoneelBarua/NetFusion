"""Headless same-user crash recovery for the Windows system proxy lease."""

from __future__ import annotations

import argparse
import ctypes
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import uuid
from contextlib import contextmanager
from ctypes import wintypes
from pathlib import Path

from proxy_settings import LEASE_KEY, recover_pending_system_proxy


class FileRecoverySettings:
    """A QSettings-compatible, atomically written encrypted-record file.

    Only LEASE_KEY is supported. Encryption and schema validation are owned by
    proxy_settings; this adapter never persists plaintext proxy values.
    """

    class Status:
        NoError = 0
        AccessError = 1

    def __init__(self, path, *, lease_token=None):
        self.path = Path(path).resolve()
        self.lease_token = lease_token
        self._dirty = False
        self._pending = ""
        self._status = self.Status.NoError

    def value(self, name, default="", type=None):
        if name != LEASE_KEY:
            raise KeyError("Only the proxy recovery key is supported.")
        if self._dirty:
            return self._pending or default
        try:
            encoded = self.path.read_text(encoding="ascii")
            if not encoded:
                raise ValueError("An existing empty proxy recovery journal is corrupt, not absent.")
            return encoded
        except FileNotFoundError:
            return default

    def setValue(self, name, value):
        if name != LEASE_KEY or not isinstance(value, str):
            raise ValueError("The proxy recovery record must be an encoded string.")
        self._pending = value
        self._dirty = True

    def remove(self, name):
        self.setValue(name, "")

    def sync(self):
        self._status = self.Status.NoError
        if not self._dirty:
            return
        temporary = None
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self._pending:
                with tempfile.NamedTemporaryFile(mode="wb", dir=self.path.parent, delete=False) as stream:
                    temporary = Path(stream.name)
                    stream.write(self._pending.encode("ascii"))
                    stream.flush()
                    os.fsync(stream.fileno())
                os.replace(temporary, self.path)
            else:
                self.path.unlink(missing_ok=True)
            self._dirty = False
        except (OSError, UnicodeError):
            self._status = self.Status.AccessError
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)

    def status(self):
        return self._status

    @contextmanager
    def locked(self):
        """Serialize generations; an abandoned mutex is safe after a crash."""
        api = _kernel_api()
        identity = hashlib.sha256(str(self.path).casefold().encode("utf-8")).hexdigest()
        handle = api.CreateMutexW(None, False, f"Local\\NetFusionProxyLease-{identity}")
        if not handle:
            raise OSError("Could not create the proxy recovery lock.")
        acquired = False
        try:
            outcome = api.WaitForSingleObject(handle, 5000)
            if outcome not in (0, 0x80):  # WAIT_OBJECT_0 / WAIT_ABANDONED
                raise OSError("Could not obtain the proxy recovery lock.")
            acquired = True
            yield
        finally:
            if acquired:
                api.ReleaseMutex(handle)
            api.CloseHandle(handle)


def _kernel_api():
    if sys.platform != "win32":
        raise OSError("The system proxy guardian is available only on Windows.")
    api = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    api.SetEvent.argtypes = [wintypes.HANDLE]
    api.SetEvent.restype = wintypes.BOOL
    api.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    api.OpenProcess.restype = wintypes.HANDLE
    api.GetProcessId.argtypes = [wintypes.HANDLE]
    api.GetProcessId.restype = wintypes.DWORD
    api.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    api.CreateEventW.restype = wintypes.HANDLE
    api.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    api.CreateMutexW.restype = wintypes.HANDLE
    api.ReleaseMutex.argtypes = [wintypes.HANDLE]
    api.ReleaseMutex.restype = wintypes.BOOL
    api.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    api.WaitForSingleObject.restype = wintypes.DWORD
    api.CloseHandle.argtypes = [wintypes.HANDLE]
    api.CloseHandle.restype = wintypes.BOOL
    api.WaitForMultipleObjects.argtypes = [wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE), wintypes.BOOL, wintypes.DWORD]
    api.WaitForMultipleObjects.restype = wintypes.DWORD
    return api


def run_proxy_guardian(parent_handle, cancel_handle, ready_handle, record_path, lease_token, *, parent_pid=None) -> int:
    """Wait on an actual Windows process handle; caller owns the three handles.

    Exit 0 means normal cancellation, no pending record, or verified recovery.
    Exit 2 means recovery failed and the encrypted record remains for next launch.
    This entry point has no Qt imports, application singleton or GUI setup.
    """
    if not isinstance(lease_token, str) or not re.fullmatch(r"[0-9a-f]{32}", lease_token):
        return 2
    api = _kernel_api()
    actual_pid = api.GetProcessId(parent_handle)
    if not actual_pid or (parent_pid is not None and actual_pid != parent_pid):
        return 2
    if not api.SetEvent(ready_handle):
        raise ctypes.WinError(ctypes.get_last_error())
    handles = (wintypes.HANDLE * 2)(parent_handle, cancel_handle)
    outcome = api.WaitForMultipleObjects(2, handles, False, 0xFFFFFFFF)
    if outcome not in (0, 1):
        raise ctypes.WinError(ctypes.get_last_error())
    settings = FileRecoverySettings(record_path)
    recovered, message = recover_pending_system_proxy(settings, expected_token=lease_token)
    return 0 if recovered or not message else 2


class ProxyGuardian:
    """Keep this object alive until the proxy lease is released and verified."""

    def __init__(self, process, cancel_handle, settings, token):
        self.process = process
        self._cancel_handle = cancel_handle
        self._cancel_result = (True, "")
        self._stopping = False
        self.settings = settings
        self.token = token
        self.settings.ensure_guardian = self.ensure_running

    def ensure_running(self) -> None:
        """Also check this periodically while managed; release on failure."""
        if self._stopping or self._cancel_handle is None or self.process.poll() is not None:
            raise OSError("The proxy guardian is not running; no system proxy takeover is safe.")

    def cancel(self, timeout=5.0) -> tuple[bool, str]:
        """Return current cleanup safety, not just the child's exit status.

        True with a message is a historical guardian failure warning after the
        journal's absence is verified under its lock. False means the guardian
        is still running or recovery remains pending/unknown; keep listeners.
        The historical exit result is retained even after cleanup becomes safe.
        """
        if self._cancel_handle is None:
            return self._settled_result()
        if self.process.poll() is not None:
            return self._finish(self.process.returncode)
        try:
            with self.settings.locked():
                self.settings.sync()
                if self.settings.status() != self.settings.Status.NoError:
                    return False, "Could not synchronize recovery; the proxy guardian was not cancelled."
                if self.settings.value(LEASE_KEY, "", type=str):
                    return False, "Release and verify the pending Windows proxy lease before cancelling its guardian."
                if not _kernel_api().SetEvent(self._cancel_handle):
                    return False, "Could not signal the proxy guardian; it is still watching this process."
                self._stopping = True
        except Exception:
            return False, "Could not read the recovery record; the proxy guardian was not cancelled."
        try:
            code = self.process.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            return False, "The proxy guardian has not finished; it was not terminated."
        return self._finish(code)

    def _finish(self, code):
        _kernel_api().CloseHandle(self._cancel_handle)
        self._cancel_handle = None
        self._cancel_result = (True, "") if code == 0 else (
            False, "Proxy guardian cleanup failed; keep the encrypted recovery record for next launch."
        )
        return self._settled_result()

    def _settled_result(self):
        # An exit failure is diagnostic history, not proof that a lease remains.
        # Never infer safety from a missing file without a synchronized, locked
        # read: access/lock failures and any pending record remain fail-closed.
        try:
            with self.settings.locked():
                self.settings.sync()
                if self.settings.status() != self.settings.Status.NoError:
                    raise OSError("Recovery synchronization failed.")
                if self.settings.value(LEASE_KEY, "", type=str):
                    return self._cancel_result if not self._cancel_result[0] else (
                        False, "Release and verify the pending Windows proxy lease before cancelling its guardian."
                    )
        except Exception:
            return False, "Could not verify the recovery record; proxy guardian cleanup safety is unknown."
        if not self._cancel_result[0]:
            return True, "Proxy guardian cleanup failed earlier; no pending Windows proxy lease remains (verified)."
        return self._cancel_result


def _guardian_command(parent_handle, cancel_handle, ready_handle, record_path, token):
    command = [sys.executable]
    if not getattr(sys, "frozen", False):
        command.append(str(Path(__file__).resolve()))
    return command + [
        "--proxy-guardian", "--parent-handle", str(parent_handle), "--parent-pid", str(os.getpid()),
        "--cancel-handle", str(cancel_handle), "--ready-handle", str(ready_handle),
        "--record-path", str(record_path), "--lease-token", token,
    ]


def proxy_recovery_settings(settings, *, record_path=None) -> FileRecoverySettings:
    """Return the stable dedicated file for next-launch recovery.

    The file contains only DPAPI ciphertext, separate from ordinary application
    preferences. QSettings filename and group isolate application identities.
    Supply record_path explicitly for another settings implementation or tests.
    """
    if record_path is None:
        identity = json.dumps([settings.fileName(), settings.group()], ensure_ascii=True)
        digest = hashlib.sha256(identity.encode("utf-8")).hexdigest()
        local = Path(os.environ.get("LOCALAPPDATA", Path.home() / "AppData" / "Local"))
        record_path = local / "NetFusion" / "proxy-recovery" / f"{digest}.lease"
    return FileRecoverySettings(record_path)


def start_proxy_guardian(settings, *, record_path=None, ready_timeout=5.0) -> ProxyGuardian:
    """Start and handshake BEFORE applying any registry changes.

    Pass the returned guardian.settings to SystemProxyLease. The supplied
    application settings are not modified. A stable, isolated record_path lets
    recover_pending_system_proxy(guardian.settings) also run on next launch.
    """
    api = _kernel_api()
    token = uuid.uuid4().hex
    recovery = proxy_recovery_settings(settings, record_path=record_path)
    recovery.lease_token = token
    parent = api.OpenProcess(0x00101000, False, os.getpid())
    cancel = api.CreateEventW(None, True, False, None)
    ready = api.CreateEventW(None, True, False, None)
    handles = [parent, cancel, ready]
    process = None
    try:
        if not all(handles):
            raise OSError("Could not create the proxy guardian process handles.")
        for handle in handles:
            os.set_handle_inheritable(handle, True)
        startup = subprocess.STARTUPINFO()
        startup.lpAttributeList = {"handle_list": handles}
        process = subprocess.Popen(
            _guardian_command(parent, cancel, ready, recovery.path, token),
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            close_fds=True, startupinfo=startup,
            creationflags=subprocess.CREATE_NO_WINDOW | subprocess.CREATE_NEW_PROCESS_GROUP,
        )
        waits = (wintypes.HANDLE * 2)(ready, int(process._handle))
        outcome = api.WaitForMultipleObjects(2, waits, False, int(ready_timeout * 1000))
        if outcome != 0 or process.poll() is not None:
            raise OSError("The proxy guardian did not become ready; no proxy takeover is safe.")
        return ProxyGuardian(process, cancel, recovery, token)
    except Exception:
        if process is not None:
            process.terminate()
            process.wait(timeout=5)
        if cancel:
            api.CloseHandle(cancel)
        raise
    finally:
        for handle in handles:
            if handle:
                try:
                    os.set_handle_inheritable(handle, False)
                except OSError:
                    pass
        for handle in (parent, ready):
            if handle:
                api.CloseHandle(handle)


def guardian_main(argv=None) -> int:
    """Dispatch this before Qt/instance-lock setup in the frozen executable."""
    parser = argparse.ArgumentParser(add_help=False)
    parser.add_argument("--proxy-guardian", action="store_true", required=True)
    parser.add_argument("--parent-handle", type=int, required=True)
    parser.add_argument("--parent-pid", type=int, required=True)
    parser.add_argument("--cancel-handle", type=int, required=True)
    parser.add_argument("--ready-handle", type=int, required=True)
    parser.add_argument("--record-path", required=True)
    parser.add_argument("--lease-token", required=True)
    args = parser.parse_args(argv)
    api = _kernel_api()
    try:
        return run_proxy_guardian(args.parent_handle, args.cancel_handle, args.ready_handle,
                                  args.record_path, args.lease_token, parent_pid=args.parent_pid)
    except Exception:
        return 2
    finally:
        for handle in (args.parent_handle, args.cancel_handle, args.ready_handle):
            api.CloseHandle(handle)


if __name__ == "__main__":
    raise SystemExit(guardian_main())
