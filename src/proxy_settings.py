"""Careful, recoverable management of the current user's Windows proxy."""

from __future__ import annotations

import base64
import ctypes
import ipaddress
import json
import re
import sys
import uuid
from contextlib import nullcontext
from ctypes import wintypes


REG_PATH = r"Software\Microsoft\Windows\CurrentVersion\Internet Settings"
LEASE_KEY = "pendingSystemProxyLease"
PROXY_KEYS = ("ProxyEnable", "ProxyServer", "ProxyOverride")


class DATA_BLOB(ctypes.Structure):
    _fields_ = [("cbData", wintypes.DWORD), ("pbData", ctypes.POINTER(ctypes.c_byte))]


def _dpapi(data: bytes, protect: bool) -> bytes:
    if sys.platform != "win32":
        raise OSError("Windows Data Protection API is only available on Windows.")
    crypt32 = ctypes.WinDLL("Crypt32.dll", use_last_error=True)
    kernel32 = ctypes.WinDLL("Kernel32.dll", use_last_error=True)
    local_free = kernel32.LocalFree
    local_free.argtypes = [ctypes.c_void_p]
    local_free.restype = ctypes.c_void_p
    input_storage = ctypes.create_string_buffer(data)
    input_blob = DATA_BLOB(
        len(data), ctypes.cast(input_storage, ctypes.POINTER(ctypes.c_byte))
    )
    output_blob = DATA_BLOB()
    function = crypt32.CryptProtectData if protect else crypt32.CryptUnprotectData
    if protect:
        function.argtypes = [
            ctypes.POINTER(DATA_BLOB), wintypes.LPCWSTR,
            ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
            wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
        ]
        function.restype = wintypes.BOOL
        ok = function(
            ctypes.byref(input_blob), "NetFusion proxy recovery state",
            None, None, None, 0x1, ctypes.byref(output_blob),
        )
    else:
        function.argtypes = [
            ctypes.POINTER(DATA_BLOB), ctypes.POINTER(wintypes.LPWSTR),
            ctypes.POINTER(DATA_BLOB), wintypes.LPVOID, wintypes.LPVOID,
            wintypes.DWORD, ctypes.POINTER(DATA_BLOB),
        ]
        function.restype = wintypes.BOOL
        description = wintypes.LPWSTR()
        ok = function(
            ctypes.byref(input_blob), ctypes.byref(description),
            None, None, None, 0x1, ctypes.byref(output_blob),
        )
        if description:
            local_free(description)
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        return ctypes.string_at(output_blob.pbData, output_blob.cbData)
    finally:
        local_free(output_blob.pbData)


def _read_value(key, name):
    import winreg
    try:
        return winreg.QueryValueEx(key, name)
    except FileNotFoundError:
        return None


def _read_snapshot():
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_QUERY_VALUE) as key:
        return {name: _read_value(key, name) for name in PROXY_KEYS}


def _set_values(values):
    import winreg
    with winreg.OpenKey(
        winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_SET_VALUE
    ) as key:
        for name, entry in values.items():
            if entry is None:
                try:
                    winreg.DeleteValue(key, name)
                except FileNotFoundError:
                    pass
            else:
                value, value_type = entry
                winreg.SetValueEx(key, name, 0, value_type, value)


def _notify_windows() -> bool:
    if sys.platform != "win32":
        return False
    try:
        wininet = ctypes.WinDLL("Wininet.dll", use_last_error=True)
        notify = wininet.InternetSetOptionW
        notify.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPVOID, wintypes.DWORD]
        notify.restype = wintypes.BOOL
        changed = bool(notify(None, 39, None, 0))  # INTERNET_OPTION_SETTINGS_CHANGED
        refreshed = bool(notify(None, 37, None, 0))  # INTERNET_OPTION_REFRESH
        return changed and refreshed
    except (AttributeError, OSError):
        return False


def _save_encrypted(settings, payload: dict) -> None:
    encoded = base64.b64encode(_dpapi(json.dumps(payload).encode("utf-8"), True)).decode("ascii")
    settings.setValue(LEASE_KEY, encoded)
    settings.sync()
    if settings.status() != settings.Status.NoError:
        raise OSError("Could not securely save the proxy recovery record; any written record was kept.")
    if settings.value(LEASE_KEY, "", type=str) != encoded:
        raise OSError("Could not verify the saved encrypted proxy recovery record; no proxy takeover was attempted.")


def _clear_encrypted(settings, encoded: str) -> None:
    try:
        settings.remove(LEASE_KEY)
        settings.sync()
        if settings.status() != settings.Status.NoError or settings.value(LEASE_KEY, "", type=str):
            raise OSError("Could not verify removal of the encrypted proxy recovery record.")
    except Exception:
        # A failed sync may have persisted the removal, so put the same record
        # back before returning failure. Never discard recovery on uncertainty.
        settings.setValue(LEASE_KEY, encoded)
        try:
            settings.sync()
        except Exception:
            pass
        raise


def _validate_payload(payload: dict) -> dict:
    """Share acquisition/recovery validation, including legacy v1.0 records."""
    try:
        if not isinstance(payload, dict):
            raise ValueError
        if "version" in payload or "token" in payload:
            if set(payload) != {"version", "token", "previous", "applied"}:
                raise ValueError
            if type(payload["version"]) is not int or payload["version"] != 1:
                raise ValueError
            if not isinstance(payload["token"], str) or not re.fullmatch(r"[0-9a-f]{32}", payload["token"]):
                raise ValueError
        elif set(payload) != {"previous", "applied"}:
            raise ValueError
        for section in ("previous", "applied"):
            snapshot = payload[section]
            if not isinstance(snapshot, dict) or set(snapshot) != set(PROXY_KEYS):
                raise ValueError
            converted = {}
            for name, entry in snapshot.items():
                if entry is None and section == "previous":
                    converted[name] = None
                    continue
                if not isinstance(entry, (list, tuple)) or len(entry) != 2:
                    raise ValueError
                value, value_type = entry
                if type(value_type) is not int:
                    raise ValueError
                if name == "ProxyEnable":
                    if value_type != 4 or type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
                        raise ValueError
                elif value_type not in (1, 2) or not isinstance(value, str) or "\0" in value:
                    raise ValueError
                converted[name] = (value, value_type)
            payload[section] = converted
        return payload
    except Exception:
        raise ValueError("The saved proxy recovery record is invalid or cannot be decrypted.") from None


def _decode_record(encoded: str) -> dict:
    try:
        return _validate_payload(json.loads(_dpapi(base64.b64decode(encoded, validate=True), False)))
    except Exception:
        raise ValueError("The saved proxy recovery record is invalid or cannot be decrypted.") from None


def _settings_lock(settings):
    lock = getattr(settings, "locked", None)
    return lock() if lock is not None else nullcontext()


def recover_pending_system_proxy(settings, *, expected_token: str | None = None) -> tuple[bool, str]:
    """Recover an interrupted NetFusion takeover, preserving newer settings."""
    try:
        with _settings_lock(settings):
            return _recover_pending_system_proxy(settings, expected_token=expected_token)
    except Exception:
        return False, "Could not read or lock the encrypted proxy recovery record; it was kept."


def _recover_pending_system_proxy(settings, *, expected_token=None):
    settings.sync()
    if settings.status() != settings.Status.NoError:
        return False, "Could not synchronize the encrypted proxy recovery record; it was kept."
    encoded = settings.value(LEASE_KEY, "", type=str)
    if not encoded:
        return False, ""
    try:
        payload = _decode_record(encoded)
        if expected_token is not None and payload.get("token") != expected_token:
            return False, "The saved Windows proxy lease belongs to another session; it was left alone."
        previous = payload["previous"]
        applied = payload["applied"]
        import winreg
        changed = {}
        expected = {}
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_QUERY_VALUE | winreg.KEY_SET_VALUE
        ) as key:
            for name in PROXY_KEYS:
                current = _read_value(key, name)
                expected[name] = current
                if current == applied.get(name):
                    changed[name] = previous.get(name)
            for name, entry in list(changed.items()):
                current = _read_value(key, name)
                expected[name] = current
                if current != applied[name]:
                    changed.pop(name)
                    continue
                # ProxyEnable is shared. Recheck server ownership AFTER reading
                # the current enable value, immediately before mutating it.
                # Registry reads/writes are not CAS: an uncooperative writer can
                # still race the last check; do not promise atomic restoration.
                if name == "ProxyEnable":
                    server = _read_value(key, "ProxyServer")
                    if server not in (applied["ProxyServer"], previous["ProxyServer"]):
                        expected["ProxyServer"] = server
                        changed.pop(name)
                        continue
                if entry is None:
                    try:
                        winreg.DeleteValue(key, name)
                    except FileNotFoundError:
                        pass
                else:
                    value, value_type = entry
                    winreg.SetValueEx(key, name, 0, value_type, value)
                expected[name] = entry
            # Read back preserved values too, especially the shared enable/server
            # pair. A concurrent change or unreadable value leaves recovery pending;
            # never write an older snapshot over the other application's values.
            for name, entry in expected.items():
                if _read_value(key, name) != entry:
                    raise OSError("Could not verify restored or preserved Windows proxy values.")
        if not _notify_windows():
            return False, "Restored the owned Windows proxy values, but Windows could not refresh them; the encrypted recovery record was kept."
        _clear_encrypted(settings, encoded)
        if len(changed) == len(PROXY_KEYS):
            return True, "Recovered the previous Windows proxy settings after an interrupted Boost session."
        return True, "Restored NetFusion-owned proxy values; values changed by another app were left alone."
    except ValueError:
        return False, "The saved proxy recovery record is invalid or cannot be decrypted; it was kept."
    except Exception:
        return False, "Could not verify or restore the saved Windows proxy state; the encrypted recovery record was kept."


class SystemProxyLease:
    """Temporarily directs WinINet HTTP/HTTPS traffic to NetFusion's loopback proxy."""

    def __init__(self, settings, proxy_address=("127.0.0.1", 10801)):
        self.settings = settings
        try:
            host, port = proxy_address
            if not isinstance(host, str) or not ipaddress.ip_address(host).is_loopback:
                raise ValueError
            if type(port) is not int or not 1 <= port <= 65535:
                raise ValueError
        except (TypeError, ValueError):
            raise ValueError("The system proxy address must be a loopback IP and a valid TCP port.") from None
        self._proxy_server = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        self._managed = False
        self._token = None

    def acquire(self) -> str:
        """Return 'managed' or 'manual'; never take over another active proxy."""
        with _settings_lock(self.settings):
            check_guardian = getattr(self.settings, "ensure_guardian", None)
            if check_guardian is not None:
                check_guardian()
            return self._acquire()

    def _acquire(self) -> str:
        if sys.platform != "win32":
            raise OSError("System proxy takeover is supported only on Windows.")
        self.settings.sync()
        if self.settings.status() != self.settings.Status.NoError:
            raise OSError("Could not synchronize the proxy recovery record; no takeover was attempted.")
        if self._managed:
            payload = _decode_record(self.settings.value(LEASE_KEY, "", type=str))
            if payload.get("token") != self._token or _read_snapshot() != payload["applied"]:
                raise OSError("Windows proxy lease ownership changed; release it before starting another session.")
            return "managed"
        if self.settings.value(LEASE_KEY, "", type=str):
            raise OSError("A Windows proxy recovery record is pending; recover it before acquiring a new lease.")
        import winreg
        with winreg.OpenKey(
            winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_QUERY_VALUE
        ) as key:
            proxy_enable = _read_value(key, "ProxyEnable")
            proxy_server = _read_value(key, "ProxyServer")
            auto_config = _read_value(key, "AutoConfigURL")
            auto_detect = _read_value(key, "AutoDetect")

        active_manual = bool(proxy_enable and proxy_enable[0]) and bool(proxy_server and proxy_server[0])
        active_pac = bool(auto_config and auto_config[0])
        active_auto_detect = bool(auto_detect and auto_detect[0])
        if active_manual or active_pac or active_auto_detect:
            return "manual"

        previous = _read_snapshot()
        old_override = previous.get("ProxyOverride")
        override_text = old_override[0] if old_override and isinstance(old_override[0], str) else ""
        bypass = [token.strip() for token in override_text.split(";") if token.strip()]
        for local in ("localhost", "127.0.0.1", "::1"):
            if local not in bypass:
                bypass.append(local)
        desired = {
            "ProxyEnable": (1, winreg.REG_DWORD),
            "ProxyServer": (self._proxy_server, winreg.REG_SZ),
            "ProxyOverride": (";".join(bypass), winreg.REG_SZ),
        }
        self._token = getattr(self.settings, "lease_token", None) or uuid.uuid4().hex
        payload = {"version": 1, "token": self._token, "previous": previous, "applied": desired}
        try:
            _validate_payload(payload)
        except ValueError:
            raise OSError("Cannot safely serialize the Windows proxy recovery record; no takeover was attempted.") from None
        _save_encrypted(self.settings, payload)
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, REG_PATH, 0, winreg.KEY_QUERY_VALUE) as key:
            new_pac = _read_value(key, "AutoConfigURL")
            new_detect = _read_value(key, "AutoDetect")
        if _read_snapshot() != previous or (new_pac and new_pac[0]) or (new_detect and new_detect[0]):
            _clear_encrypted(self.settings, self.settings.value(LEASE_KEY, "", type=str))
            return "manual"
        try:
            for name, entry in desired.items():
                _set_values({name: entry})
            if _read_snapshot() != desired:
                raise OSError("Could not verify applied Windows proxy values.")
            if not _notify_windows():
                raise OSError("Windows could not refresh the applied proxy values.")
        except Exception:
            # A registry operation can mutate a value before reporting failure.
            # Recover from the durable desired snapshot, not a success counter.
            recovered, _message = recover_pending_system_proxy(self.settings, expected_token=self._token)
            if not recovered:
                raise OSError(
                    "Could not apply Windows proxy settings; rollback is incomplete "
                    "and the encrypted recovery record was kept."
                ) from None
            raise OSError(
                "Could not apply or verify Windows proxy values or refresh Windows; rollback was verified."
            ) from None
        self._managed = True
        return "managed"

    def release(self) -> tuple[bool, str]:
        self._managed = False
        if self._token is None:
            return False, ""
        return recover_pending_system_proxy(self.settings, expected_token=self._token)
