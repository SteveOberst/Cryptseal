"""Protect desktop application data with platform-native user verification."""

from __future__ import annotations

import ctypes as _ctypes
from threading import RLock
from types import TracebackType
from typing import Self
from weakref import finalize

from . import _abi_values as _values
from ._model import (
    Availability, Backend, Capabilities, Capability, KeyPolicy,
    Preflight, SigningAlgorithm, Status,
)
from ._native import Buffer as _Buffer, Report as _Report, library as _library


class CryptsealError(RuntimeError):
    """A native Cryptseal operation failed."""

    def __init__(self, status: Status | int, message: str, native_detail: int = 0):
        super().__init__(message)
        self.status = status
        self.native_detail = native_detail


def _status(value: int) -> Status | int:
    return Status._value2member_map_.get(value, value)


def _checked(result: int) -> None:
    if result:
        message = _library().cs_status_message(result).decode("ascii")
        raise CryptsealError(_status(result), message, _library().cs_last_native_detail())


def _report(report: _Report) -> Capabilities:
    return Capabilities(Backend(report.backend), Availability(report.availability), Status(report.reason),
                        Capability(report.enforced), Capability(report.reported), Capability(report.unavailable),
                        report.native_detail)


def _fido_devices() -> list[str]:
    """Lists FIDO2 authenticator transport paths without authentication UI."""
    lib = _library()
    result = _Buffer()
    try:
        status = lib.cs_fido_devices(_ctypes.byref(result))
        if status == _values.CS_UNSUPPORTED:
            return []
        _checked(status)
        if result.size > _values.CS_MAX_DEVICE_LIST or (result.size and not result.data):
            _fail(Status.PLATFORM_ERROR)
        data = _ctypes.string_at(result.data, result.size) if result.size else b""
        if data and (not data.endswith(b"\0") or b"\0\0" in data or data.startswith(b"\0")):
            _fail(Status.PLATFORM_ERROR)
        paths = data[:-1].split(b"\0") if data else []
        devices = []
        for raw_path in paths:
            if not raw_path:
                continue
            path = raw_path.decode("utf-8")
            if len(raw_path) > _values.CS_MAX_DEVICE_PATH:
                _fail(Status.PLATFORM_ERROR)
            devices.append(path)
        return devices
    finally:
        lib.cs_buffer_free(_ctypes.byref(result))


def _policy(policy: KeyPolicy) -> int:
    if not isinstance(policy, KeyPolicy):
        raise TypeError("policy must be a KeyPolicy")
    value = int(policy.required)
    if not 0 <= value <= 0xFFFFFFFF:
        raise ValueError("required must fit in an unsigned 32-bit mask")
    if value & ~sum(int(member) for member in Capability):
        _fail(Status.INVALID_ARGUMENT)
    return value


def _bytes(value: bytes) -> bytes:
    if not isinstance(value, bytes):
        raise TypeError("Cryptseal inputs must be bytes")
    return value


def _provider_path(provider: KeyProvider) -> bytes:
    from ._api import KeyProvider
    if not isinstance(provider, KeyProvider):
        raise TypeError("provider must be a KeyProvider")
    return provider._path.encode("utf-8")


def _fail(status: Status) -> None:
    raise CryptsealError(status, status.name.replace('_', ' ').lower(), 0)


class _KeyHandle:
    _probe_operation = "cs_probe_for_policy"
    _create_operation = "cs_key_create_named"
    _open_operation = "cs_key_open"
    _delete_reference_operation = "cs_key_delete_reference"


    _close_operation = "cs_key_close"
    _report_operation = "cs_key_capabilities"
    _reference_operation = "cs_key_reference"
    _delete_operation = "cs_key_delete"

    @classmethod
    def _from_handle(cls, handle: _ctypes.c_void_p) -> Self:
        try:
            key = cls.__new__(cls)
            key._lock = RLock()
            key._handle = handle
            key._finalizer = finalize(key, getattr(_library(), cls._close_operation), handle)
            return key
        except BaseException:
            getattr(_library(), cls._close_operation)(handle)
            raise

    def _ensure_open(self) -> None:
        if not self._finalizer.alive:
            raise ValueError("Cryptseal key is closed")

    def __enter__(self) -> Self:
        with self._lock:
            self._ensure_open()
            return self

    def __exit__(self, *_: type[BaseException] | BaseException | TracebackType | None) -> None:
        self.close()


    def _output(self, operation: str, *args: bytes | int) -> bytes:
        with self._lock:
            self._ensure_open()
            result = _Buffer()
            lib = _library()
            try:
                function = getattr(lib, operation)
                _checked(function(self._handle, *args, _ctypes.byref(result)))
                return _ctypes.string_at(result.data, result.size) if result.size else b""
            finally:
                lib.cs_buffer_free(_ctypes.byref(result))


def _authentication(authentication: Authentication) -> bytes:
    from ._api import Authentication
    if not isinstance(authentication, Authentication):
        raise TypeError("authentication must be Authentication")
    return authentication._pin
