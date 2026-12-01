"""Attach by Android package name resolves the pid via enumerate_applications.

``fritap -m com.foo.bar`` failed with ProcessNotFoundError on a Pixel 7:
frida names Android app processes by their display label, so
``device.attach("com.foo.bar")`` cannot match by name. The backend now looks
the package up among the installed applications and attaches to its pid,
falling back to the unchanged name-based attach otherwise.
"""

from __future__ import annotations

import logging
import types

import frida
import pytest

from friTap.backends import BackendProcessNotFoundError
from friTap.backends.frida_backend import FridaBackend
from tests.unit._log_helpers import attach_log_capture


def _app(identifier, name, pid):
    return types.SimpleNamespace(identifier=identifier, name=name, pid=pid)


class _FakeDevice:
    """Records attach targets; resolves only pids and the configured names."""

    def __init__(self, apps=(), dtype="usb", enum_error=None, attachable_names=()):
        self.type = dtype
        self._apps = list(apps)
        self._enum_error = enum_error
        self._names = set(attachable_names)
        self.attached = []
        self.enum_calls = 0

    def enumerate_applications(self, **kwargs):
        self.enum_calls += 1
        if self._enum_error is not None:
            raise self._enum_error
        wanted = set(kwargs.get("identifiers") or ())
        return [a for a in self._apps if not wanted or a.identifier in wanted]

    def attach(self, target):
        self.attached.append(target)
        if isinstance(target, int) or target in self._names:
            return f"session:{target}"
        raise frida.ProcessNotFoundError(f"unable to find process with name '{target}'")


def _backend():
    backend = FridaBackend.__new__(FridaBackend)  # skip the frida version check
    backend._logger = logging.getLogger("friTap.backend.frida")
    return backend


@pytest.fixture
def frida_log():
    logger, capture = attach_log_capture("friTap.backend.frida")
    old_level = logger.level
    logger.setLevel(logging.DEBUG)
    yield capture
    logger.setLevel(old_level)
    logger.removeHandler(capture)


def test_running_package_attaches_to_its_pid(frida_log):
    device = _FakeDevice([_app("com.foo.bar", "Foo Bar", 4242)])

    session = _backend().attach(device, "com.foo.bar")

    assert session == "session:4242"
    assert device.attached == [4242]
    assert "resolved package com.foo.bar to pid 4242 (label 'Foo Bar')" in frida_log.text


def test_installed_but_not_running_package_says_so():
    device = _FakeDevice([_app("com.foo.bar", "Foo Bar", 0)])

    with pytest.raises(BackendProcessNotFoundError) as info:
        _backend().attach(device, "com.foo.bar")

    assert device.attached == ["com.foo.bar"]  # the name-based attach was still tried
    assert "installed but not running" in str(info.value)
    assert "-s" in str(info.value)


def test_label_or_process_name_still_attaches_by_name():
    device = _FakeDevice([_app("com.foo.bar", "Foo Bar", 4242)], attachable_names={"Foo Bar"})

    assert _backend().attach(device, "Foo Bar") == "session:Foo Bar"
    assert device.attached == ["Foo Bar"]


def test_unknown_name_keeps_the_original_error():
    device = _FakeDevice([])

    with pytest.raises(BackendProcessNotFoundError) as info:
        _backend().attach(device, "nosuchthing")

    assert "installed but not running" not in str(info.value)


def test_enumerate_applications_error_falls_back_to_name():
    device = _FakeDevice(enum_error=frida.TransportError("closed"), attachable_names={"com.foo.bar"})

    assert _backend().attach(device, "com.foo.bar") == "session:com.foo.bar"
    assert device.attached == ["com.foo.bar"]


def test_local_device_skips_the_application_lookup():
    device = _FakeDevice([_app("firefox", "Firefox", 77)], dtype="local", attachable_names={"firefox"})

    assert _backend().attach(device, "firefox") == "session:firefox"
    assert device.enum_calls == 0


def test_pid_attach_is_unchanged():
    device = _FakeDevice([_app("com.foo.bar", "Foo Bar", 4242)])

    assert _backend().attach(device, "1234") == "session:1234"
    assert device.attached == [1234] and device.enum_calls == 0
