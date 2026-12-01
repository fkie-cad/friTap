"""Unit tests for friTap.android_discovery_probe (--discover-probe)."""

import builtins
import logging
import types

import pytest

from friTap import android_discovery_probe as dp
from friTap.android_discovery import DiscoveryUnavailableError

TARGET = "com.example.app"


class FakeProbeModule:
    def __init__(self, error=None):
        self.error = error
        self.calls = []
        self.launched = []

    def run_probe(self, device, target, duration, spawn=False, **kwargs):
        self.calls.append((device, target, duration, kwargs))
        if self.error:
            raise self.error
        return types.SimpleNamespace(descriptors={"a.b.IFoo"}, net_events=2)

    def launch_app(self, runner, package):
        self.launched.append((runner, package))


@pytest.fixture
def probe_module(monkeypatch):
    module = FakeProbeModule()
    monkeypatch.setattr(dp, "_import_probe", lambda: module)
    return module


def test_runs_probe_on_the_given_device(probe_module):
    sleep = object()
    result = dp.run_discovery_probe("DEVICE", TARGET, 7, serial="S", sleep=sleep)
    assert result.net_events == 2
    device, target, duration, kwargs = probe_module.calls[0]
    assert (device, target, duration) == ("DEVICE", TARGET, 7)
    assert kwargs["sleep"] is sleep and callable(kwargs["launch"])
    assert "before_attach" in kwargs


def test_launch_uses_the_adb_runner(probe_module, monkeypatch):
    engine = types.SimpleNamespace(make_adb_runner=lambda serial: f"runner:{serial}")
    monkeypatch.setattr(dp, "_import_discovery", lambda: engine)
    dp.run_discovery_probe("DEVICE", TARGET, 1, serial="S")
    probe_module.calls[0][3]["launch"]()
    assert probe_module.launched == [("runner:S", TARGET)]


def test_without_device_opens_one_for_the_serial(probe_module, monkeypatch):
    monkeypatch.setattr(dp, "frida_device_for", lambda serial: f"frida:{serial}")
    dp.run_discovery_probe(None, TARGET, 1, serial="emulator-5556")
    assert probe_module.calls[0][0] == "frida:emulator-5556"


def test_failure_warns_and_returns_none(monkeypatch, caplog):
    module = FakeProbeModule(error=RuntimeError("not running\x1b[31m"))
    monkeypatch.setattr(dp, "_import_probe", lambda: module)
    with caplog.at_level(logging.WARNING, logger="friTap.discovery_probe"):
        assert dp.run_discovery_probe("DEVICE", TARGET, 1) is None
    assert "continuing without it" in caplog.text and "\x1b" not in caplog.text


def test_missing_tlslibhunter_raises_unavailable(monkeypatch):
    real_import = builtins.__import__

    def fake_import(name, *args, **kwargs):
        if name.startswith("tlslibhunter"):
            raise ImportError(name)
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", fake_import)
    with pytest.raises(DiscoveryUnavailableError, match="discover-probe"):
        dp.run_discovery_probe("DEVICE", TARGET, 1)
    assert dp.thaw_if_frozen("S") is None
