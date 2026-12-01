#!/usr/bin/env python3

"""Unit tests for friTap.backends.frida_features and the old-frida notice."""

from __future__ import annotations

import logging

import pytest

from friTap.backends import frida_features
from friTap.backends.frida_backend import FridaBackend
from friTap.backends.frida_features import (
    FridaFeatures,
    features_from_version,
    local_features,
    parse_frida_version,
)

# (flag, last version without it, first version with it)
FLAG_THRESHOLDS = [
    ("session_pid", "17.15.9", "17.16.0"),
    ("leading_wildcard_patterns", "17.15.0", "17.16.0"),
    ("server_large_messages", "17.24.3", "17.25.0"),
    ("hooks_live_on_attach", "17.27.5", "17.28.0"),
    ("observer_replay_safe", "17.27.9", "17.28.0"),
]
ALL_FLAGS = [flag for flag, _, _ in FLAG_THRESHOLDS]


@pytest.mark.parametrize("text, expected", [
    ("17.28.1", (17, 28, 1)),
    ("17.15.0", (17, 15, 0)),
    ("17.28.1-dev", (17, 28, 1)),
    ("17.28.1.dev3", (17, 28, 1)),
    (" 18.0.0 ", (18, 0, 0)),
])
def test_parse_valid_versions(text, expected):
    assert parse_frida_version(text) == expected


@pytest.mark.parametrize("text", [None, 17, "", "garbage", "17", "17.28", "v17.28.1", "x.y.z"])
def test_parse_garbage_is_unknown(text):
    assert parse_frida_version(text) is None


@pytest.mark.parametrize("flag, below, at", FLAG_THRESHOLDS)
def test_flag_threshold(flag, below, at):
    assert getattr(features_from_version(below), flag) is False
    assert getattr(features_from_version(at), flag) is True


@pytest.mark.parametrize("text", [None, "garbage", "17.28"])
def test_unknown_version_disables_every_flag(text):
    features = features_from_version(text)
    assert features.version is None
    assert not any(getattr(features, flag) for flag in ALL_FLAGS)


def test_newer_major_enables_every_flag():
    features = features_from_version("18.0.0-dev")
    assert all(getattr(features, flag) for flag in ALL_FLAGS)


def test_features_are_immutable():
    features = features_from_version("17.28.0")
    with pytest.raises(AttributeError):
        features.session_pid = False  # type: ignore[misc]


def test_local_features_uses_installed_frida(monkeypatch):
    local_features.cache_clear()
    monkeypatch.setattr(frida_features.frida, "__version__", "17.25.0", raising=False)
    try:
        features = local_features()
        assert features.version == (17, 25, 0)
        assert features.server_large_messages and not features.hooks_live_on_attach
        assert local_features() is features  # cached
    finally:
        local_features.cache_clear()


class _ListHandler(logging.Handler):
    def __init__(self) -> None:
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


@pytest.fixture
def backend_log(monkeypatch):
    """Records of the backend logger (caplog misses them: propagation is off)."""
    logger = logging.getLogger("friTap.backend.frida")
    handler = _ListHandler()
    logger.addHandler(handler)
    monkeypatch.setattr(logger, "level", logging.DEBUG)
    # Assigning .level skips setLevel's cache reset: an isEnabledFor(INFO)
    # cached False by an earlier test would hide the notice.
    logging.getLogger().manager._clear_cache()
    monkeypatch.setattr(FridaBackend, "_old_frida_notice_shown", False)
    try:
        yield handler.records
    finally:
        logger.removeHandler(handler)
        logging.getLogger().manager._clear_cache()


def _notices(records):
    return [r for r in records if "makes hooks live as soon as" in r.getMessage()]


def _backend():
    backend = FridaBackend.__new__(FridaBackend)
    backend._logger = logging.getLogger("friTap.backend.frida")
    return backend


def test_notice_emitted_once_below_17_28(backend_log):
    backend = _backend()
    backend._notice_old_frida_minor(features_from_version("17.27.5"))
    backend._notice_old_frida_minor(features_from_version("17.27.5"))
    notices = _notices(backend_log)
    assert len(notices) == 1
    assert notices[0].levelno == logging.INFO
    assert "frida 17.27.5 detected" in notices[0].getMessage()


@pytest.mark.parametrize("version", ["17.28.0", "17.28.1-dev", "18.0.0", "garbage"])
def test_no_notice_at_or_above_17_28_or_unknown(backend_log, version):
    _backend()._notice_old_frida_minor(features_from_version(version))
    assert _notices(backend_log) == []


def test_constructor_emits_notice_for_old_local_frida(backend_log, monkeypatch):
    monkeypatch.setattr(
        "friTap.backends.frida_backend.local_features",
        lambda: FridaFeatures.from_version((17, 15, 0)),
    )
    FridaBackend()
    assert len(_notices(backend_log)) == 1
