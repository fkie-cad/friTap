"""Unit tests for the frida pin-shape guard in dev/check_compat.py."""

import ast
import importlib.util
import os
import sys

import pytest
from packaging.requirements import Requirement

_REPO_ROOT = os.path.normpath(os.path.join(os.path.dirname(__file__), "..", ".."))
_SCRIPT = os.path.join(_REPO_ROOT, "dev", "check_compat.py")
_REQUIREMENT_FILES = ("requirements.txt", "requirements-minimal.txt")
# frida 17.16.4 and 17.17.0 import typing.NotRequired unconditionally (3.11+
# only) while declaring Requires-Python >=3.7; 17.18.0 restored the fallback.
_BROKEN_ON_PY310 = ("17.16.4", "17.17.0")
_GOOD_ON_PY310 = ("17.0.0", "17.15.5", "17.16.3", "17.18.0", "17.28.1")


def _load_module():
    spec = importlib.util.spec_from_file_location("check_compat", _SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


cc = _load_module()


def test_dev_extra_declares_pyyaml():
    with open(os.path.join(_REPO_ROOT, "setup.py"), encoding="utf-8") as fh:
        tree = ast.parse(fh.read())
    extras = next(
        ast.literal_eval(node.value)
        for node in ast.walk(tree)
        if isinstance(node, ast.keyword) and node.arg == "extras_require"
    )
    assert any(Requirement(req).name.lower() == "pyyaml" for req in extras["dev"])


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("frida>=17.0.0,<18.0.0", (17, 18)),
        ("frida>=17.0.0,!=17.16.4,<18.0.0", (17, 18)),
        ("frida>=17.0.0,!=17.16.4,!=17.17.0,<18.0.0", (17, 18)),
        ("frida>=17.0.0, != 17.17.* ,<18.0.0", (17, 18)),
        (
            'frida>=17.0.0,!=17.16.4,!=17.17.0,<18.0.0; python_version < "3.11"\n'
            'frida>=17.0.0,<18.0.0; python_version >= "3.11"',
            (17, 18),
        ),
    ],
)
def test_pin_shape_accepts_strict_cap_with_optional_exclusions(text, expected):
    assert cc._frida_bounds_from_requirements(text) == expected


@pytest.mark.parametrize(
    "text",
    [
        "frida>=17.0.0",
        "frida>=17.0.0,!=17.16.4",
        "frida>=17.0.0,<18.0.0,!=17.16.4",
        "frida>=17.0.0,!=bogus,<18.0.0",
    ],
)
def test_pin_shape_rejects_uncapped_or_malformed_pins(text):
    with pytest.raises(SystemExit):
        cc._frida_bounds_from_requirements(text)


def test_pin_shape_rejects_cap_above_next_major_even_with_exclusions():
    with pytest.raises(SystemExit):
        cc._frida_bounds_from_requirements("frida>=17.0.0,!=17.16.4,<19.0.0")


def _frida_requirement_for(path, python_version):
    env = {"python_version": python_version}
    with open(path, encoding="utf-8") as fh:
        for line in fh.read().splitlines():
            req = Requirement(line)
            if req.name == "frida" and (req.marker is None or req.marker.evaluate(env)):
                return req
    raise AssertionError(f"no frida requirement for Python {python_version} in {path}")


@pytest.mark.parametrize("name", _REQUIREMENT_FILES)
def test_py310_frida_pin_excludes_only_the_notrequired_releases(name):
    spec = _frida_requirement_for(os.path.join(_REPO_ROOT, name), "3.10").specifier
    assert not any(spec.contains(v) for v in _BROKEN_ON_PY310)
    assert all(spec.contains(v) for v in _GOOD_ON_PY310)
    assert not spec.contains("18.0.0")


@pytest.mark.parametrize("name", _REQUIREMENT_FILES)
def test_py311_frida_pin_is_plain_strict_cap(name):
    spec = _frida_requirement_for(os.path.join(_REPO_ROOT, name), "3.11").specifier
    assert all(spec.contains(v) for v in _BROKEN_ON_PY310 + _GOOD_ON_PY310)
    assert not spec.contains("18.0.0")
