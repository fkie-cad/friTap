"""Android process discovery service (``discover_processes``), wrapping :mod:`friTap.android_discovery`.

tlsLibHunter samples the device (it runs ``su`` commands over adb) to find the processes that carry an
app's TLS traffic: the app, its ``:process`` siblings, delegate apps, SDK sandboxes and shared system
processes. It is gated like a live capture. Process/package names and evidence come from the device,
so they are returned escaped and capped under ``untrusted``; the saved profile feeds
``start_capture(profile=...)``.

A run can take minutes (probe + baseline + sampling), so it reports progress (seconds waited of the
planned total) through ``ctx.report_progress`` and stops cooperatively when ``ctx.cancelled``: every
wait between samples goes through :class:`DiscoveryClock`, which wakes on cancellation.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

from friTap import android_discovery
from friTap.agent_api.capture.manager import check_capture_allowed
from friTap.agent_api.capture.runner import LOCAL_DEVICE, USB_DEVICE
from friTap.agent_api.context import CallCancelled, ToolContext
from friTap.agent_api.envelope import ok
from friTap.agent_api.errors import ToolError
from friTap.agent_api.paths import resolve_under_root
from friTap.analysis._digest_shapes import safe_untrusted
from friTap.exit_codes import EXIT_RUNTIME_ERROR

PROCESS_DISCOVERY_SCHEMA = "fritap.process_discovery/1"
MIN_DISCOVERY_S = 1
MAX_DISCOVERY_S = 120
DEFAULT_DISCOVERY_S = 15
MAX_BASELINE_S = 60
MAX_GAPS = 20
PROFILE_SUFFIX = ".json"
KNOWN_ROLES = (android_discovery.ROLE_TARGET, android_discovery.ROLE_SIBLING,
               android_discovery.ROLE_DELEGATE, android_discovery.ROLE_SDK_SANDBOX,
               android_discovery.ROLE_SHARED_SYSTEM)
UNKNOWN_ROLE = "unknown"
MAX_CANDIDATES = 200
MAX_EVIDENCE_ITEMS = 10
_MAX_NAME_CHARS = 120
_MAX_EVIDENCE_CHARS = 80
PROGRESS_STEP_S = 1.0
# adb serials: emulator-5556, 192.168.1.5:5555, R58M123ABC; never an option-like "-x".
_ADB_SERIAL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]*$")


def discover_processes(params: dict[str, Any], ctx: ToolContext) -> dict[str, Any]:
    """Run tlsLibHunter discovery for ``params['package']`` and report the candidates."""
    package = _require_package(params["package"])
    check_capture_allowed(package, ctx)
    serial = adb_serial(params.get("device"))
    duration = params.get("duration_s", DEFAULT_DISCOVERY_S)
    profile_path = _profile_output_path(params.get("write_profile"), ctx)
    baseline = params.get("baseline", 0) or 0
    clock = DiscoveryClock(ctx, planned_seconds(duration, baseline, bool(params.get("probe"))))
    probe = _run_probe(serial, package, duration, clock) if params.get("probe") else None
    document = _run_discovery(serial, package, duration, clock, baseline=baseline, probe=probe)
    clock.finish()
    doc = discovery_result(document, serial, package, duration)
    if profile_path is not None:
        write_profile_document(document, profile_path)
        doc["profile"] = str(profile_path)
    return ok(PROCESS_DISCOVERY_SCHEMA, doc)


def planned_seconds(duration: float, baseline: float, probe: bool) -> float:
    """The planned wall time of a run: probe (``duration``) + idle baseline + sampling."""
    return float(duration) * (2 if probe else 1) + float(baseline)


class DiscoveryClock:
    """Cooperative ``sleep``/``on_phase`` hooks for the discovery engine and probe.

    ``sleep`` waits in steps of at most :data:`PROGRESS_STEP_S`, reporting the seconds waited so far
    (capped at ``total``) after each step, and raises :class:`CallCancelled` once ``ctx.cancelled``.
    """

    def __init__(self, ctx: ToolContext, total: float) -> None:
        self._ctx = ctx
        self._total = total
        self._elapsed = 0.0
        self._phase = "start"

    def on_phase(self, phase: str) -> None:
        """Engine phase callback (``baseline`` / ``interact``): a cancellation checkpoint."""
        self.enter(str(phase))

    def enter(self, phase: str) -> None:
        """Start ``phase``: stop if cancelled, otherwise report progress."""
        self._phase = phase
        self._ctx.call.raise_if_cancelled()
        self._report()

    def sleep(self, seconds: float) -> None:
        """Wait ``seconds`` like ``time.sleep``, waking early (and raising) on cancellation."""
        remaining = max(float(seconds), 0.0)
        while remaining > 0:
            step = min(remaining, PROGRESS_STEP_S)
            if self._ctx.call.wait(step):
                raise CallCancelled()
            remaining -= step
            self._elapsed += step
            self._report()
        self._ctx.call.raise_if_cancelled()

    def finish(self) -> None:
        """Last checkpoint: stop if cancelled, otherwise report the run as complete."""
        self._ctx.call.raise_if_cancelled()
        self._elapsed = self._total
        self._phase = "done"
        self._report()

    def _report(self) -> None:
        done = min(self._elapsed, self._total)
        self._ctx.report_progress(done, self._total,
                                  f"{self._phase}: {done:.0f}/{self._total:.0f} s")


def _require_package(package: str) -> str:
    if not android_discovery.is_valid_android_package(package):
        raise ToolError("package must be an Android package name", "bad_param", param="package",
                        hint="e.g. com.example.app (see list_apps identifiers)")
    return package


def adb_serial(device: Optional[str]) -> Optional[str]:
    """The adb serial for ``device``: ``None``/``usb`` = adb's default device; ``local`` is refused."""
    if not device or device == USB_DEVICE:
        return None
    if device == LOCAL_DEVICE:
        raise ToolError("process discovery needs an Android device", "bad_param", param="device",
                        hint="pass the adb serial (list_devices) or 'usb'")
    if not _ADB_SERIAL_RE.fullmatch(device):
        raise ToolError("device is not an adb serial", "bad_param", param="device",
                        hint="e.g. emulator-5556 or 192.168.1.5:5555")
    return device


def _profile_output_path(path: Optional[str], ctx: ToolContext) -> Optional[Path]:
    if path is None:
        return None
    try:
        return resolve_under_root(path, ctx.root, suffix=PROFILE_SUFFIX, must_exist=False)
    except ToolError as error:
        raise ToolError(f"write_profile: {error.error}", error.error_type, hint=error.hint,
                        param="write_profile") from error


def _run_probe(serial: Optional[str], package: str, duration: int, clock: DiscoveryClock):
    """tlsLibHunter's binder probe (None if it failed: discovery goes on without it).

    The probe swallows its own errors, a cancellation included, so the clock is checked after it.
    """
    from friTap.android_discovery_probe import run_discovery_probe
    clock.enter("probe")
    try:
        result = run_discovery_probe(None, package, duration, serial=serial, sleep=clock.sleep)
    except android_discovery.DiscoveryUnavailableError as exc:
        raise _missing_dependency(exc) from exc
    clock.enter("sampling")
    return result


def _missing_dependency(exc: Exception) -> ToolError:
    return ToolError(str(exc), "missing_dependency", exit_code=EXIT_RUNTIME_ERROR,
                     hint="install tlsLibHunter with process discovery, or pass a saved "
                          "profile to start_capture(profile=...)")


def _run_discovery(serial: Optional[str], package: str, duration: int, clock: DiscoveryClock, *,
                   baseline: float = 0, probe: object = None) -> dict:
    clock.enter("sampling")
    try:
        return android_discovery.discover_profile_document(
            serial, package, duration, baseline=baseline, probe=probe,
            on_phase=clock.on_phase, sleep=clock.sleep)
    except CallCancelled:
        raise
    except android_discovery.DiscoveryFailedError as exc:
        if isinstance(exc.__cause__, CallCancelled):  # the engine wraps every error it sees
            raise exc.__cause__ from None
        raise _discovery_failed(exc) from exc
    except android_discovery.DiscoveryUnavailableError as exc:
        raise _missing_dependency(exc) from exc
    except (OSError, ValueError) as exc:
        raise _discovery_failed(exc) from exc


def _discovery_failed(exc: Exception) -> ToolError:
    return ToolError(f"process discovery failed: {android_discovery.untrusted_excerpt(exc)}",
                     "discovery_failed", exit_code=EXIT_RUNTIME_ERROR,
                     hint="check adb connectivity and root (su) on the device")


def discovery_result(document: dict, serial: Optional[str], package: str,
                     duration: int) -> dict[str, Any]:
    """The tool result for a validated profile document (device strings under ``untrusted``)."""
    raw = list(document.get("candidates") or ())
    candidates = [candidate_row(cand) for cand in raw[:MAX_CANDIDATES]]
    return {"device": serial, "package": package, "duration_s": duration,
            "total": len(raw), "candidates": candidates, "gaps": gap_rows(document),
            "untrusted": {"gate_packages": [_name(pkg) for pkg in
                                            document.get("gate_packages") or ()]}}


def gap_rows(document: dict) -> list[dict[str, Any]]:
    """``Profile.gaps`` as ``{code, untrusted: {detail}}`` (codes validated by profile_from_dict)."""
    gaps = android_discovery.profile_from_dict(document).gaps
    return [{"code": gap["code"], "untrusted": {"detail": _name(gap["detail"])}}
            for gap in gaps[:MAX_GAPS]]


def candidate_row(cand: dict) -> dict[str, Any]:
    """One candidate: trusted shape (pid, role, attributable) + escaped device strings."""
    role = cand.get("role") if cand.get("role") in KNOWN_ROLES else UNKNOWN_ROLE
    row: dict[str, Any] = {
        "pid": int(cand["pid"]), "role": role,
        "attributable": role != android_discovery.ROLE_SHARED_SYSTEM,
        "untrusted": {"process": _name(cand.get("process")), "package": _name(cand.get("package")),
                      "evidence": _evidence(cand.get("evidence"))}}
    if isinstance(cand.get("confirmed"), bool):
        row["confirmed"] = cand["confirmed"]
    return row


def _name(value: object) -> str:
    return safe_untrusted(value, limit=_MAX_NAME_CHARS)


def _evidence(items: object) -> list[str]:
    if not isinstance(items, (list, tuple)):
        return []
    return [safe_untrusted(item, limit=_MAX_EVIDENCE_CHARS) for item in items[:MAX_EVIDENCE_ITEMS]]


def write_profile_document(document: dict, path: Path) -> None:
    """Save the discovered profile as a ``--profile`` JSON file (parent dirs created)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(document, indent=2, sort_keys=True), encoding="utf-8")


__all__ = ["discover_processes", "discovery_result", "candidate_row", "adb_serial",
           "write_profile_document", "PROCESS_DISCOVERY_SCHEMA", "MIN_DISCOVERY_S",
           "MAX_DISCOVERY_S", "DEFAULT_DISCOVERY_S", "MAX_BASELINE_S", "gap_rows",
           "DiscoveryClock", "planned_seconds", "PROGRESS_STEP_S"]
