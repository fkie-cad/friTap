"""Android multi-process capture from a discovery profile (--profile/--discover/--also-package).

Apps such as Gemini send their traffic through delegate apps (Google Search's
``:googleapp``/``:interactor``). Those processes respawn ~0.1 s after
``am force-stop``, so the order is fixed: gate their packages, turn spawn
gating on, *then* force-stop them, so the respawn arrives gated and is
instrumented from its first connection. Candidates still running afterwards
are attached late. Shared system processes mix many apps' traffic and are
only reported, never hooked -- unless --include-shared-delegates asks for them:
then the running ones are attached late (never gated, never force-stopped, as
they serve the whole device) and their keys go to ``<keylog>.shared`` only.
"""

from __future__ import annotations

import logging
import shlex
from typing import Callable, Iterable, Optional

from ..android import run_adb
from ..android_discovery import (
    ROLE_SHARED_SYSTEM,
    CaptureProfile,
    discover_profile,
    gap_lines,
    is_valid_android_package,
    load_profile,
    non_shared_packages,
    running_candidates,
    shared_only_packages,
)
from ..android_discovery_probe import run_discovery_probe
from ..text_safety import visible_controls

USAP_POOL_PROPERTY = "persist.device_config.runtime_native.usap_pool_enabled"
ADB_TIMEOUT = 15

logger = logging.getLogger("friTap.profile_capture")

Shell = Callable[[str], str]


def capture_continues_after_main_detach(profile_active: bool, capture_started: bool,
                                        child_pids: Iterable[int]) -> bool:
    """Whether the main target's detach leaves the capture running.

    Only with a profile, only once the capture started (a death during startup
    stays a startup failure), and only while an instrumented child/spawn lives.
    """
    return bool(profile_active and capture_started and set(child_pids))


def gate_packages(profile: Optional[CaptureProfile], also_packages: Iterable[str]) -> list:
    """The profile's gate packages (minus shared-system-only ones) plus --also-package ones, deduplicated."""
    packages = _profile_gate_packages(profile) if profile is not None else []
    return list(dict.fromkeys([*packages, *(pkg for pkg in also_packages if pkg)]))


def _profile_gate_packages(profile: CaptureProfile) -> list:
    """Gate packages of *profile* without packages only shared system processes use."""
    shared = shared_only_packages(profile)
    return [pkg for pkg in profile.gate_packages if pkg not in shared]


def packages_to_force_stop(profile: Optional[CaptureProfile], also_packages: Iterable[str],
                           target: str) -> list:
    """Non-shared packages other than the target: stopped so they respawn gated."""
    packages = non_shared_packages(profile) if profile is not None else []
    return [pkg for pkg in dict.fromkeys([*packages, *also_packages]) if pkg and pkg != target]


def parse_ps_names(text: str) -> dict:
    """``{pid: name}`` from ``ps -A -o PID,NAME`` output (header and junk lines skipped)."""
    running = {}
    for line in text.splitlines():
        fields = line.split(None, 1)
        if len(fields) == 2 and fields[0].isdigit():
            running[int(fields[0])] = fields[1].strip()
    return running


def still_running(candidates: Iterable, running: dict) -> list:
    """Candidates whose pid still runs under the same process name (no pid reuse)."""
    return [cand for cand in candidates if running.get(cand.pid) == cand.process]


def summary_lines(profile: Optional[CaptureProfile], packages: Iterable[str],
                  include_shared: bool = False) -> list:
    """Startup summary: gate packages, candidate roles, shared processes (reported only unless *include_shared*)."""
    shown = ", ".join(visible_controls(pkg) for pkg in packages)
    lines = [f"Profile capture: spawn-gating packages {shown or '(none)'}"]
    if profile is None:
        return lines
    for cand in profile.attributable_candidates():
        lines.append(_candidate_line(cand))
    shared_note = (" - attached late, keys to <keylog>.shared only" if include_shared
                   else " - reported only, not hooked")
    for cand in profile.shared_candidates():
        lines.append(_candidate_line(cand) + shared_note)
    return lines + gap_lines(profile)


def _candidate_line(cand) -> str:
    """``  <role> <process> (pid N)`` with the profile's (untrusted) strings escaped."""
    return f"  {visible_controls(cand.role):<12} {visible_controls(cand.process)} (pid {cand.pid})"


def make_adb_shell(serial: Optional[str]) -> Shell:
    """``cmd -> stdout`` over ``adb [-s serial] shell``; empty on failure."""
    base = ["adb", "-s", serial] if serial else ["adb"]

    def shell(cmd: str) -> str:
        try:
            result = run_adb([*base, "shell", cmd], capture_output=True, text=True,
                             timeout=ADB_TIMEOUT, check=False)
        except (OSError, ValueError) as exc:
            logger.warning("adb shell %r failed: %s", cmd, exc)
            return ""
        return result.stdout or ""

    return shell


def resolve_profile(device_config, target: str, serial: Optional[str],
                    device=None) -> Optional[CaptureProfile]:
    """The profile from --profile, or a fresh --discover run, else None.

    *device* (the open Frida device) runs the --discover-probe; None opens one for *serial*.
    """
    if device_config.profile_path:
        return load_profile(device_config.profile_path)
    if device_config.discover_seconds:
        return _discover(device_config, target, serial, device)
    return None


def _discover(device_config, target: str, serial: Optional[str], device) -> CaptureProfile:
    """--discover [--discover-baseline] [--discover-probe] for *target*."""
    duration = device_config.discover_seconds
    baseline = getattr(device_config, "discover_baseline", 0.0) or 0.0
    probe = None
    if getattr(device_config, "discover_probe", False):
        probe = run_discovery_probe(device, target, duration, serial=serial)
    logger.info("Discovering the processes that carry %s (%.0f s).", target, duration)
    return discover_profile(serial, target, duration, baseline=baseline, probe=probe,
                            on_phase=discovery_phase_cue(target, baseline, duration))


def discovery_phase_cue(target: str, baseline: float, duration: float) -> Callable[[str], None]:
    """``on_phase`` callback telling the CLI user when to keep the app idle and when to use it."""
    shown = visible_controls(target)

    def on_phase(phase: str) -> None:
        if phase == "baseline":
            logger.info("Keep %s idle for %g s (baseline: do not touch the app)...",
                        shown, baseline)
        elif phase == "interact":
            logger.info("Use %s now for %g s (send a prompt / reload) so its TLS "
                        "processes show up...", shown, duration)

    return on_phase


def stop_after_probe(device_config, spawn: bool, target: str, shell: Shell) -> None:
    """Force-stop *target* left running by --discover-probe, so friTap can spawn it fresh."""
    if not (spawn and device_config.discover_seconds
            and getattr(device_config, "discover_probe", False)):
        return
    if not is_valid_android_package(target):
        return
    logger.info("Force-stopping %s (started by the discovery probe) before spawning it", target)
    shell(f"am force-stop {shlex.quote(target)}")


def adb_serial_of(ssl_logger) -> Optional[str]:
    """The adb serial: ``-m <serial>``, else the Frida device id."""
    if isinstance(ssl_logger.mobile, str):
        return ssl_logger.mobile
    return getattr(getattr(ssl_logger, "device", None), "id", None)


class ProfileCaptureWorkflow:
    """Gate, force-stop and late-attach the processes of one profile capture."""

    def __init__(self, ssl_logger, profile: Optional[CaptureProfile],
                 also_packages: Iterable[str], shell: Shell, include_shared: bool = False):
        self._logger = ssl_logger
        self.profile = profile
        self.also_packages = list(also_packages)
        self._shell = shell
        # --include-shared-delegates: late-attach shared system processes (never gated/stopped).
        self.include_shared = include_shared

    @classmethod
    def for_logger(cls, ssl_logger) -> Optional["ProfileCaptureWorkflow"]:
        """The workflow when -m with --profile/--discover/--also-package asked for one, else None."""
        device_config = ssl_logger._config.device
        if not ssl_logger.mobile or not device_config.profile_capture_requested:
            return None
        serial = adb_serial_of(ssl_logger)
        profile = resolve_profile(device_config, ssl_logger.target_app, serial,
                                  getattr(ssl_logger, "device", None))
        shell = make_adb_shell(serial)
        stop_after_probe(device_config, bool(getattr(ssl_logger, "spawn", False)),
                         ssl_logger.target_app, shell)
        return cls(ssl_logger, profile, device_config.also_packages, shell,
                   include_shared=bool(getattr(device_config, "include_shared_delegates", False)))

    @property
    def target(self) -> str:
        return self._logger.target_app

    def prepare(self, enable_gating: Callable[[], None]) -> None:
        """Gate the packages, enable spawn gating, and only then force-stop the delegates."""
        packages = gate_packages(self.profile, self.also_packages)
        for line in summary_lines(self.profile, packages, self.include_shared):
            logger.info(line)
        self._logger.add_spawn_packages(*packages)
        if self.profile is not None:
            self._logger.set_process_roles(self._process_roles())
        self._logger.keep_capture_while_children_alive()
        enable_gating()
        self._warn_if_usap_pool_enabled()
        self._force_stop(packages_to_force_stop(self.profile, self.also_packages, self.target))

    def _process_roles(self) -> dict:
        """``process -> role``; with --include-shared-delegates shared processes are tagged ``shared_system`` too."""
        roles = self.profile.role_by_process()
        if self.include_shared:
            roles.update({cand.process: ROLE_SHARED_SYSTEM
                          for cand in self.profile.shared_candidates()
                          if cand.process not in roles})
        return roles

    def _warn_if_usap_pool_enabled(self) -> None:
        if self._shell(f"getprop {USAP_POOL_PROPERTY}").strip().lower() != "true":
            return
        logger.warning(
            "The USAP pool is enabled: pre-forked app processes may escape spawn gating. "
            "Disable it with: adb shell su -c 'setprop %s false' (then restart the device)",
            USAP_POOL_PROPERTY)

    def _force_stop(self, packages: Iterable[str]) -> None:
        for package in packages:
            if not is_valid_android_package(package):
                logger.warning("Not force-stopping %s: not a valid Android package name",
                               visible_controls(package))
                continue
            logger.info("Force-stopping %s so it respawns under spawn gating", package)
            self._shell(f"am force-stop {shlex.quote(package)}")

    def attach_survivors(self) -> None:
        """Attach late to profile candidates still running after the force-stop."""
        if self.profile is None:
            return
        running = parse_ps_names(self._shell("ps -A -o PID,NAME"))
        survivors = still_running(running_candidates(self.profile), running)
        already = self._logger.tracked_child_pids()
        for cand in survivors:
            if cand.pid not in already:
                self._logger.instrument_running(cand.pid, cand.process, cand.role)
        if self.include_shared:
            self._attach_shared_delegates(running, already | {c.pid for c in survivors})

    def _attach_shared_delegates(self, running: dict, already: set) -> None:
        """Attach late to running shared system candidates, tagged ``shared_system`` (no gating, no force-stop)."""
        shared = [cand for cand in still_running(self.profile.shared_candidates(), running)
                  if cand.pid not in already]
        if not shared:
            return
        logger.warning("--include-shared-delegates: %d shared system process(es) serve many "
                       "apps; their keys go to %s and are NOT attributable to %s",
                       len(shared), self._shared_keylog_description(),
                       visible_controls(self.target))
        for cand in shared:
            self._logger.instrument_running(cand.pid, cand.process, ROLE_SHARED_SYSTEM)

    def _shared_keylog_description(self) -> str:
        """``<keylog>.shared`` for the -k path, else a note that they are not written."""
        keylog = getattr(getattr(getattr(self._logger, "_config", None), "output", None),
                         "keylog", None)
        if not keylog:
            return "no file (no -k given)"
        from ..output.keylog_paths import shared_delegate_keylog_path
        return shared_delegate_keylog_path(keylog)
