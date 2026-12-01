"""``--discover-probe``: tlsLibHunter's binder probe ahead of process discovery.

``dumpsys`` misses many hand-offs to delegate apps. The probe attaches a small
Frida agent to the running target (launching it if needed) and records the
binder interfaces it calls; discovery then adds the packages behind them.
tlsLibHunter is imported lazily, like :mod:`friTap.android_discovery`. A failing
probe never aborts the capture: it is logged and discovery runs without it.
"""

from __future__ import annotations

import logging
from typing import Callable, Optional

from .android_discovery import (
    DiscoveryUnavailableError,
    _import_discovery,
    untrusted_excerpt,
)

logger = logging.getLogger("friTap.discovery_probe")


def _import_probe():
    """tlsLibHunter's probe module, or DiscoveryUnavailableError."""
    try:
        from tlslibhunter.discovery import probe
    except ImportError as exc:
        raise DiscoveryUnavailableError(
            "--discover-probe needs tlsLibHunter>=0.4.2 (tlslibhunter.discovery.probe); run: "
            "pip install -U 'tlsLibHunter>=0.4.2'") from exc
    return probe


def run_discovery_probe(device, target_package: str, duration: float, *,
                        serial: Optional[str] = None, sleep: Optional[Callable] = None):
    """The probe's ``ProbeResult`` for *target_package*, or None (with a warning) if it fails.

    *device* is a Frida device (friTap's ``ssl_logger.device``); None opens one for *serial*.
    Raises DiscoveryUnavailableError only when tlsLibHunter's probe is not installed.
    """
    probe_mod = _import_probe()
    logger.info("Probing %s for %g s (binder hand-offs); use the app now...",
                target_package, duration)
    try:
        result = probe_mod.run_probe(device or frida_device_for(serial), target_package, duration,
                                     **_probe_options(probe_mod, target_package, serial, sleep))
    except Exception as exc:  # noqa: BLE001 - the probe is optional; discovery goes on without it
        logger.warning("Discovery probe failed, continuing without it: %s: %s",
                       type(exc).__name__, untrusted_excerpt(exc))
        return None
    logger.info("Probe: %d binder interface(s), %d TLS socket event(s)",
                len(result.descriptors), result.net_events)
    return result


def _probe_options(probe_mod, target_package: str, serial: Optional[str],
                   sleep: Optional[Callable]) -> dict:
    """``run_probe`` keywords: launch over adb, thaw a frozen target, optional sleep."""
    options = {"launch": _launcher(probe_mod, target_package, serial),
               "before_attach": thaw_if_frozen(serial)}
    if sleep is not None:
        options["sleep"] = sleep
    return options


def _launcher(probe_mod, target_package: str, serial: Optional[str]) -> Callable[[], None]:
    """Starts *target_package* (``monkey`` over adb) when it is not running."""

    def launch() -> None:
        logger.info("Launching %s for the probe...", target_package)
        probe_mod.launch_app(_import_discovery().make_adb_runner(serial), target_package)

    return launch


def thaw_if_frozen(serial: Optional[str]) -> Optional[Callable[[int], None]]:
    """``before_attach`` hook unfreezing a target frozen by the cached-apps freezer (root)."""
    try:
        from tlslibhunter.utils import android_process
    except ImportError:
        return None

    def thaw(pid: int) -> None:
        if android_process.read_freeze_state(pid, serial) and android_process.unfreeze(pid, serial):
            logger.warning("Unfroze PID %d (Android cached-apps freezer) for the probe.", pid)

    return thaw


def frida_device_for(serial: Optional[str]):
    """The Frida device of adb *serial* (None: the USB device)."""
    import frida
    return frida.get_device(serial) if serial else frida.get_usb_device()
