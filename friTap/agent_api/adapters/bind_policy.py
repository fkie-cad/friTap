"""
Network exposure policy shared by the MCP (HTTP) and REST servers.

Servers bind to loopback by default. Binding anywhere else exposes capture
and read tools to the network, so a bearer token is then mandatory.

:func:`header_policy` decides which ``Host``/``Origin`` headers an HTTP server accepts
(DNS-rebinding and browser-origin protection).
"""

from __future__ import annotations

import argparse
import hmac
import ipaddress
import os
import socket
from dataclasses import dataclass
from typing import Sequence

DEFAULT_HOST = "127.0.0.1"
TOKEN_ENV_VAR = "FRITAP_API_TOKEN"
_LOOPBACK_NAMES = frozenset({"localhost", "ip6-localhost"})
LOOPBACK_HOSTS = ("127.0.0.1:*", "localhost:*", "[::1]:*", "127.0.0.1", "localhost", "[::1]")


def is_loopback(host: str) -> bool:
    """True if ``host`` is a loopback name or address (``0.0.0.0`` is not)."""
    if host.lower() in _LOOPBACK_NAMES:
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def is_wildcard(host: str) -> bool:
    """True if ``host`` is an all-interfaces address (``0.0.0.0``, ``::``)."""
    try:
        return ipaddress.ip_address(host.strip("[]")).is_unspecified
    except ValueError:
        return False


@dataclass(frozen=True)
class HeaderPolicy:
    """Accepted ``Host`` and ``Origin`` header values (``host:*`` = any port). A missing Origin is allowed."""

    allowed_hosts: tuple[str, ...]
    allowed_origins: tuple[str, ...]


def header_policy(host: str, port: int | None, *, allowed_origins: Sequence[str] = (),
                  allowed_hosts: Sequence[str] = ()) -> HeaderPolicy | None:
    """The Host/Origin checks for a server bound to ``host:port``, or None for "no checks".

    Loopback binds always check (DNS-rebinding protection; ``allowed_origins`` are added to the
    loopback origins). Other binds check only when ``allowed_origins`` is given: Host must then be
    the bind address (or a local name for a wildcard bind) or one of ``allowed_hosts``.
    """
    if is_loopback(host):
        origins = tuple(f"http://{name}" for name in LOOPBACK_HOSTS) + tuple(allowed_origins)
        return HeaderPolicy(LOOPBACK_HOSTS + tuple(allowed_hosts), origins)
    if not allowed_origins:
        return None
    hosts = _host_values(_bind_names(host), port) + tuple(allowed_hosts)
    return HeaderPolicy(hosts, tuple(allowed_origins))


def _bind_names(host: str) -> tuple[str, ...]:
    """Names a client may use to reach ``host``: itself, or for a wildcard bind this machine's names."""
    if not is_wildcard(host):
        return (_bracket(host),)
    names = dict.fromkeys(["127.0.0.1", "localhost", "[::1]", socket.gethostname(), socket.getfqdn()])
    return tuple(name for name in names if name)


def _bracket(host: str) -> str:
    """``host`` as it appears in a Host header (IPv6 literals in brackets)."""
    return f"[{host}]" if ":" in host and not host.startswith("[") else host


def _host_values(names: Sequence[str], port: int | None) -> tuple[str, ...]:
    """``name:port`` and bare ``name`` for each name (bare covers a proxy on the default port)."""
    with_port = tuple(f"{name}:{port}" for name in names) if port else ()
    return with_port + tuple(names)


def bind_error(host: str, token: str | None) -> str | None:
    """Return a usage error message if binding ``host`` without ``token`` is unsafe."""
    if token or is_loopback(host):
        return None
    return f"refusing to bind non-loopback host {host!r} without --token"


def bearer_matches(header_value: str | None, token: str) -> bool:
    """Constant-time check of an ``Authorization: Bearer <token>`` header."""
    prefix = "Bearer "
    if not header_value or not header_value.startswith(prefix):
        return False
    return hmac.compare_digest(header_value[len(prefix):].encode(), token.encode())


def add_network_options(parser: argparse.ArgumentParser, *, default_port: int) -> None:
    """Add ``--host``, ``--port`` and ``--token`` (token falls back to $FRITAP_API_TOKEN)."""
    parser.add_argument("--host", default=DEFAULT_HOST,
                        help=f"Bind address (default {DEFAULT_HOST}; non-loopback requires --token).")
    parser.add_argument("--port", type=int, default=default_port,
                        help=f"TCP port (default {default_port}).")
    parser.add_argument("--token", default=os.environ.get(TOKEN_ENV_VAR) or None,
                        help=f"Require 'Authorization: Bearer TOKEN' (default: ${TOKEN_ENV_VAR}).")


def enforce_bind_policy(parser: argparse.ArgumentParser, ns: argparse.Namespace) -> None:
    """Exit with a usage error (code 2) when ``ns.host`` needs a token but has none."""
    message = bind_error(ns.host, ns.token)
    if message:
        parser.error(message)


__all__ = [
    "DEFAULT_HOST", "TOKEN_ENV_VAR", "LOOPBACK_HOSTS", "is_loopback", "is_wildcard", "HeaderPolicy",
    "header_policy", "bind_error", "bearer_matches",
    "add_network_options", "enforce_bind_policy",
]
