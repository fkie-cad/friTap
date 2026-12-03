#!/usr/bin/env python3
import importlib.util
from pathlib import Path

from setuptools import find_packages, setup

# Paths
ROOT = Path(__file__).resolve().parent
PKG = "friTap"
ABOUT = ROOT / PKG / "about.py"
README = ROOT / "README.md"

# Load metadata from about.py safely
spec = importlib.util.spec_from_file_location(f"{PKG}.about", ABOUT)
about = importlib.util.module_from_spec(spec)
spec.loader.exec_module(about)  # type: ignore[attr-defined]

# Long description
long_description = README.read_text(encoding="utf-8") if README.exists() else ""

# Runtime requirements — single source of truth is requirements.txt
install_requires = (ROOT / "requirements.txt").read_text().splitlines()

setup(
    name="friTap",
    version=about.__version__,
    description=(
        "Simplifies (SSL/TLS) traffic analysis and key extraction using Frida "
        "across major platforms."
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",

    url="https://github.com/fkie-cad/friTap",
    author=about.__author__,
    author_email="daniel.baier@fkie.fraunhofer.de",
    license="GPL-3.0-only", # GPLv3 or later (see LICENSE file)

    packages=find_packages(),
    python_requires=">=3.10",
    install_requires=install_requires,
    # The runtime crypto backend ships in the BASE install (requirements.txt):
    # `cryptography` (the floor — transport AES-CTR + AES-IGE + AES-GCM-SIV) plus
    # the optional `TgCrypto-pyrofork` AES-IGE accelerator wherever a wheel exists.
    # No crypto extra is needed; only the dev toolchain is an extra. For a lean
    # install that skips the crypto backend, see requirements-minimal.txt.
    extras_require={
        "dev": [
            "setuptools>=42",
            "pytest>=7.0",
            "pytest-cov>=4.0",
            "pytest-mock>=3.10",
            "pytest-timeout>=2.1",
            "PyYAML>=6.0",  # dev/check_compat.py is imported by the unit suite.
            "ruff>=0.1.0",
        ],
        # Optional protobuf decoding backends: schema decoding (.proto/.desc via
        # google.protobuf) and the opt-in blackboxprotobuf TUI backend (PyPI: bbpb).
        "proto": [
            "protobuf>=4.21",
            "bbpb>=1.0",
        ],
        # Optional MCP server for AI agents (`fritap mcp`); the REST server
        # (`fritap serve`) needs no extra dependencies. SDK 2.x serves both
        # protocol eras (2026-07-28 and the initialize handshake up to 2025-11-25).
        "mcp": [
            "mcp>=2.3,<3",
        ],
        # Optional Wireshark-viewable HTTP/3 in -p: re-encapsulates captured QUIC
        # plaintext as a synthetic QUIC connection (pylsqpack is a base dependency).
        "quic-pcap": [
            "aioquic>=1.8,<2",
        ],
        # No-op alias so `pip install fritap[tui]` works and documents intent:
        # textual already ships in the base install (requirements.txt).
        "tui": [],
    },

    # Include non-Python assets inside the package
    package_data={
        "friTap": [
            "fritap_agent.js",
            "fritap_memscan.js",
            "fritap_agent_full.js",
            "fritap_agent_full.js.src",
            "assets/tcpdump_binaries/*",
            "tui/css/*.tcss",
            "patterns/*.json",
            "memory_scanning/*.json",
            # Offline attribution datasets, by exact name: the local-only
            # trackers_full.json (CC BY-NC-SA 4.0) must never ship.
            "analysis/attribution/data/trackers.json",
            "analysis/attribution/data/sdk_signatures.json",
            "analysis/attribution/data/public_suffix_list.dat",
            "analysis/attribution/data/README.md",
            "plugins/shared_utility/*.js",
            "plugins/examples/README.md",
            "offline/mtproto/schema/*.tl",
            "offline/mtproto/schema/SOURCE.txt",
            # Agent skills (Agent Skills format): `fritap skills install`.
            "skills/*/SKILL.md",
            "skills/*/references/*.md",
        ],
        # The Wine GDB key-extractor ships its in-gdb script + helpers as data
        # (gdb_script/*.py is loaded via `gdb -x`, never imported as a module).
        "agent_gdb": ["README.md"],
        "agent_gdb.wine": [
            "README.md",
            "gdb_script/*.py",
            "utils/*.py",
            "utils/*.txt",
            "utils/README.md",
        ],
    },
    include_package_data=True,
    data_files=[
        ("integrations/wireshark", [
            "integrations/wireshark/fritap-extcap",
            "integrations/wireshark/install.sh",
        ]),
    ],

    classifiers=[
        "License :: OSI Approved :: GNU General Public License v3 (GPLv3)",
        "Operating System :: OS Independent",
        "Natural Language :: English",
        "Programming Language :: Python :: 3 :: Only",
        "Programming Language :: JavaScript",
        "Topic :: Security",
        "Topic :: Software Development :: Debuggers",
    ],
    keywords=["mobile", "instrumentation", "frida", "hook", "SSL decryption", "protocol decryption"],

    entry_points={
        "console_scripts": [
            "fritap=friTap.friTap:main",
        ],
        # Third-party packages can expose analyzers by declaring this group:
        #     [fritap.analyzers]
        #     my-analyzer = my_pkg.analyzers:MyAnalyzer
        # friTap ships no analyzers via entry points itself; this declares the
        # group as a known, documented discovery target.
        "fritap.analyzers": [],
        # Third-party packages can expose offline protocol decryptors here:
        #     [fritap.offline_decryptors]
        #     my-proto = my_pkg.offline_decryptors
        # The target module sets ``is_fritap_offline_decryptor = True`` and
        # defines one or more ``OfflineDecryptorEntry`` instances at module level
        # (see friTap.offline.discovery). Declared here as a documented target.
        "fritap.offline_decryptors": [],
        # Full/extended builds expose their compiled Frida agent bundle here so
        # the host auto-selects it (ABI-filtered) without FRITAP_AGENT_BUNDLE:
        #     [fritap.agent_bundle]
        #     full = my_pkg.agent_bundle
        # The target exposes ``AGENT_ABI_VERSION`` plus ``agent_bundle_path()``
        # (or ``AGENT_BUNDLE_PATH``); see SSL_Logger._discover_agent_bundle.
        # friTap ships none publicly. Generic — names no protocol.
        "fritap.agent_bundle": [],
        # Read by friTap.parsers.registry (PARSER_ENTRY_POINT_GROUP); third-party
        # packages can expose protocol parsers here. friTap ships none this way.
        "fritap.parsers": [],
        # Read by friTap.plugins.loader; third-party FriTapPlugin subclasses.
        # friTap ships none this way.
        "fritap.plugins": [],
        # Read by friTap.extensions.load_extensions(): each target is a
        # zero-argument callable that calls the friTap.extensions register_*
        # functions (detail tabs, flow columns, body decoders, filter fields):
        #     [fritap.ui_extensions]
        #     my-ext = my_pkg.fritap_ext:register
        "fritap.ui_extensions": [],
    },
    project_urls={
        "Source": "https://github.com/fkie-cad/friTap",
        "Issues": "https://github.com/fkie-cad/friTap/issues",
        "Documentation": "https://fkie-cad.github.io/friTap/",
    },
)
