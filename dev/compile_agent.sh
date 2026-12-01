#!/bin/bash
# Build the friTap instrumentation agents. Frida builds are idempotent: re-running
# without changes produces byte-identical output (CI's agent-build-check job runs
# this script bare and asserts `git diff --exit-code -- friTap/fritap_agent.js`,
# so the intercept bundle MUST stay byte-identical — see .github/workflows/ci.yml).
#
# friTap ships TWO independent agents:
#   * the INTERCEPT agent  agent/fritap_agent.ts    -> friTap/fritap_agent.js
#     (the main TLS/protocol hooking agent, tracked in git)
#   * the MEMORY-SCAN agent agent/memory_scan_agent.ts -> friTap/fritap_memscan.js
#     (the hook-free heap secret scanner, -ms/--memory-scan; gitignored artifact)
#
# Usage:  ./dev/compile_agent.sh [target]
#   frida       (DEFAULT) build the intercept, memory-scan, and Wine agents,
#               plus the full agent when its source exists (aliases: both, all)
#   ebpf        build the native eBPF agent using the build host's Linux BTF
#               and toolchain (agent_ebpf/Makefile)
#   intercept   build only the intercept agent   (aliases: agent, main, tls)
#   ms          build only the memory-scan agent (aliases: memory_scan, memscan)
#   wine        build only the slim Wine agent
#   full        build the full/private intercept agent
#               (agent/fritap_agent_full.ts -> friTap/fritap_agent_full.js;
#                only present in a private clone)
#   -h|--help   show this help
#
# Whenever the full agent is built, a sidecar friTap/fritap_agent_full.js.src is
# written with the sha256 of friTap/fritap_agent.js. At runtime friTap only
# auto-loads the full bundle if that hash still matches the public bundle.
#
# Frida compatibility: if ENTRY and/or OUT are set in the environment, a
# single custom Frida bundle is built from them EXACTLY as before (the target
# arg is ignored, including `ebpf`), so existing invocations keep working:
#   ENTRY=agent/fritap_agent_full.ts OUT=friTap/fritap_agent_full.js ./dev/compile_agent.sh
#   ENTRY=agent/memory_scan_agent.ts OUT=friTap/fritap_memscan.js    ./dev/compile_agent.sh
#
# Toolchain pin: frida-compile, typescript, and @types/frida-gum are
# exact-pinned in package.json. Run `npm ci` once before this script to
# guarantee package-lock.json is honored.
set -euo pipefail
script="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"
cd "$(dirname "$script")/.."

usage() {
    sed -n '2,/^set -euo pipefail/{ /^set -euo pipefail/d; p; }' "$script" | sed 's/^# \{0,1\}//'
}

# ENTRY and/or OUT set => single custom Frida build; the target arg is ignored.
custom_frida_build_requested() {
    [ -n "${ENTRY:-}" ] || [ -n "${OUT:-}" ]
}

build_ebpf() {
    if [ "$(uname -s)" != Linux ]; then
        echo "[compile_agent.sh] The default eBPF build uses Linux kernel BTF and a native toolchain. On macOS, use dev/ebpf/test-lima.sh." >&2
        exit 1
    fi
    exec make -C agent_ebpf
}

TARGET="${1:-frida}"
case "$TARGET" in
    -h|--help|help) usage; exit 0 ;;
esac

# The custom ENTRY/OUT override takes precedence over every target, so only
# validate and dispatch the target (including the native eBPF build) without it.
if ! custom_frida_build_requested; then
    case "$TARGET" in
        ebpf) build_ebpf ;;
        frida|both|all|intercept|agent|main|tls|ms|memory_scan|memscan|wine|full) ;;
        *)
            echo "[compile_agent.sh] unknown target '$TARGET' (see --help)" >&2
            exit 2
            ;;
    esac
fi

# Always use the pinned Node frida-compile from node_modules (the same binary
# `npm run build` uses), NOT whatever `frida-compile` a PATH shim resolves to
# (e.g. the Python frida-tools shim is a DIFFERENT tool and produces a different,
# non-deterministic bundle). Fall back to PATH only if node_modules is absent.
FRIDA_COMPILE="./node_modules/.bin/frida-compile"
if [ ! -x "$FRIDA_COMPILE" ]; then
    FRIDA_COMPILE="frida-compile"
fi

# Bridge install is the only non-deterministic step here. Skip it if both
# bridges are already present in node_modules — frida-pm doesn't pin via
# the lockfile, so re-running it can pull a different patch version and
# silently break determinism.
if [ -d node_modules/frida-objc-bridge ] && [ -d node_modules/frida-java-bridge ]; then
    echo "[compile_agent.sh] bridges already present in node_modules — skipping frida-pm install"
else
    echo "[compile_agent.sh] installing frida-pm bridges"
    frida-pm install frida-objc-bridge frida-java-bridge
fi

# Compile one entry -> one bundle and report its size.
build_one() {
    local entry="$1" out="$2" label="$3"
    echo "[compile_agent.sh] rebuilding $out from $entry ($label)"
    # -S/--no-source-maps: frida-compile >= 19.0.6 embeds the source map in the
    # bundle by default (+~60% size); keep the historical map-less bundle.
    "$FRIDA_COMPILE" "$entry" -o "$out" -S
    echo "[compile_agent.sh] done. $label: $(wc -c < "$out") bytes"
}

# Record which public bundle the full bundle was built alongside (sha256 of
# fritap_agent.js, hex only => deterministic across machines).
write_full_sidecar() {
    local sidecar="$FULL_OUT.src" digest
    if command -v sha256sum >/dev/null 2>&1; then
        digest="$(sha256sum "$INTERCEPT_OUT" | cut -d' ' -f1)"
    else
        digest="$(shasum -a 256 "$INTERCEPT_OUT" | cut -d' ' -f1)"
    fi
    printf '%s\n' "$digest" > "$sidecar"
    echo "[compile_agent.sh] wrote $sidecar (sha256 of $INTERCEPT_OUT)"
}

build_full() {
    build_one "$FULL_ENTRY" "$FULL_OUT" "full intercept agent"
    write_full_sidecar
}

# Canonical agent entries.
INTERCEPT_ENTRY="agent/fritap_agent.ts";        INTERCEPT_OUT="friTap/fritap_agent.js"
MEMSCAN_ENTRY="agent/memory_scan_agent.ts";     MEMSCAN_OUT="friTap/fritap_memscan.js"
FULL_ENTRY="agent/fritap_agent_full.ts";        FULL_OUT="friTap/fritap_agent_full.js"
# Slim Wine bundle (fkie-cad/friTap#52): the SAME intercept entry, built with
# tsconfig.wine.json which aliases the frida-java/objc bridges to empty shims so
# their bytes are excluded. The smaller bundle injects reliably into a freshly-
# created Wine process, letting the watcher attach the Chromium network service
# early enough to capture its first TLS handshakes.
WINE_OUT="friTap/fritap_agent_wine.js"
WINE_TSCONFIG="tsconfig.wine.json"

# Build the slim Wine bundle without ever touching the tracked tsconfig.json.
# frida-compile 19.x takes ./tsconfig.json from its cwd (projectRoot) and rejects
# entrypoints whose realpath lies outside it, so the build runs in a private
# staging dir: a snapshot copy of agent/, a node_modules symlink, and
# tsconfig.wine.json staged as tsconfig.json with its `extends` pointed at the
# repo's tsconfig.json (absolute path). The stage mirrors the repo layout, so the
# bundle is byte-identical to building in place.
build_wine() {
    if [ ! -f "$WINE_TSCONFIG" ]; then
        echo "[compile_agent.sh] $WINE_TSCONFIG not found; skipping slim Wine bundle" >&2
        return 0
    fi
    local repo; repo="$(pwd -P)"
    local stage; stage="$(mktemp -d "${TMPDIR:-/tmp}/fritap_wine_build.XXXXXX")"
    (
        trap 'rm -rf "$stage"' EXIT
        cp -R agent "$stage/agent"
        ln -s "$repo/node_modules" "$stage/node_modules"
        stage_wine_tsconfig "$repo/$WINE_TSCONFIG" "$stage/tsconfig.json" "$repo/tsconfig.json"
        cd "$stage"
        FRIDA_COMPILE="$(resolve_tool_path "$repo" "$FRIDA_COMPILE")"
        build_one "$INTERCEPT_ENTRY" "$repo/$WINE_OUT" "slim Wine agent"
    )
}

# Copy the Wine tsconfig overlay to $2, re-pointing its relative
# `"extends": "./tsconfig.json"` at the absolute base config $3.
stage_wine_tsconfig() {
    node -e '
        const fs = require("fs");
        const [src, dst, base] = process.argv.slice(1);
        const text = fs.readFileSync(src, "utf8");
        const staged = text.replace(/"extends"\s*:\s*"\.\/tsconfig\.json"/,
                                    `"extends": ${JSON.stringify(base)}`);
        if (staged === text) {
            console.error(`[compile_agent.sh] ${src} must extend "./tsconfig.json"`);
            process.exit(1);
        }
        fs.writeFileSync(dst, staged);
    ' "$1" "$2" "$3"
}

# Absolute path for a repo-relative tool path (PATH lookups pass through).
resolve_tool_path() {
    case "$2" in
        ./*) printf '%s/%s\n' "$1" "${2#./}" ;;
        *)   printf '%s\n' "$2" ;;
    esac
}

# Explicit ENTRY/OUT override => a single custom build, historical behavior
# (defaults reproduce the old bare invocation for anything still relying on it).
if custom_frida_build_requested; then
    resolved_out="${OUT:-$INTERCEPT_OUT}"
    build_one "${ENTRY:-$INTERCEPT_ENTRY}" "$resolved_out" "custom"
    # When the custom build targets the full bundle, keep its hash sidecar in
    # sync too (same pin build_full writes), reusing write_full_sidecar.
    if [ "$resolved_out" = "$FULL_OUT" ]; then
        write_full_sidecar
    fi
    exit 0
fi

case "$TARGET" in
    frida|both|all)
        # Intercept first so CI's byte-identity check on fritap_agent.js sees the
        # exact same build as before; then the memory-scan agent.
        build_one "$INTERCEPT_ENTRY" "$INTERCEPT_OUT" "intercept agent"
        build_one "$MEMSCAN_ENTRY"   "$MEMSCAN_OUT"   "memory-scan agent"
        build_wine
        # Full agent only exists in private clones; skipped silently elsewhere so
        # the public agent-build-check is unaffected.
        if [ -f "$FULL_ENTRY" ]; then
            build_full
        fi
        ;;
    intercept|agent|main|tls)
        build_one "$INTERCEPT_ENTRY" "$INTERCEPT_OUT" "intercept agent"
        ;;
    ms|memory_scan|memscan)
        build_one "$MEMSCAN_ENTRY"   "$MEMSCAN_OUT"   "memory-scan agent"
        ;;
    wine)
        build_wine
        ;;
    full)
        if [ ! -f "$FULL_ENTRY" ]; then
            echo "[compile_agent.sh] $FULL_ENTRY not found (private-clone only)" >&2
            exit 1
        fi
        build_full
        ;;
esac

echo "[compile_agent.sh] all requested bundles built."
