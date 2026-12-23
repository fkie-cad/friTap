// Windows reports a DLL under whatever case the loader recorded (SspiCli.dll, SSPICLI.DLL,
// sspicli.dll), so every row of agent/platforms/windows.ts must match in any case
// (fkie-cad/friTap#71).
//
// Run: npm run test:agent

import { test } from "node:test";
import assert from "node:assert/strict";
import "../shared/frida-test-stubs.js";
import "../fritap_agent.js";   // entry first, as Frida loads it (import cycle with the platform files)
import { hookRowTag } from "../shared/library_scanner.js";
import { HookRegistry } from "../shared/registry.js";
import { windowsTlsRows } from "./__fixtures__/windows_rows.js";

const rows = windowsTlsRows();
const matching = (name: string) => rows.filter((row) => row.pattern.test(name)).map((row) => row.library);

const EXAMPLES: Record<string, string[]> = {
    "SspiCli.dll": ["SSPI", "SSPI"],            // target agent and lsass agent
    "ncrypt.dll": ["LSASS NCrypt"],
    "libssl-3.dll": ["OpenSSL/BoringSSL/LibreSSL", "Python OpenSSL"],   // split by path filter
    "libssl-1_1.dll": ["OpenSSL/BoringSSL/LibreSSL", "Python OpenSSL"],
    // OpenSSL's own names: libssl-<version><arch>.dll
    "libssl-3-x64.dll": ["OpenSSL/BoringSSL/LibreSSL", "Python OpenSSL"],
    "libssl-1_1-x64.dll": ["OpenSSL/BoringSSL/LibreSSL", "Python OpenSSL"],
    "libssl-3-arm64.dll": ["OpenSSL/BoringSSL/LibreSSL", "Python OpenSSL"],
    "wolfssl.dll": ["WolfSSL"],
    "libgnutls-30.dll": ["GnuTLS"],
    "mbedTLS.dll": ["mbedTLS"],
    "libcronet.dll": ["Cronet"],
    "matrixSSL.dll": ["MatrixSSL"],
    "quiche.dll": ["Cloudflare QUICHE"],
    "chrome.dll": ["BoringSSL (Chromium)", "Google QUICHE (Chrome)"],
    "libcef.dll": ["BoringSSL (Chromium)"],
    "msedge.dll": ["BoringSSL (Chromium)"],
    "Qt6WebEngineCore.dll": ["BoringSSL (Chromium)"],
    "nspr4.dll": ["NSS"],
    "nss3.dll": ["NSS", "NSS HPKE (OHTTP)"],   // split by content filter
    "xul.dll": ["Mozilla Neqo (Firefox HTTP/3)"],
};

for (const [name, expected] of Object.entries(EXAMPLES)) {
    test(`${name} matches the same rows in any case`, () => {
        for (const spelling of [name, name.toLowerCase(), name.toUpperCase()]) {
            // The Go row is `/.*/` plus a content filter.
            assert.deepEqual(matching(spelling).filter((l) => l !== "Go TLS"), expected, spelling);
        }
    });
}

test("the examples cover every row, so a new case-sensitive row cannot slip in", () => {
    const uncovered = rows.filter((row) => !Object.keys(EXAMPLES).some((name) => row.pattern.test(name)));
    assert.deepEqual(uncovered.map((row) => row.library), ["LibreSSL"]);   // scan-only sentinel pattern
});

test("ignoring case does not widen the rows to unrelated system DLLs", () => {
    for (const name of ["BCRYPT.DLL", "bcryptprimitives.dll", "NCRYPTSSLP.DLL", "SECUR32.DLL", "SSPICLI.DLL.MUI"]) {
        assert.deepEqual(matching(name), ["Go TLS"], name);
    }
});

test("OpenSSL's 64-bit DLL gets exactly one OpenSSL row, inside and outside a Python folder", () => {
    const registry = new HookRegistry();
    registry.registerAll(rows.filter((row) => row.libraryType === "openssl"));
    for (const name of ["libssl-3-x64.dll", "libssl-1_1-x64.dll", "libssl-3-arm64.dll"]) {
        for (const [dir, library] of [
            ["C:\\Program Files\\Git\\mingw64\\bin\\", "OpenSSL/BoringSSL/LibreSSL"],
            // conda: no "python" in the path, although the app is Python.
            ["C:\\Users\\u\\miniconda3\\Library\\bin\\", "OpenSSL/BoringSSL/LibreSSL"],
            ["C:\\Python312\\DLLs\\", "Python OpenSSL"],
        ]) {
            const matches = registry.findAllMatches("windows", name, dir + name, "tls");
            assert.deepEqual(matches.map((row) => row.library), [library], dir + name);
        }
    }
});

test("the generic OpenSSL row takes only libssl-<version> names", () => {
    for (const name of ["libssl3.dll", "mylibssl-3.dll", "libssl.dll", "libssl-3-x64.dll.mui", "libssl-x64.dll"]) {
        assert.ok(!matching(name).includes("OpenSSL/BoringSSL/LibreSSL"), name);
    }
});

test("the two SSPI rows share one identity, so SSPI is hooked once when both agents run in one process", () => {
    const tags = rows.filter((row) => row.library === "SSPI").map((row) => hookRowTag(row));
    assert.equal(tags.length, 2);
    assert.equal(tags[0], tags[1]);
});
