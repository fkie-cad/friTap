// The SSPI hint for runs that attach no SSPI hook in the target (fkie-cad/friTap#71).
//
// Run: npm run test:agent

import { test } from "node:test";
import assert from "node:assert/strict";
import "./frida-test-stubs.js";
import "../fritap_agent.js";
import { setPcapEnabled } from "./shared_structures.js";
import { withSspiKeyHint } from "./sspi_key_hint.js";

/** Everything sent to the host while the wrapped hook runs, plus the hook's own calls. */
function runHook(): { output: string; calls: any[][] } {
    const sent: any[] = [];
    const calls: any[][] = [];
    const G = globalThis as any, savedSend = G.send;
    G.send = (message: any) => { sent.push(message); };
    try { withSspiKeyHint((...args) => { calls.push(args); })("SSPICLI.DLL", false); } finally { G.send = savedSend; }
    return { output: JSON.stringify(sent), calls };
}

test("keys only (-k): says where the keys are, and still runs the hook", () => {
    setPcapEnabled(false);
    const { output, calls } = runHook();
    assert.match(output, /lsass\.exe/);
    assert.deepEqual(calls, [["SSPICLI.DLL", false]]);
});

test("inside lsass.exe: no hint, the keys are there", () => {
    setPcapEnabled(false);
    const P = (globalThis as any).Process;
    P.mainModule = { name: "LSASS.EXE" };
    try { assert.doesNotMatch(runHook().output, /lsass/); } finally { delete P.mainModule; }
});

test("plaintext capture (-p): no hint", () => {
    setPcapEnabled(true);
    const { output, calls } = runHook();
    assert.doesNotMatch(output, /lsass/);
    assert.equal(calls.length, 1);
});
