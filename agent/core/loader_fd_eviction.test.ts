// The closed-socket tracking compiles a CModule (dlopen) and attaches hooks. Done on an app thread
// during its first hooked call, that can deadlock with the installs still running, so the loader
// must do it before it attaches anything else.
//
// Run: npm run test:agent

import { test } from "node:test";
import assert from "node:assert/strict";
import "../shared/frida-test-stubs.js";
import "../fritap_agent.js";
import { executeSSLLibrary } from "../legacy/shared/shared_functions_legacy.js";
import { setPcapEnabled } from "../shared/shared_structures.js";
import { executeFromDefinition } from "./loader.js";

const G = globalThis as any;
const attached: string[] = [];
const address = (name: string): any => ({ name, isNull: () => false, toString: () => name });
G.Module.findGlobalExportByName = (name: string) => name === "close" ? address(name) : null;
G.Interceptor.attach = (target: any) => { attached.push(target.name); return { detach() { } }; };

class LegacyLibrary {
    addresses = {};
    execute_hooks(): void { attached.push("library hooks"); }
}
const runLegacy = () => executeSSLLibrary(LegacyLibrary as any, "libtest.so", "libc", false);

test("socket tracking is armed before a library's own hooks, once, in both trees", async () => {
    setPcapEnabled(false);
    runLegacy();
    assert.deepEqual(attached.splice(0), ["library hooks"], "keys only: no socket lookups, nothing to arm");

    setPcapEnabled(true);
    runLegacy();
    assert.deepEqual(attached.splice(0), ["close", "library hooks"]);

    const def: any = {
        libraryId: "x", libraryType: "test", offsetKey: "x", functions: { librarySymbols: [], socketSymbols: [] },
        nativeFunctions: [], keylog: { kind: "none" }, extraHooks: [{ install: () => { attached.push("extra"); return true; } }],
    };
    await executeFromDefinition(def, "libtest.so", "libc", false, false);
    assert.deepEqual(attached, ["extra"], "already armed");
});
