// GnuTLS sessions and s2n configs must not keep friTap's callback after the detach: Frida frees it,
// and the target crashes on its next handshake.
//
// Run: npm run test:agent

import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import "./frida-test-stubs.js";
import { runDetachTeardowns } from "./detach_teardown.js";
import { DetachReportBuilder } from "./detach_report.js";
import { GNUTLS_KEYLOG_API, S2N_KEYLOG_API, keylogInjectorFor } from "./injected_keylog_callbacks.js";
import type { KeylogCallbackApi } from "./injected_keylog_callbacks.js";
import { forgetUnloadedModule } from "./library_scanner.js";
import { setIsShuttingDown } from "./shared_structures.js";

const G = globalThis as any;

/** `add(0)` returns a new object, like Frida's NativePointer. */
const pointer = (value: number): any => ({
    value,
    add: (n: number) => pointer(value + n),
    isNull() { return this.value === 0; },
    equals(other: any) { return this.value === other.value; },
    toString() { return "0x" + this.value.toString(16); },
});

const OURS = pointer(0xf00), LIBRARY_DEFAULT = pointer(0xd0), APP = pointer(0xa0);
let setterCalls: string[];
let stored: Map<string, any>;          // object -> callback, as the library keeps it
let hooks: Map<string, any>;           // hooked function name -> callbacks
let missing: Set<string>;
let nextLibrary = 0x10000;
let detaching = false;
let duringSet: (() => void) | null;   // runs inside the setter, before the callback is stored

/** Loads a fresh fake library and returns its setter address. */
function loadLibrary(api: KeylogCallbackApi): any {
    const setter = pointer(nextLibrary += 0x1000);
    const names = new Map<string, any>([[api.release, pointer(setter.value + 1)]]);
    if (api.getter !== undefined) names.set(api.getter, pointer(setter.value + 2));
    G.Process.findModuleByAddress = () => ({ base: setter, findExportByName: (name: string) => missing.has(name) ? null : names.get(name) ?? null });
    G.Interceptor.attach = (address: any, callbacks: any) => {
        for (const [name, known] of names) if (known.equals(address)) hooks.set(name, callbacks);
    };
    G.NativeFunction = function (address: any, _ret: any, args: string[], options: any) {
        const inDetach = () => assert.equal(options.scheduling, detaching ? "exclusive" : "cooperative");
        if (!address.equals(setter)) return (object: any) => { inDetach(); return stored.get(String(object)) ?? pointer(0); };
        return (object: any, callback: any, ...extra: any[]) => {
            inDetach();
            assert.equal(2 + extra.length, args.length);
            duringSet?.();
            setterCalls.push(`${object}=${callback}`);
            stored.set(String(object), callback);
        };
    };
    return setter;
}

const detach = () => {
    setIsShuttingDown(true);
    const report = new DetachReportBuilder();
    detaching = true;
    runDetachTeardowns(report);
    detaching = false;
    return report.finish();
};

beforeEach(() => {
    detach();                           // drops what the previous test registered
    setIsShuttingDown(false);
    setterCalls = [];
    stored = new Map();
    hooks = new Map();
    missing = new Set();
    duringSet = null;
    G.ptr = pointer;
});

for (const api of [GNUTLS_KEYLOG_API, S2N_KEYLOG_API]) {
    test(`${api.name}: the detach takes friTap's callback out of every live object, once`, () => {
        const setter = loadLibrary(api);
        keylogInjectorFor(api, setter).inject(pointer(0x1), OURS);
        keylogInjectorFor(api, setter).inject(pointer(0x2), OURS);
        detach();
        detach();
        assert.deepEqual(setterCalls, ["0x1=0xf00", "0x2=0xf00", "0x1=0x0", "0x2=0x0"]);
    });

    test(`${api.name}: an object the app freed is not touched`, () => {
        const setter = loadLibrary(api);
        keylogInjectorFor(api, setter).inject(pointer(0x1), OURS);
        hooks.get(api.release).onEnter([pointer(0x1)]);
        detach();
        assert.deepEqual(setterCalls, ["0x1=0xf00"]);
    });

    test(`${api.name}: a library reloaded at the same address is tracked anew`, () => {
        const setter = loadLibrary(api);
        const reload = () => forgetUnloadedModule({ name: "lib", path: "/lib", base: setter });
        keylogInjectorFor(api, setter).inject(pointer(0x1), OURS);
        hooks.clear();                  // Frida drops the hooks of an unmapped library
        reload();
        keylogInjectorFor(api, setter).inject(pointer(0x2), OURS);
        keylogInjectorFor(api, setter).inject(pointer(0x3), OURS);
        hooks.get(api.release).onEnter([pointer(0x2)]);
        detach();
        assert.deepEqual(setterCalls, ["0x1=0xf00", "0x2=0xf00", "0x3=0xf00", "0x3=0x0"]);
    });

    test(`${api.name}: a detach during the install does not leave the callback behind`, () => {
        const injector = keylogInjectorFor(api, loadLibrary(api));
        duringSet = () => { duringSet = null; detach(); };
        injector.inject(pointer(0x1), OURS);
        assert.equal(String(stored.get("0x1")), "0x0");
    });

    test(`${api.name}: without the release hook keys still work, but nothing is written at detach`, () => {
        missing.add(api.release);
        const setter = loadLibrary(api);
        keylogInjectorFor(api, setter).inject(pointer(0x1), OURS);
        detach();
        assert.deepEqual(setterCalls, ["0x1=0xf00"]);
    });

    test(`${api.name}: nothing is installed into a failed object or once the detach began`, () => {
        const setter = loadLibrary(api);
        keylogInjectorFor(api, setter).inject(pointer(0), OURS);
        keylogInjectorFor(api, setter).inject(pointer(0x1), OURS);
        detach();
        keylogInjectorFor(api, setter).inject(pointer(0x2), OURS);
        assert.deepEqual(setterCalls, ["0x1=0xf00", "0x1=0x0"]);
    });

    test(`${api.name}: Frida's retval, which later calls reuse, is copied`, () => {
        const setter = loadLibrary(api);
        const retval = pointer(0x1);
        keylogInjectorFor(api, setter).inject(retval, OURS);
        retval.value = 0x99;
        detach();
        assert.deepEqual(setterCalls, ["0x1=0xf00", "0x1=0x0"]);
    });
}

test("the release hook is attached at install time, not during the app's first session", () => {
    const setter = loadLibrary(GNUTLS_KEYLOG_API);
    const injector = keylogInjectorFor(GNUTLS_KEYLOG_API, setter);
    assert.ok(hooks.has("gnutls_deinit"));
    G.Interceptor.attach = () => { throw new Error("attaching from an app thread can deadlock"); };
    injector.inject(pointer(0x1), OURS);
    assert.deepEqual(setterCalls, ["0x1=0xf00"]);
});

test("gnutls: the library's own callback comes back", () => {
    const setter = loadLibrary(GNUTLS_KEYLOG_API);
    stored.set("0x1", LIBRARY_DEFAULT);
    keylogInjectorFor(GNUTLS_KEYLOG_API, setter).inject(pointer(0x1), OURS);
    detach();
    assert.equal(String(stored.get("0x1")), String(LIBRARY_DEFAULT));
});

test("a callback the app set later is kept", () => {
    const gnutls = loadLibrary(GNUTLS_KEYLOG_API);
    keylogInjectorFor(GNUTLS_KEYLOG_API, gnutls).inject(pointer(0x1), OURS);
    stored.set("0x1", APP);             // seen through the getter
    detach();
    assert.equal(String(stored.get("0x1")), String(APP));

    setIsShuttingDown(false);
    const s2n = loadLibrary(S2N_KEYLOG_API);
    keylogInjectorFor(S2N_KEYLOG_API, s2n).inject(pointer(0x2), OURS);
    keylogInjectorFor(S2N_KEYLOG_API, s2n).noteAppCallback(pointer(0x2), OURS);   // friTap's own call reaches the setter hook too
    keylogInjectorFor(S2N_KEYLOG_API, s2n).inject(pointer(0x3), OURS);
    keylogInjectorFor(S2N_KEYLOG_API, s2n).noteAppCallback(pointer(0x3), APP);
    setterCalls = [];
    detach();
    assert.deepEqual(setterCalls, ["0x2=0x0"]);
});
