// Keys and SSL_read_ex/SSL_write_ex plaintext of an OpenSSL DLL on Windows, in both agent trees.
// The executors run for real against a fake DLL described by its export list.
//
// Run: npm run test:agent

import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import { setPlatform } from "../../shared/frida-test-stubs.js";
import { addr, installFakes } from "../../shared/write_hook_fakes.js";
import { setKeylogEnabled } from "../../shared/shared_structures.js";
import { boring_execute } from "../../legacy/tls/platforms/windows/openssl_boringssl_windows.js";
import { boring_execute_modern } from "../platforms/windows/openssl_boringssl_windows.js";

const G = globalThis as any;
const SETTER = "SSL_CTX_set_keylog_callback";
const OPENSSL_1_1_0 = ["SSL_read", "SSL_write", "SSL_get_fd", "SSL_get_session", "SSL_SESSION_get_id", "SSL_new", "SSL_CTX_new", "SSL_free"];
const OPENSSL_3 = [...OPENSSL_1_1_0, SETTER, "SSL_get_SSL_CTX", "SSL_read_ex", "SSL_write_ex"];
const KEY_LINE = `CLIENT_RANDOM ${"AB".repeat(32)} ${"CD".repeat(48)}`;
const EXECUTORS = { legacy: boring_execute, modern: boring_execute_modern };

let attached: Map<string, any[]>;                 // hooked function -> its listeners
let setterCalls: Array<{ setter: string; ctx: string; callback: any }>;
let sent: string[];
let counter = 0;
const realSetTimeout = setTimeout;

/** Module names are unique per test: the agent keeps per-module state. */
const newDll = () => `libssl-${++counter}-x64.dll`;

/** `symbols`: functions a DLL has in its symbol table only. */
function fakeDlls(dlls: Record<string, string[]>, symbols: Record<string, string[]> = {}): void {
    const at = (dll: string, fn: string) => addr(`${dll}!${fn}`);
    const moduleOf = (dll: string) => dlls[dll] && ({
        name: dll, path: `C:\\app\\${dll}`, base: addr(dll), size: 0x1000,
        enumerateExports: () => dlls[dll].map((name) => ({ type: "function", name, address: at(dll, name) })),
        enumerateSymbols: () => (symbols[dll] ?? []).map((name) => ({ type: "function", name, address: at(dll, name) })), enumerateImports: () => [],
        findExportByName: (fn: string) => (dlls[dll].includes(fn) ? at(dll, fn) : null),
        findSymbolByName: () => null,
    });
    G.Process.findModuleByName = (name: string) => moduleOf(name) ?? null;
    G.Process.getModuleByName = (name: string) => moduleOf(name) ?? (() => { throw new Error(`no module ${name}`); })();
    G.Process.findModuleByAddress = (address: any) => moduleOf(address.name.split("!")[0]) ?? null;
    G.Process.enumerateModules = () => Object.keys(dlls).map(moduleOf);
    G.ApiResolver = function () {
        return {
            enumerateMatches: (query: string) => {
                const [, glob, fn] = query.match(/^exports:(.+)!(.+)$/)!;
                const wanted = glob.replace(/\*/g, "");
                return Object.keys(dlls).filter((dll) => dll === wanted && dlls[dll].includes(fn))
                    .map((dll) => ({ name: `${dll}!${fn}`, address: at(dll, fn) }));
            },
        };
    };
    G.Module.findGlobalExportByName = (fn: string) => {
        const dll = Object.keys(dlls).find((name) => dlls[name].includes(fn));
        return dll === undefined ? null : at(dll, fn);
    };
}

beforeEach(() => {
    installFakes();
    attached = new Map();
    setterCalls = [];
    sent = [];
    G.Interceptor.attach = (target: any, listener: any) => {
        attached.set(target.name, [...(attached.get(target.name) ?? []), listener]);
        return { detach: () => { } };
    };
    // Without the setter, --modern polls for ssl_log_secret; that must not keep this process alive.
    G.setTimeout = (fn: () => void, ms?: number) => realSetTimeout(fn, ms).unref();
    G.NativeCallback = function (fn: any) { return { ...addr("friTap-keylog-callback"), invoke: fn }; };
    G.NativeFunction = function (target: any) {
        if (!target?.name?.endsWith(`!${SETTER}`)) return () => 0;
        return (ctx: any, callback: any) => { setterCalls.push({ setter: target.name, ctx: String(ctx), callback }); };
    };
    G.send = (message: any) => { sent.push(JSON.stringify(message)); };
    setPlatform("windows");
    setKeylogEnabled(true);
});

const settle = () => new Promise((resolve) => setImmediate(resolve));

async function run(execute: (dll: string, base: boolean) => void, dll: string): Promise<void> {
    execute(dll, false);
    await settle();
}

/** The app opens a connection: SSL_new(ctx). */
function openConnection(dll: string): void {
    for (const listener of attached.get(`${dll}!SSL_new`) ?? []) {
        const invocation = {};
        listener.onEnter?.call(invocation, [addr("app-ctx")]);
        listener.onLeave?.call(invocation, addr("app-ssl"));
    }
}

for (const [tree, execute] of Object.entries(EXECUTORS)) {
    test(`${tree}: a new connection gets the keylog callback, and its key line is sent`, async () => {
        const dll = newDll();
        fakeDlls({ [dll]: OPENSSL_3 });
        await run(execute, dll);
        openConnection(dll);
        assert.deepEqual(setterCalls.map(({ setter, ctx }) => ({ setter, ctx })), [{ setter: `${dll}!${SETTER}`, ctx: "0xapp-ctx" }]);
        setterCalls[0].callback.invoke(addr("app-ssl"), { ...addr("line"), readCString: () => KEY_LINE });
        assert.equal(sent.filter((message) => message.includes(KEY_LINE)).length, 1);
    });

    test(`${tree}: SSL_read_ex and SSL_write_ex are hooked once, next to SSL_read and SSL_write`, async () => {
        const dll = newDll();
        fakeDlls({ [dll]: OPENSSL_3 });
        await run(execute, dll);
        for (const fn of ["SSL_read", "SSL_write", "SSL_read_ex", "SSL_write_ex"]) {
            assert.equal(attached.get(`${dll}!${fn}`)?.length, 1, fn);
        }
    });

    test(`${tree}: no keylog callback without -k`, async () => {
        const dll = newDll();
        fakeDlls({ [dll]: OPENSSL_3 });
        setKeylogEnabled(false);
        await run(execute, dll);
        openConnection(dll);
        assert.deepEqual(setterCalls, []);
        assert.equal(attached.has(`${dll}!${SETTER}`), false);
    });

    test(`${tree}: under Wine the PE functions are not called and the _ex hooks stay off`, async () => {
        const dll = newDll();
        fakeDlls({ [dll]: OPENSSL_3 });
        setPlatform("linux");
        await run(execute, dll);
        openConnection(dll);
        assert.deepEqual(setterCalls, []);
        assert.equal(attached.has(`${dll}!SSL_read_ex`), false);
        assert.equal(attached.has(`${dll}!SSL_read`), true);
    });

    test(`${tree}: an older DLL never borrows the setter of another OpenSSL in the process`, async () => {
        const old = newDll(), other = newDll();
        fakeDlls({ [old]: OPENSSL_1_1_0, [other]: OPENSSL_3 });
        await run(execute, old);
        openConnection(old);
        assert.deepEqual(setterCalls, []);
        assert.equal(attached.has(`${other}!SSL_read_ex`), false);
        assert.equal(attached.has(`${old}!SSL_read`), true);
    });

    test(`${tree}: nor when its own setter is only in its symbol table`, async () => {
        const own = newDll(), other = newDll();
        fakeDlls({ [own]: OPENSSL_1_1_0, [other]: OPENSSL_3 }, { [own]: [SETTER] });
        await run(execute, own);
        openConnection(own);
        assert.deepEqual(setterCalls, []);
        assert.equal(attached.has(`${other}!${SETTER}`), false);
    });
}
