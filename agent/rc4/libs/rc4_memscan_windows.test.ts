// The RC4 scan must not take part in the Windows module-registry deadlock
// (agent/shared/windows_module_poll.ts): no onAdded observer, no Process.enumerateModules().
//
// Run: npm run test:agent

import { test } from "node:test";
import assert from "node:assert/strict";
import "../../shared/frida-test-stubs.js";

const G = globalThis as any;

test("on Windows SSPI loaded later is hooked, and the scan runs, without touching Frida's module registry", async () => {
    const loaded = [{ name: "ntdll.dll", base: "0x1000" }];
    const timers = new Map<number, () => void>();
    const attached: string[] = [];
    let cleared = 0, listings = 0;
    const tick = () => { for (const fn of [...timers.values()]) fn(); };

    G.Process.platform = "windows";
    G.Process.enumerateModules = () => { throw new Error("Process.enumerateModules() can deadlock"); };
    G.Process.attachModuleObserver = () => { throw new Error("an onAdded observer can deadlock"); };
    G.Process.enumerateRanges = () => [];
    G.Process.findModuleByAddress = (p: any) => loaded.find((m) => m.base === String(p)) ?? null;
    G.Process.findModuleByName = (name: string) => loaded.some((m) => m.name.toLowerCase() === name)
        ? { findExportByName: (fn: string) => `${name}!${fn}` } : null;
    G.Module.findGlobalExportByName = (name: string) => name === "K32EnumProcessModules" ? { name } : null;
    G.ptr = (value: any) => ({ toString: () => String(value) });
    G.Memory.alloc = (size: number) => size === 4 ? { readU32: () => loaded.length * 8 }
        : { add: (offset: number) => ({ readPointer: () => loaded[offset / 8].base }) };
    G.NativeFunction = function () { return () => { listings++; return 1; }; };
    G.Interceptor.attach = (address: string) => { attached.push(address); };
    G.setInterval = (fn: () => void, ms: number) => { timers.set(ms, fn); return ms; };
    G.clearInterval = (ms: number) => { cleared++; timers.delete(ms); };

    const { ensureRc4WindowsMemscanArmed, recover } = await import("./rc4_memscan.js");
    ensureRc4WindowsMemscanArmed();
    timers.delete(250);                 // the older, slower retry: only the poll is under test
    tick(); tick();
    assert.deepEqual(attached, []);

    loaded.push({ name: "SSPICLI.DLL", base: "0x2000" });
    tick(); tick();
    assert.deepEqual(attached, ["sspicli.dll!EncryptMessage", "sspicli.dll!DecryptMessage"]);
    assert.equal(cleared, 1, "the poll ends once SSPI is hooked");

    const before = listings;
    await recover(new Uint8Array(64).fill(7));
    assert.ok(listings > before, "the scan lists the modules natively");
});
