// DLLs mapped without a LoadLibraryExW call of their own (fkie-cad/friTap#71): the poll must
// report each once, only when settled, and never call Process.enumerateModules() (deadlock,
// see windows_module_poll.ts).
//
// Run: npm run test:agent

import { beforeEach, test } from "node:test";
import assert from "node:assert/strict";
import "./frida-test-stubs.js";
import { forgetUnloadedModule } from "./library_scanner.js";
import { setIsShuttingDown } from "./shared_structures.js";
import { listWindowsModules, pollWindowsModules } from "./windows_module_poll.js";

const G = globalThis as any;
let loaded: Array<{ name: string; path: string; base: string }> = [];
let reported: string[][] = [];
let nativeCall: { abi?: string; succeeds: boolean; during: () => void };
let poll: () => void;

const map = (name: string, base: string) => { loaded.push({ name, path: `C:\\Windows\\System32\\${name}`, base }); };

function start(arch = "x64"): void {
    G.Process.arch = arch;
    G.Process.pointerSize = arch === "ia32" ? 4 : 8;
    pollWindowsModules((names) => reported.push(names));
}

beforeEach(() => {
    loaded = [];
    reported = [];
    nativeCall = { succeeds: true, during: () => { } };
    setIsShuttingDown(false);
    G.setInterval = (fn: () => void) => { poll = fn; return 1; };
    G.Module.findGlobalExportByName = (name: string) => name === "K32EnumProcessModules" ? { name } : null;
    G.ptr = (value: any) => ({ toString: () => String(value) });
    G.Process.enumerateModules = () => { throw new Error("enumerateModules must not be polled"); };
    G.Process.findModuleByAddress = (p: any) => loaded.find((m) => m.base === String(p)) ?? null;
    G.Memory.alloc = (size: number) => size === 4
        ? { readU32: () => loaded.length * G.Process.pointerSize }
        : { add: (offset: number) => ({ readPointer: () => ({ toString: () => loaded[offset / G.Process.pointerSize].base }) }) };
    G.NativeFunction = function (_address: any, _ret: any, _args: any, abi?: string) {
        nativeCall.abi = abi;
        return () => { nativeCall.during(); return nativeCall.succeeds ? 1 : 0; };
    };
    map("ntdll.dll", "0x1000");
});

test("a new DLL is reported once, on the second poll that sees it", () => {
    start();
    poll(); poll();
    assert.deepEqual(reported, [["ntdll.dll"]], "the first report covers what is already loaded");
    map("SSPICLI.DLL", "0x2000");
    poll();
    assert.equal(reported.length, 1, "it may still be initializing");
    poll(); poll(); poll();
    assert.deepEqual(reported.slice(1), [["SSPICLI.DLL"]]);
});

test("a DLL reloaded at the same base between two polls is reported again", () => {
    start();
    map("SSPICLI.DLL", "0x2000");
    poll(); poll();
    forgetUnloadedModule(loaded[1]);
    poll(); poll();
    assert.deepEqual(reported.slice(1), [["SSPICLI.DLL"]]);
});

test("a DLL seen as unloaded by the poll itself is reported again after a reload", () => {
    start();
    map("SSPICLI.DLL", "0x2000");
    poll(); poll();
    loaded.pop();
    poll();
    map("SSPICLI.DLL", "0x2000");
    poll(); poll();
    assert.deepEqual(reported.slice(1), [["SSPICLI.DLL"]]);
});

test("a failed native listing skips the poll and loses nothing", () => {
    start();
    nativeCall.succeeds = false;
    poll(); poll();
    assert.deepEqual(reported, []);
    nativeCall.succeeds = true;
    poll(); poll();
    assert.deepEqual(reported, [["ntdll.dll"]]);
});

test("nothing is reported once the detach started, even during the native call", () => {
    start();
    poll();
    nativeCall.during = () => setIsShuttingDown(true);
    poll(); poll();
    assert.deepEqual(reported, []);
});

test("the 32-bit API is called as stdcall, the 64-bit one with the default ABI", () => {
    start("ia32");
    poll(); poll();
    assert.equal(nativeCall.abi, "stdcall");
    assert.deepEqual(reported, [["ntdll.dll"]]);
    start("x64");
    assert.equal(nativeCall.abi, undefined);
});

test("the returned function ends the poll", () => {
    let cleared: unknown;
    G.clearInterval = (timer: unknown) => { cleared = timer; };
    pollWindowsModules(() => { })();
    assert.equal(cleared, 1);
});

test("listWindowsModules lists every module without Process.enumerateModules()", () => {
    G.Process.pointerSize = 8;
    map("frida-agent.dll", "0x2000");
    assert.deepEqual(listWindowsModules().map((m) => m.name), ["ntdll.dll", "frida-agent.dll"]);
    nativeCall.succeeds = false;
    assert.deepEqual(listWindowsModules(), []);
});
