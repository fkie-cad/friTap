// agent/shared/windows_module_poll.ts
//
// Finds DLLs the LoadLibraryExW hook never sees: static imports of the target, dependencies
// of a requested DLL, and system delay-loads, which ntdll maps without calling LoadLibraryExW
// (fkie-cad/friTap#71).
//
// Lock order matters here. Frida reports module loads and unloads to JS from inside the
// Windows loader, with its module registry locked. Process.enumerateModules() takes that
// registry lock while holding the JS lock, so calling it in a poll can deadlock the target,
// and an onAdded observer would run JS under the loader lock. The poll therefore lists the
// modules with a native call, during which Frida releases the JS lock, and looks up only new ones.

import { devlog } from "../util/log.js";
import { onModuleUnloaded } from "./library_scanner.js";
import { _isShuttingDown } from "./shared_structures.js";

/** A new DLL is reported after one to two intervals. */
const POLL_INTERVAL_MS = 50;
const MAX_MODULES = 4096;

/** Bookkeeping of the poll, by module base address. */
export class SettledModules {
    private known = new Set<string>();
    private seenLastStep = new Set<string>();

    /**
     * The bases to report now. A base is reported on the SECOND step that sees it: on the
     * first one the DLL may still be initializing on another thread.
     */
    step(loaded: ReadonlyArray<string>): string[] {
        const present = new Set(loaded);
        for (const base of this.known) {
            if (!present.has(base)) this.known.delete(base);
        }
        const unknown = loaded.filter(base => !this.known.has(base));
        const settled = unknown.filter(base => this.seenLastStep.has(base));
        this.seenLastStep = new Set(unknown);
        for (const base of settled) this.known.add(base);
        return settled;
    }

    /** Windows usually maps a reloaded DLL at its old base, so an unload must be told apart. */
    forget(base: string): void {
        this.known.delete(base);
        this.seenLastStep.delete(base);
    }
}

/** Lists the base addresses of the loaded modules; null when Windows could not (a load is in progress). */
function moduleBaseLister(): (() => string[] | null) | null {
    const address = Module.findGlobalExportByName("K32EnumProcessModules");
    if (address === null) return null;
    const signature = ["pointer", "pointer", "uint32", "pointer"] as const;
    const enumProcessModules: any = Process.arch === "ia32"
        ? new NativeFunction(address, "int", [...signature], "stdcall")
        : new NativeFunction(address, "int", [...signature]);
    const currentProcess = ptr(-1);
    const capacity = MAX_MODULES * Process.pointerSize;
    const handles = Memory.alloc(capacity);
    const needed = Memory.alloc(4);
    return () => {
        if (enumProcessModules(currentProcess, handles, capacity, needed) === 0) return null;
        const count = Math.min(needed.readU32(), capacity) / Process.pointerSize;
        return Array.from({ length: count }, (_, i) => handles.add(i * Process.pointerSize).readPointer().toString());
    };
}

/** The loaded modules without Frida's registry lock (see the top of this file); empty when Windows could not list them. */
export function listWindowsModules(): Module[] {
    const bases = moduleBaseLister()?.() ?? [];
    return bases.map(base => Process.findModuleByAddress(ptr(base))).filter((m): m is Module => m !== null);
}

/**
 * Calls `onModules` with the names of modules that appeared since the last report. The first
 * report lists every loaded module, so nothing mapped since the initial scan is missed.
 * Returns a function that ends the poll.
 */
export function pollWindowsModules(onModules: (names: string[]) => void): () => void {
    const listBases = moduleBaseLister();
    if (listBases === null) {
        devlog("[module poll] K32EnumProcessModules not found; only LoadLibraryExW loads are hooked");
        return () => { };
    }
    const modules = new SettledModules();
    onModuleUnloaded(module => modules.forget(module.base.toString()));
    const timer = setInterval(() => {
        if (_isShuttingDown) return;   // never re-hook after the graceful detach
        const bases = listBases();
        // The JS lock was released during the call, so the detach may have started meanwhile.
        if (bases === null || _isShuttingDown) return;
        const names = modules.step(bases)
            .map(base => Process.findModuleByAddress(ptr(base))?.name)
            .filter((name): name is string => name !== undefined);
        if (names.length > 0) onModules(names);
    }, POLL_INTERVAL_MS);
    return () => clearInterval(timer);
}
