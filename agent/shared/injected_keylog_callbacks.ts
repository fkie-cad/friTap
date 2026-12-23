// agent/shared/injected_keylog_callbacks.ts
//
// GnuTLS sessions and s2n-tls configs into which friTap wrote its own keylog callback.
// Frida frees that callback when the script unloads, so an object still pointing at it crashes
// the target on its next handshake (reproduced with GnuTLS). The detach therefore puts the
// previous callback back. SSL_CTXs have their own tracker (keylog_callback_tracker.ts).
//
// Only the detach calls the library with the JS lock held ("exclusive"), so that no object is freed
// meanwhile. While hooks are being installed that can hang the target: Frida may be patching the very
// code page we call into, and needs the JS lock to finish (seen with GnuTLS and OpenSSL).

import { devlog } from "../util/log.js";
import { copyPointer } from "../util/safe_memory.js";
import { registerDetachTeardown } from "./detach_teardown.js";
import { KeylogCallbackRegistry } from "./keylog_callback_registry.js";
import { onModuleUnloaded } from "./library_scanner.js";
import { _isShuttingDown } from "./shared_structures.js";

/** How one library stores a keylog callback in its objects. */
export interface KeylogCallbackApi {
    name: string;
    setter: string;
    /** Trailing setter arguments after (object, callback); all passed as NULL. */
    extraSetterArgs: number;
    /** Reads the current callback; without one the previous callback counts as "none". */
    getter?: string;
    /** Frees the object. */
    release: string;
}

export const GNUTLS_KEYLOG_API: KeylogCallbackApi = {
    name: "gnutls", setter: "gnutls_session_set_keylog_function", extraSetterArgs: 0,
    getter: "gnutls_session_get_keylog_function", release: "gnutls_deinit",
};

export const S2N_KEYLOG_API: KeylogCallbackApi = {
    name: "s2n", setter: "s2n_config_set_key_log_cb", extraSetterArgs: 1, release: "s2n_config_free",
};

interface Injected { object: NativePointer; previous: NativePointer; ours: NativePointer; }

interface CallbackAccess {
    set(object: NativePointer, callback: NativePointer): void;
    get: ((object: NativePointer) => NativePointer) | null;
}

function callbackAccess(api: KeylogCallbackApi, setter: NativePointer, getter: NativePointer | null,
                        scheduling: "cooperative" | "exclusive"): CallbackAccess {
    const extra = new Array(api.extraSetterArgs).fill("pointer");
    const set: any = new NativeFunction(setter, "void", ["pointer", "pointer", ...extra] as any, { scheduling });
    return {
        set: (object, callback) => { set(object, callback, ...extra.map(() => ptr(0))); },
        get: getter === null ? null : new NativeFunction(getter, "pointer", ["pointer"], { scheduling }),
    };
}

/** The objects of one loaded library that hold friTap's callback. */
export class KeylogInjector {
    private readonly registry = new KeylogCallbackRegistry<Injected>();
    private readonly live: CallbackAccess;
    private readonly detaching: CallbackAccess;
    private readonly tracksRelease: boolean;
    private readonly moduleBase: string | undefined;
    /** Keeps every callback alive until the script ends: an object that could not be restored may still call it. */
    private readonly retained = new Set<NativePointer>();

    constructor(private readonly api: KeylogCallbackApi, setterAddress: NativePointer) {
        const module = Process.findModuleByAddress(setterAddress);
        this.moduleBase = module?.base.toString();
        const find = (name?: string) => (name !== undefined && module?.findExportByName(name)) || null;
        const getterAddress = find(api.getter);
        this.live = callbackAccess(api, setterAddress, getterAddress, "cooperative");
        this.detaching = callbackAccess(api, setterAddress, getterAddress, "exclusive");
        this.tracksRelease = this.hookRelease(find(api.release));
        registerDetachTeardown(`${api.name}-keylog-callbacks`, () => this.registry.sealAndDrain((_key, entry) => this.restore(entry, this.detaching)));
    }

    /** Write friTap's `callback` into `object`; the detach puts the previous one back. No-op once detaching. */
    inject(object: NativePointer, callback: NativePointer): void {
        if (object.isNull() || this.registry.sealed || _isShuttingDown) return;
        // Without the release hook the object may be freed by the time of the detach: never touch it then.
        if (this.tracksRelease) {
            const previous = this.live.get?.(object) ?? ptr(0);
            this.registry.recordInstall(object.toString(), () => ({ object: copyPointer(object), previous, ours: callback }));
        }
        const entry = this.registry.get(object.toString());
        this.retained.add(callback);
        this.live.set(object, callback);
        // The detach may have run during the call, before our callback was stored.
        if (this.registry.sealed && entry !== undefined) this.restore(entry, this.live);
    }

    isIn(module: { base: NativePointer | string }): boolean {
        return this.moduleBase === module.base.toString();
    }

    /** The library is gone, and Frida's hooks in it too: its objects must not be touched any more. */
    abandon(): void {
        this.registry.sealAndDrain(() => false);
    }

    /** Call from a hook on the setter: when the app replaced the callback, the object is no longer ours to restore. */
    noteAppCallback(object: NativePointer, callback: NativePointer): void {
        const entry = this.registry.get(object.toString());
        if (entry !== undefined && !callback.equals(entry.ours)) this.registry.noteDestroyed(object.toString());
    }

    private hookRelease(address: NativePointer | null): boolean {
        if (address === null) {
            devlog(`[${this.api.name}] ${this.api.release} not found: keylog callbacks cannot be restored at detach`);
            return false;
        }
        const registry = this.registry;
        try {
            Interceptor.attach(address, { onEnter(args) { registry.noteDestroyed(args[0].toString()); } });
            return true;
        } catch (e) {
            devlog(`[${this.api.name}] ${this.api.release} hook failed, keylog callbacks cannot be restored at detach: ${e}`);
            return false;
        }
    }

    private restore(entry: Injected, access: CallbackAccess): boolean {
        if (access.get !== null && !access.get(entry.object).equals(entry.ours)) return false;
        access.set(entry.object, entry.previous);
        return true;
    }
}

const byLibrary = new Map<string, KeylogInjector>();

// A library reloaded at the same address starts over, with a new release hook.
onModuleUnloaded(module => {
    for (const [key, library] of byLibrary) {
        if (!library.isIn(module)) continue;
        library.abandon();
        byLibrary.delete(key);
    }
});

/**
 * The injector for the library that owns `setterAddress`. Call it while installing the hooks, never
 * from inside one: it hooks the release function, and attaching from an app thread while friTap is
 * still installing on another can deadlock the target (seen with GnuTLS).
 */
export function keylogInjectorFor(api: KeylogCallbackApi, setterAddress: NativePointer): KeylogInjector {
    const key = setterAddress.toString();
    let library = byLibrary.get(key);
    if (library === undefined) byLibrary.set(key, library = new KeylogInjector(api, setterAddress));
    return library;
}
