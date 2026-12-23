// agent/tls/definitions/s2ntls.ts
//
// Data-driven s2n-tls hook definition.

import { HookDefinition, ResolvedFunctions } from "../../core/hook_definition.js";
import { sendKeylog } from "../../shared/shared_structures.js";
import { devlog, log } from "../../util/log.js";
import { STANDARD_SOCKET_SYMBOLS } from "./shared_constants.js";
import { noOpClientRandomDecoder } from "./shared_factories.js";
import { S2N_KEYLOG_API, keylogInjectorFor } from "../../shared/injected_keylog_callbacks.js";

// Created lazily: a NativeCallback allocates an executable page, and doing that at
// module scope meant every friTap run on every platform paid for it (and asked the
// target for RX memory) even though s2n-tls is absent from all Apple/Android targets.
let _keylog_callback: any = null;

function getKeylogCallback(): any {
    if (_keylog_callback !== null) return _keylog_callback;
    _keylog_callback = new NativeCallback(
    function (ctxPtr: NativePointer, conn: NativePointer, logline: NativePointer, len: NativePointer) {
        devlog("invoking keylog_callback from s2ntls");
        sendKeylog(logline.readCString(len.toInt32()));
        return 1;
    },
    "int",
    ["pointer", "pointer", "pointer", "pointer"],
    );
    return _keylog_callback;
}

// Pre-allocated buffer for fd output (reused across calls)
const _fdPtr = Memory.alloc(Process.pointerSize);

function s2nFdDecoder(conn: NativePointer, fns: ResolvedFunctions): number {
    fns["s2n_connection_get_read_fd"](conn, _fdPtr);
    return _fdPtr.readInt();
}

function s2nSessionIdDecoder(_conn: NativePointer, _fns: ResolvedFunctions): string {
    // s2n-tls doesn't expose a session ID extraction API.
    return "";
}

// s2n-tls doesn't expose a client_random extraction API.
// Key material is provided via the keylog callback in pre-formatted strings.

export function createS2nTlsDefinition(): HookDefinition {
    return {
        libraryId: "s2n",
        offsetKey: "s2n",
        functions: {
            librarySymbols: [
                "s2n_send",
                "s2n_recv",
                "s2n_connection_get_read_fd",
                "s2n_connection_get_write_fd",
                "s2n_config_set_key_log_cb",
                "s2n_config_new",
            ],
            socketSymbols: STANDARD_SOCKET_SYMBOLS,
        },
        nativeFunctions: [
            { symbol: "s2n_connection_get_read_fd", retType: "int", argTypes: ["pointer", "pointer"] },
            { symbol: "s2n_connection_get_write_fd", retType: "int", argTypes: ["pointer", "pointer"] },
            { symbol: "s2n_config_set_key_log_cb", retType: "int", argTypes: ["pointer", "pointer", "pointer"] },
        ],
        fdDecoder: s2nFdDecoder,
        sessionIdDecoder: s2nSessionIdDecoder,
        clientRandomDecoder: noOpClientRandomDecoder,
        readHook: {
            symbol: "s2n_recv",
            args: { sslCtxArgIndex: 0, bufferArgIndex: 1, bytesTransferred: "retval" },
            functionLabel: "s2n_recv",
        },
        writeHook: {
            symbol: "s2n_send",
            args: { sslCtxArgIndex: 0, bufferArgIndex: 1, bytesTransferred: "retval" },
            functionLabel: "s2n_send",
        },
        keylog: {
            kind: "custom",
            install: (addresses, moduleName, resolvedFns, _enableDefaultFd) => {
                let installed = false;
                const injector = keylogInjectorFor(S2N_KEYLOG_API, resolvedFns["s2n_config_set_key_log_cb"]);

                // Auto-inject keylog callback on new configs
                const configNewAddr = addresses[moduleName]?.["s2n_config_new"];
                if (configNewAddr && !configNewAddr.isNull()) {
                    Interceptor.attach(configNewAddr, {
                        onLeave: function (retval: any) {
                            injector.inject(retval, getKeylogCallback());
                        },
                    });
                    installed = true;
                }

                // Intercept user-set callbacks
                const setKeyLogCbAddr = addresses[moduleName]?.["s2n_config_set_key_log_cb"];
                if (setKeyLogCbAddr && !setKeyLogCbAddr.isNull()) {
                    Interceptor.attach(setKeyLogCbAddr, {
                        onEnter: function (args: any) {
                            const userCallback = args[1];
                            injector.noteAppCallback(args[0], userCallback);
                            if (userCallback.isNull()) return;   // the app, or friTap's detach, removes the callback
                            Interceptor.attach(userCallback, {
                                onEnter: function (args: any) {
                                    const logline = args[2];
                                    const len = args[3];
                                    devlog("invoking user-installed keylog_callback from s2ntls");
                                    sendKeylog(logline.readCString(len.toInt32()));
                                },
                            });
                        },
                    });
                    installed = true;
                }
                if (installed) {
                    log(`[*] ${moduleName}: keylog hooks installed via s2n_config_set_key_log_cb`);
                }
                return installed;
            },
        },
    };
}
