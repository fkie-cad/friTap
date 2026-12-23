// agent/tls/definitions/gnutls.ts
//
// Data-driven GnuTLS hook definition.

import { HookDefinition, ResolvedFunctions } from "../../core/hook_definition.js";
import { keylog_enabled, sendKeylog } from "../../shared/shared_structures.js";
import { log, devlog, devlog_error } from "../../util/log.js";
import { readHexFromPointer } from "../decoders/hex_utils.js";
import { enable_default_fd } from "../../fritap_agent.js";
import { STANDARD_SOCKET_SYMBOLS, DUMMY_SESSION_ID_GNUTLS } from "./shared_constants.js";
import { createLifecycleHook } from "./shared_factories.js";
import { GNUTLS_SEND_RETRY_CODES } from "../../shared/write_length.js";
import { GNUTLS_KEYLOG_API, KeylogInjector, keylogInjectorFor } from "../../shared/injected_keylog_callbacks.js";

// Pre-allocated buffers for keylog callback (fixed size, reused across calls)
const _serverRandomPtr = Memory.alloc(Process.pointerSize + 4);
const _clientRandomPtr = Memory.alloc(Process.pointerSize + 4);

// Pre-allocated buffer for gnuTlsSessionIdDecoder (fixed 4 bytes for length)
const _sessionIdLenPtr = Memory.alloc(4);

function gnuTlsSessionIdDecoder(session: NativePointer, fns: ResolvedFunctions): string {
    let err = fns["gnutls_session_get_id"](session, NULL, _sessionIdLenPtr);
    if (err != 0) {
        if (enable_default_fd) {
            log("using dummy SessionID: " + DUMMY_SESSION_ID_GNUTLS);
            return DUMMY_SESSION_ID_GNUTLS;
        }
        return "";
    }
    const len = _sessionIdLenPtr.readU32();
    const p = Memory.alloc(len);
    err = fns["gnutls_session_get_id"](session, p, _sessionIdLenPtr);
    if (err != 0) {
        if (enable_default_fd) {
            log("using dummy SessionID: " + DUMMY_SESSION_ID_GNUTLS);
            return DUMMY_SESSION_ID_GNUTLS;
        }
        return "";
    }
    return readHexFromPointer(p, len);
}

// Pre-allocated buffer for client random extraction (gnutls_datum_t: pointer + uint)
const _gnuTlsClientRandomBuf = Memory.alloc(Process.pointerSize + 4);

function gnuTlsClientRandomDecoder(session: NativePointer, fns: ResolvedFunctions): string {
    if (!fns["gnutls_session_get_random"]) return "";
    fns["gnutls_session_get_random"](session, _gnuTlsClientRandomBuf, NULL);
    const clientRandomP = _gnuTlsClientRandomBuf.readPointer();
    if (clientRandomP.isNull()) return "";
    return readHexFromPointer(clientRandomP, 32);
}

function gnuTlsFdDecoder(sslCtx: NativePointer, fns: ResolvedFunctions): number {
    return fns["gnutls_transport_get_int"](sslCtx) as number;
}

export function createGnuTlsDefinition(): HookDefinition {
    // Per-call mutable ref — populated by loader via onNativeFunctionsResolved
    let _fns: ResolvedFunctions = {};
    let injector: KeylogInjector | null = null;

    // Per-call NativeCallback — captures local _fns by closure
    const keylog_callback = new NativeCallback(
        function (session: NativePointer, label: NativePointer, secret: NativePointer) {
            const secretLen = secret.add(Process.pointerSize).readUInt();
            const secretPtr = secret.readPointer();
            const secretStr = readHexFromPointer(secretPtr, secretLen);

            if (typeof this !== "undefined") {
                _fns["gnutls_session_get_random"](session, _clientRandomPtr, _serverRandomPtr);
            } else {
                devlog_error("[-] Error while installing keylog callback");
            }

            const clientRandomLen = 32;
            const clientRandomP = _clientRandomPtr.readPointer();
            const clientRandomStr = readHexFromPointer(clientRandomP, clientRandomLen);

            devlog("invoking keylog_callback from GnuTLS");
            sendKeylog(label.readCString() + " " + clientRandomStr + " " + secretStr);
            return 0;
        },
        "int",
        ["pointer", "pointer", "pointer"],
    );

    return {
        libraryId: "gnutls",
        offsetKey: "gnutls",
        functions: {
            librarySymbols: [
                "gnutls_record_recv",
                "gnutls_record_send",
                "gnutls_session_set_keylog_function",
                "gnutls_transport_get_int",
                "gnutls_session_get_id",
                "gnutls_init",
                "gnutls_handshake",
                "gnutls_session_get_keylog_function",
                "gnutls_session_get_random",
                "gnutls_deinit",
            ],
            socketSymbols: STANDARD_SOCKET_SYMBOLS,
        },
        nativeFunctions: [
            { symbol: "gnutls_transport_get_int", retType: "int", argTypes: ["pointer"] },
            { symbol: "gnutls_session_get_id", retType: "int", argTypes: ["pointer", "pointer", "pointer"] },
            { symbol: "gnutls_session_set_keylog_function", retType: "void", argTypes: ["pointer", "pointer"] },
            { symbol: "gnutls_session_get_random", retType: "pointer", argTypes: ["pointer", "pointer", "pointer"] },
        ],
        fdDecoder: gnuTlsFdDecoder,
        sessionIdDecoder: gnuTlsSessionIdDecoder,
        clientRandomDecoder: gnuTlsClientRandomDecoder,
        readHook: {
            symbol: "gnutls_record_recv",
            args: { sslCtxArgIndex: 0, bufferArgIndex: 1, bytesTransferred: "retval" },
            functionLabel: "gnutls_record_recv",
        },
        writeHook: {
            symbol: "gnutls_record_send",
            args: { sslCtxArgIndex: 0, bufferArgIndex: 1, lengthArgIndex: 2, bytesTransferred: "arg" },
            functionLabel: "gnutls_record_send",
            // E_AGAIN/E_INTERRUPTED: the record is buffered; the retry may pass NULL/0.
            bufferedRetryCodes: GNUTLS_SEND_RETRY_CODES,
        },
        keylog: {
            kind: "callback_on_init",
            initSymbol: "gnutls_init",
            callbackInstaller: (session, _resolvedFns) => {
                injector?.inject(session, keylog_callback);
            },
        },
        extraHooks: [
            createLifecycleHook("gnutls_deinit", gnuTlsFdDecoder, gnuTlsSessionIdDecoder, gnuTlsClientRandomDecoder),
        ],
        onNativeFunctionsResolved: (fns) => {
            _fns = fns;
            const setter = fns["gnutls_session_set_keylog_function"];
            if (keylog_enabled && setter) injector = keylogInjectorFor(GNUTLS_KEYLOG_API, setter);
        },
    };
}
