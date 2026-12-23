// agent/tls/shared/windows_openssl_keylog.ts
//
// TLS keys of an OpenSSL/BoringSSL DLL on Windows, through its own SSL_CTX_set_keylog_callback.
// OpenSSL exports that function since 1.1.1. Shared by the legacy and the modern executor.

import { KeylogApproach } from "../../core/hook_definition.js";
import { keylog_enabled } from "../../fritap_agent.js";
import { baseKey, moduleIdentityKey } from "../../shared/module_identity.js";
import { isWindows } from "../../util/process_infos.js";
import { createBoringSSLKeylogApproach } from "../definitions/openssl.js";
import { isResolvedAddress } from "./ssl_method_mapping.js";

export const KEYLOG_SETTER = "SSL_CTX_set_keylog_callback";

type AddressMap = { [lib: string]: { [fn: string]: NativePointer } };

/** readAddresses() falls back to a global lookup, which can return the function of another OpenSSL. */
function belongsToModule(address: NativePointer, moduleName: string): boolean {
    const owner = Process.findModuleByAddress(address);
    return owner !== null && baseKey(owner.base) === moduleIdentityKey(moduleName);
}

/**
 * Install the keylog callback of `moduleName`; returns whether it was installed.
 * Never under Wine, which reuses the Windows executors: calling into a PE DLL needs the Win64
 * calling convention, which Frida's Linux build does not offer.
 */
export function installWindowsKeylogCallback(addresses: AddressMap, moduleName: string): boolean {
    if (!keylog_enabled || !isWindows()) return false;
    const setter = addresses[moduleName]?.[KEYLOG_SETTER];
    if (!isResolvedAddress(setter) || !belongsToModule(setter, moduleName)) return false;
    const resolved = { [KEYLOG_SETTER]: new NativeFunction(setter, "void", ["pointer", "pointer"]) };
    return createBoringSSLKeylogApproach().install(addresses, moduleName, resolved, false) === true;
}

/** installWindowsKeylogCallback() for a data-driven definition. */
export const WINDOWS_KEYLOG_APPROACH: KeylogApproach = { kind: "custom", install: installWindowsKeylogCallback };
