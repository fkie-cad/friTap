
import { socket_library } from "../../../platforms/windows.js";
import { enable_default_fd } from "../../../fritap_agent.js";
import { executeFromDefinition } from "../../../core/loader.js";
import { createOpenSslDefinition, createBoringSSLKeylogApproach, createSslReadWriteExHooks } from "../../definitions/openssl.js";
import { enableDeepSymbolResolution } from "../../../shared/deep_symbol_resolution.js";
import { isSymbolAvailable } from "../../../shared/shared_functions.js";
import { isWindows } from "../../../util/process_infos.js";
import { WINDOWS_KEYLOG_APPROACH } from "../../shared/windows_openssl_keylog.js";

export function boring_execute_modern(moduleName: string, is_base_hook: boolean) {
    // Statically-linked hosts may keep SSL_* out of the export directory; opt the
    // module into the exports-first symbol-table fallback. On a PE without a PDB
    // enumerateSymbols() simply finds nothing and resolution falls through.
    enableDeepSymbolResolution(moduleName);

    // OpenSSL >= 1.1.1 exports SSL_CTX_set_keylog_callback, most BoringSSL-flavoured DLLs do not.
    // Tagging libraryType: "boringssl" lets the loader auto-install the
    // bssl::ssl_log_secret symbol hook when the callback was not installed: for
    // BoringSSL forks without the export it is the only working keylog path on
    // Windows; for an older OpenSSL it is a harmless symbol-table walk that finds nothing.
    // SSL_read_ex/SSL_write_ex are skipped under Wine, as the keylog callback is.
    const hasExHooks = isWindows() && isSymbolAvailable(moduleName, "SSL_read_ex");
    const def = createOpenSslDefinition({ includeExSymbols: hasExHooks });
    def.libraryType = "boringssl";
    def.keylog = WINDOWS_KEYLOG_APPROACH;
    if (hasExHooks) def.extraHooks = [...(def.extraHooks || []), ...createSslReadWriteExHooks()];
    executeFromDefinition(def, moduleName, socket_library, is_base_hook, enable_default_fd);
}

export function ssl_python_execute_modern(moduleName: string, is_base_hook: boolean) {
    enableDeepSymbolResolution(moduleName);

    const def = createOpenSslDefinition({ includeExSymbols: true });

    // Python links genuine OpenSSL: install the keylog callback via the target's
    // own SSL_CTX_set_keylog_callback (the definition default captures no keys).
    // Deliberately NOT tagged libraryType "boringssl" — bssl::ssl_log_secret
    // cannot exist here.
    def.keylog = createBoringSSLKeylogApproach();

    executeFromDefinition(def, moduleName, socket_library, is_base_hook, enable_default_fd);
}
