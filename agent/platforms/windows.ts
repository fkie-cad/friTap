import { hookRegistry, HookRegistry } from "../shared/registry.js";
import { collectContributedHooks } from "../shared/hook_contributors.js";
import { selected_protocols, use_modern, scan_results } from "../fritap_agent.js";
import { processScanResults } from "../shared/library_scanner.js";
import { log, devlog } from "../util/log.js";
import { getModuleNames, ssl_library_loader, hookDynamicLoader, installOhttpHooks } from "../shared/shared_functions.js";
import { Platform, PLATFORM_WINDOWS } from "../shared/shared_structures.js";
import { sspi_execute } from "../legacy/tls/platforms/windows/sspi.js";
import { sspi_execute_modern } from "../tls/platforms/windows/sspi.js";
import { boring_execute, ssl_python_execute } from "../legacy/tls/platforms/windows/openssl_boringssl_windows.js";
import { boring_execute_modern, ssl_python_execute_modern } from "../tls/platforms/windows/openssl_boringssl_windows.js";
import { libressl_execute_modern } from "../tls/platforms/windows/libressl_windows.js";
import { libressl_execute } from "../legacy/tls/platforms/windows/libressl_windows.js";
import { libresslAwareDispatch } from "../shared/libressl_identification.js";
import { gnutls_execute } from "../legacy/tls/platforms/windows/gnutls_windows.js";
import { gnutls_execute_modern } from "../tls/platforms/windows/gnutls_windows.js";
import { mbedTLS_execute } from "../legacy/tls/platforms/windows/mbedTLS_windows.js";
import { mbedTLS_execute_modern } from "../tls/platforms/windows/mbedTLS_windows.js";
import { nss_execute } from "../legacy/tls/platforms/windows/nss_windows.js";
import { nss_execute_modern } from "../tls/platforms/windows/nss_windows.js";
import { NSS3_MODULE_NAME, NSS_WINDOWS_MODULE_PATTERN, exportsNsprIo } from "../tls/libs/nss_windows_libraries.js";
import { wolfssl_execute } from "../legacy/tls/platforms/windows/wolfssl_windows.js";
import { wolfssl_execute_modern } from "../tls/platforms/windows/wolfssl_windows.js";
import { matrixSSL_execute } from "../legacy/tls/platforms/windows/matrixssl_windows.js";
import { matrixSSL_execute_modern } from "../tls/platforms/windows/matrixssl_windows.js";
import { cronet_execute } from "../legacy/tls/platforms/windows/cronet_windows.js";
import { cronet_execute_modern } from "../tls/platforms/windows/cronet_windows.js";
import { lsass_execute } from "../legacy/tls/platforms/windows/lsass.js";
import { lsass_execute_modern } from "../tls/platforms/windows/lsass.js";
import { nss_hpke_execute_windows } from "../ohttp/platforms/windows/nss_hpke_windows.js";
import { quiche_execute } from "../quic/platforms/windows/quiche_windows.js";
import { google_quiche_execute } from "../quic/platforms/windows/google_quiche_windows.js";
import { neqo_execute } from "../quic/platforms/windows/neqo_windows.js";
import { gotls_execute } from "../legacy/tls/platforms/windows/gotls_windows.js";
import { gotls_execute_modern } from "../tls/platforms/windows/gotls_windows.js";
import { isGoModule } from "../shared/go_binary_detection.js";
import { pollWindowsModules } from "../shared/windows_module_poll.js";
import { isLsassProcess, withSspiKeyHint } from "../shared/sspi_key_hint.js";
import { CHROMIUM_BORINGSSL_MODULES, chromium_boringssl_hook, hookElectronStyleExecutables } from "../shared/chromium_boringssl.js";


var plattform_name: Platform = PLATFORM_WINDOWS;

export const socket_library = "WS2_32.dll";

// libssl-NN.dll can be genuine OpenSSL/BoringSSL or LibreSSL — route by content.
// LibreSSL has no keylog callback / ssl_log_secret; keys come from its KDF
// functions. isLibreSslModule() checks the module for the "LibreSSL" version
// string before dispatching to the correct executor.
const libssl_dispatch = () => libresslAwareDispatch(
    use_modern ? libressl_execute_modern : libressl_execute,
    use_modern ? boring_execute_modern : boring_execute,
);

function hook_Windows_SSL_Libs(hookRegistry: HookRegistry, is_base_hook: boolean) {
    ssl_library_loader(plattform_name, hookRegistry, getModuleNames(), "Windows", is_base_hook, selected_protocols)
}

export function load_windows_hooking_agent() {
    hookRegistry.registerAll([
        // DLL names keep whatever case Windows recorded (SspiCli.dll, SSPICLI.DLL, ...), so
        // every pattern here must be case-insensitive.
        // TLS libraries (TLS protocol family — also covers QUIC and OHTTP below)
        // OpenSSL names its DLL libssl-<version><arch>.dll: libssl-3-x64.dll, libssl-1_1-x64.dll,
        // libssl-3-arm64.dll; only 32-bit x86 has no arch suffix (libssl-3.dll).
        // excludePathFilter is the exact complement of the next entry's
        // pathFilter. Without it C:\Python312\DLLs\libssl-3.dll matched BOTH,
        // and since ssl_library_loader invokes EVERY match, two executors
        // installed on the same module. (The next entry's name pattern is wider.)
        { platform: plattform_name, pattern: /^libssl-[0-9][\w.-]*\.dll$/i, hookFn: libssl_dispatch(), library: "OpenSSL/BoringSSL/LibreSSL", excludePathFilter: "python", libraryType: "openssl", protocol: "tls" },
        { platform: plattform_name, pattern: /^.*libssl.*\.dll$/i, hookFn: (use_modern ? ssl_python_execute_modern : ssl_python_execute), library: "Python OpenSSL", pathFilter: "python", libraryType: "openssl", protocol: "tls" },
        // Scan-only LibreSSL route (see linux.ts for rationale): findByLibraryType
        // picks this up for a module tlsLibHunter classifies as LibreSSL (e.g. a
        // statically linked curl.exe). Sentinel pattern never name-matches.
        { platform: plattform_name, pattern: /__libressl_scan_only__/, hookFn: (use_modern ? libressl_execute_modern : libressl_execute), library: "LibreSSL", libraryType: "libressl", protocol: "tls" },
        { platform: plattform_name, pattern: /^.*wolfssl.*\.dll$/i, hookFn: (use_modern ? wolfssl_execute_modern : wolfssl_execute), library: "WolfSSL", libraryType: "wolfssl", protocol: "tls" },
        { platform: plattform_name, pattern: /^.*libgnutls-[0-9]+\.dll$/i, hookFn: (use_modern ? gnutls_execute_modern : gnutls_execute), library: "GnuTLS", libraryType: "gnutls", protocol: "tls" },
        // NSPR's PR_Read/PR_Write live in (lib)nspr4.dll, or in nss3.dll when Firefox/Thunderbird
        // fold NSPR into it (MOZ_FOLD_LIBS). exportsNsprIo admits an nss3.dll only when it exports
        // PR_Read, so an unfolded build is hooked once, via its nspr4.dll.
        { platform: plattform_name, pattern: NSS_WINDOWS_MODULE_PATTERN, contentFilter: exportsNsprIo, hookFn: (use_modern ? nss_execute_modern : nss_execute), library: "NSS", libraryType: "nss", protocol: "tls" },
        { platform: plattform_name, pattern: /sspicli\.dll$/i, hookFn: withSspiKeyHint(use_modern ? sspi_execute_modern : sspi_execute), library: "SSPI", libraryType: "sspi", protocol: "tls" },
        { platform: plattform_name, pattern: /mbedTLS\.dll/i, hookFn: (use_modern ? mbedTLS_execute_modern : mbedTLS_execute), library: "mbedTLS", libraryType: "mbedtls", protocol: "tls" },
        { platform: plattform_name, pattern: /^.*cronet.*\.dll/i, hookFn: (use_modern ? cronet_execute_modern : cronet_execute), library: "Cronet", libraryType: "boringssl", protocol: "tls" },
        // BoringSSL statically linked into Chromium-family modules (CEF, Chrome/
        // Edge, Qt WebEngine). chrome.dll also matches the QUIC row below; the
        // loader invokes every match, so both install.
        ...CHROMIUM_BORINGSSL_MODULES.map((pattern) => (
            { platform: plattform_name, pattern, hookFn: chromium_boringssl_hook(false), library: "BoringSSL (Chromium)", libraryType: "boringssl" as const, protocol: "tls" as const }
        )),
        // Go crypto/tls: linked into the Go image itself — usually the .exe, under any name —
        // so it is found by content (Go's build-info blob at the start of .data,
        // shared/go_binary_detection.ts), not by name; c-shared Go DLLs likewise.
        { platform: plattform_name, pattern: /.*/, contentFilter: isGoModule, hookFn: (use_modern ? gotls_execute_modern : gotls_execute), library: "Go TLS", libraryType: "gotls", protocol: "tls" },
        { platform: plattform_name, pattern: /matrixSSL\.dll/i, hookFn: (use_modern ? matrixSSL_execute_modern : matrixSSL_execute), library: "MatrixSSL", libraryType: "matrixssl", protocol: "tls" },
        // OHTTP (NSS HPKE) — gated under the TLS family for `--protocol tls`. PK11_HPKE_* live in
        // (lib)nss3.dll whether or not NSPR is folded into it (was /^(nspr|NSPR)[0-9]*\.dll/, whose
        // *libnss* lookup never matched nss3.dll). Supplementary: a folded nss3.dll also matches the
        // NSS row above, and HPKE extracts no keys, so it must not claim the module's TLS coverage.
        { platform: plattform_name, pattern: NSS3_MODULE_NAME, hookFn: nss_hpke_execute_windows, library: "NSS HPKE (OHTTP)", protocol: "tls", libraryType: "nss_hpke", supplementary: true },
        // QUIC libraries — gated under the TLS family for `--protocol tls`
        { platform: plattform_name, pattern: /.*quiche\.dll/i, hookFn: quiche_execute, library: "Cloudflare QUICHE", libraryType: "quiche", protocol: "tls" },
        { platform: plattform_name, pattern: /chrome\.dll/i, hookFn: google_quiche_execute, library: "Google QUICHE (Chrome)", libraryType: "google_quiche", protocol: "tls", supplementary: true },
        { platform: plattform_name, pattern: /.*xul\.dll/i, hookFn: neqo_execute, library: "Mozilla Neqo (Firefox HTTP/3)", libraryType: "neqo", protocol: "tls", supplementary: true },
        // Hooks contributed by optional units (e.g. the public RC4 key-capture
        // unit under `--protocol rc4`: BCrypt/CryptoAPI/OpenSSL RC4_set_key).
        // Empty when no unit registered.
        ...collectContributedHooks(),
    ]);

    hook_Windows_SSL_Libs(hookRegistry, true);
    // Electron apps carry BoringSSL inside their own (arbitrarily named) .exe.
    hookElectronStyleExecutables(Process.enumerateModules(), false);
    const windowsLoaderConfig = {
        platform: plattform_name,
        platformLabel: "Windows",
        resolveViaApi: "exports:KERNELBASE.dll!*LoadLibraryExW",
        functionName: "LoadLibraryExW",
        moduleFromRetval: true,
        // Resolve the module path in the LoadLibraryExW onLeave (as Linux already
        // does). Without it `modulePath` is undefined on the dynamic-load path and
        // `_isExcluded` fails closed for every path-filtered hook — so the
        // "Python OpenSSL" entry above (pathFilter "python") could never install
        // for a libssl loaded after attach, which is exactly how Python's `_ssl`
        // pulls it in. Composes with `moduleFromRetval`: the name comes from
        // ModuleMap(retval) first, then the path lookup runs on that name inside
        // hookDynamicLoader's try/catch, so an unresolvable module degrades to
        // "no path" instead of throwing inside the loader hook.
        extractModulePath: true,
    };
    installOhttpHooks(plattform_name, hookRegistry, getModuleNames(), "Windows", windowsLoaderConfig);
    processScanResults(scan_results, plattform_name, true, selected_protocols);
    hookDynamicLoader({
        ...windowsLoaderConfig,
        onMatchExtra: () => {
            log("\n[*] Remember to hook the default SSL provider for the Windows API you have to hook lsass.exe\n");
        },
    }, hookRegistry, getModuleNames(), false, selected_protocols);
    // Independent of the loader hook, which load_windows_lsass_agent() may have installed first.
    if (!isLsassProcess()) {
        pollWindowsModules(names => ssl_library_loader(plattform_name, hookRegistry, names, "Windows", false, selected_protocols));
    }
}

export function load_windows_lsass_agent() {
    devlog("Loading Windows LSASS agent...");
    hookRegistry.registerAll([
        // LSASS NCrypt: pinned to legacy on both paths (ignores use_modern).
        // The modern def (createLsassDefinition -> installNcryptKeylogHooks) now
        // has full parity, including the per-thread client-random state machine
        // that correlates SslGenerateMasterKey/SslImportMasterKey across NCrypt
        // callbacks; legacy stays the pinned, verified path for the out-of-process
        // lsass.exe session. lsass_execute_modern kept imported for the eventual switch.
        { platform: plattform_name, pattern: /ncrypt*\.dll/i, hookFn: lsass_execute, library: "LSASS NCrypt" },
        // Same identity (hookRowTag) as the row in load_windows_hooking_agent: when both agents run in
        // one process (Python API default), only one of the two may hook SSPI.
        { platform: plattform_name, pattern: /sspicli\.dll$/i, hookFn: withSspiKeyHint(use_modern ? sspi_execute_modern : sspi_execute), library: "SSPI", libraryType: "sspi", protocol: "tls" },
    ]);

    hook_Windows_SSL_Libs(hookRegistry, true);
    hookDynamicLoader({
        platform: plattform_name,
        platformLabel: "Windows",
        resolveViaApi: "exports:KERNELBASE.dll!*LoadLibraryExW",
        functionName: "LoadLibraryExW",
        moduleFromRetval: true,
        onMatchExtra: () => {
            log("\n[*] Remember to hook the default SSL provider for the Windows API you have to hook lsass.exe\n");
        },
    }, hookRegistry, getModuleNames(), false, selected_protocols);

}