// agent/shared/sspi_key_hint.ts
//
// Schannel keeps its TLS keys in lsass.exe, so hooking SSPI in the target yields plaintext
// (-p) but no keys. Without this hint a `-k` run reports "SspiCli.dll will be hooked" and
// then writes an empty keylog (fkie-cad/friTap#71).

import { log } from "../util/log.js";
import { ModuleHookingType } from "./shared_structures.js";
import { experimental, pcap_enabled } from "../fritap_agent.js";

/** Whether the agent runs inside lsass.exe itself (friTap's LSASS session). */
export function isLsassProcess(): boolean {
    return /^lsass\.exe$/i.test(Process.mainModule?.name ?? "");
}

/** `hookFn`, preceded by the hint when the run attaches no SSPI hook in this process. */
export function withSspiKeyHint(hookFn: ModuleHookingType): ModuleHookingType {
    return (moduleName, isBaseHook) => {
        if (!pcap_enabled && !experimental && !isLsassProcess()) {
            log(`${moduleName}: Schannel keeps its TLS keys in lsass.exe, not in this process. ` +
                "They come from friTap's LSASS hook (needs administrator, disabled by -nl); use -p to capture the plaintext here.");
        }
        return hookFn(moduleName, isBaseHook);
    };
}
