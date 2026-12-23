// Test-only: the TLS rows of agent/platforms/windows.ts, captured from the real loaders instead
// of registered. Import AFTER agent/shared/frida-test-stubs.ts and the agent entry.

import { hookRegistry } from "../../shared/registry.js";
import { load_windows_hooking_agent, load_windows_lsass_agent } from "../windows.js";

/** Rows of the target agent and of the lsass agent, in registration order. */
export function windowsTlsRows(): any[] {
    const rows: any[] = [];
    (hookRegistry as any).registerAll = (regs: any[]) => { rows.push(...regs); };
    try {
        load_windows_hooking_agent();
        load_windows_lsass_agent();
    } finally {
        delete (hookRegistry as any).registerAll;   // back to HookRegistry.prototype.registerAll
    }
    return rows.filter((row) => (row.protocol ?? "tls") === "tls");   // without the RC4 rows
}
