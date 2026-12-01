// agent/shared/frida_features.ts
//
// Named capability flags for the Frida runtime the agent is loaded into. friTap must
// keep working on old Frida 17.x runtimes while using better behaviour on newer ones,
// so every new-vs-old branch reads a flag from fridaFeatures() instead of comparing
// versions inline. An unknown or unparseable version turns every version-derived flag
// off: the conservative answer is the old behaviour.
//
// parseFridaVersion() and featuresFromVersion() are pure and unit-tested;
// fridaFeatures() is the device glue (reads Frida.version once and caches).

export interface FridaVersion {
    major: number;
    minor: number;
    patch: number;
}

export interface FridaFeatures {
    /** Interceptor transactions are per-thread: a hook is live when attach() returns (17.28.0). */
    readonly hooksLiveOnAttach: boolean;
    /** attachModuleObserver's onAdded replay no longer deadlocks against hooks (17.28.0). */
    readonly observerReplaySafe: boolean;
    /** Memory.scan accepts a pattern starting with a wildcard byte; <= 17.15 rejects it (17.16.0). */
    readonly leadingWildcardPatterns: boolean;
    /** Process.attachModuleObserver exists (feature-detected, not version-derived). */
    readonly moduleObserver: boolean;
}

const PER_THREAD_INTERCEPTOR_TRANSACTIONS: FridaVersion = { major: 17, minor: 28, patch: 0 };
const OBSERVER_REPLAY_WITHOUT_DEADLOCK: FridaVersion = { major: 17, minor: 28, patch: 0 };
const LEADING_WILDCARD_SCAN_PATTERNS: FridaVersion = { major: 17, minor: 16, patch: 0 };

/** "17.28.1", "17.28.1-dev.3" or "17.28" as numbers; null when it is not a version. */
export function parseFridaVersion(version: string): FridaVersion | null {
    if (typeof version !== "string") return null;
    const match = /^\s*(\d+)\.(\d+)(?:\.(\d+))?(?:[-+~][0-9A-Za-z.\-+~]*)?\s*$/.exec(version);
    if (match === null) return null;
    return { major: Number(match[1]), minor: Number(match[2]), patch: Number(match[3] ?? 0) };
}

function isAtLeast(version: FridaVersion | null, minimum: FridaVersion): boolean {
    if (version === null) return false;
    if (version.major !== minimum.major) return version.major > minimum.major;
    if (version.minor !== minimum.minor) return version.minor > minimum.minor;
    return version.patch >= minimum.patch;
}

/** Frozen capability flags for a Frida version string (`moduleObserver` is passed in). */
export function featuresFromVersion(version: string, moduleObserver = false): FridaFeatures {
    const parsed = parseFridaVersion(version);
    return Object.freeze({
        hooksLiveOnAttach: isAtLeast(parsed, PER_THREAD_INTERCEPTOR_TRANSACTIONS),
        observerReplaySafe: isAtLeast(parsed, OBSERVER_REPLAY_WITHOUT_DEADLOCK),
        leadingWildcardPatterns: isAtLeast(parsed, LEADING_WILDCARD_SCAN_PATTERNS),
        moduleObserver,
    });
}

let cachedFeatures: FridaFeatures | null = null;

function runtimeFridaVersion(): string {
    try {
        const version = (globalThis as any).Frida?.version;
        return typeof version === "string" ? version : "";
    } catch (_) {
        return "";
    }
}

function runtimeHasModuleObserver(): boolean {
    try {
        return typeof (globalThis as any).Process?.attachModuleObserver === "function";
    } catch (_) {
        return false;
    }
}

/** Capability flags of the running Frida, computed on first use and cached. */
export function fridaFeatures(): FridaFeatures {
    if (cachedFeatures === null) {
        cachedFeatures = featuresFromVersion(runtimeFridaVersion(), runtimeHasModuleObserver());
    }
    return cachedFeatures;
}

/** Test-only: forget the cached flags so the next fridaFeatures() call recomputes. */
export function resetFridaFeaturesForTests(): void {
    cachedFeatures = null;
}
