// Unit tests for the Frida capability flags (shared/frida_features.ts).
//
// Run: npm run test:agent

import { test } from "node:test";
import assert from "node:assert/strict";
import "./frida-test-stubs.js";

import {
    parseFridaVersion, featuresFromVersion, fridaFeatures, resetFridaFeaturesForTests,
} from "./frida_features.js";

test("parses a plain major.minor.patch version", () => {
    assert.deepEqual(parseFridaVersion("17.28.1"), { major: 17, minor: 28, patch: 1 });
});

test("tolerates -dev / prerelease / build suffixes and surrounding whitespace", () => {
    assert.deepEqual(parseFridaVersion("17.28.0-dev.3"), { major: 17, minor: 28, patch: 0 });
    assert.deepEqual(parseFridaVersion("17.16.0-rc1"), { major: 17, minor: 16, patch: 0 });
    assert.deepEqual(parseFridaVersion("17.15.2+g1234abc"), { major: 17, minor: 15, patch: 2 });
    assert.deepEqual(parseFridaVersion(" 17.27.5\n"), { major: 17, minor: 27, patch: 5 });
});

test("a missing patch component reads as 0", () => {
    assert.deepEqual(parseFridaVersion("17.28"), { major: 17, minor: 28, patch: 0 });
});

test("returns null on garbage", () => {
    for (const bad of ["", "garbage", "17", "v17.28.1", "17.x.1", "17.28.1.4", "17..1", "-17.28.1", "17.28.1 dev"]) {
        assert.equal(parseFridaVersion(bad), null, bad);
    }
    assert.equal(parseFridaVersion(undefined as any), null);
    assert.equal(parseFridaVersion(17.28 as any), null);
});

test("hooksLiveOnAttach and observerReplaySafe switch on at 17.28.0", () => {
    for (const old of ["17.27.99", "17.27.5", "17.0.0", "16.99.99"]) {
        const f = featuresFromVersion(old);
        assert.equal(f.hooksLiveOnAttach, false, old);
        assert.equal(f.observerReplaySafe, false, old);
    }
    for (const fresh of ["17.28.0", "17.28.0-dev.1", "17.28.1", "17.29.0", "18.0.0"]) {
        const f = featuresFromVersion(fresh);
        assert.equal(f.hooksLiveOnAttach, true, fresh);
        assert.equal(f.observerReplaySafe, true, fresh);
    }
});

test("leadingWildcardPatterns switches on at 17.16.0", () => {
    for (const old of ["17.15.99", "17.15.2", "17.0.0", "16.7.19"]) {
        assert.equal(featuresFromVersion(old).leadingWildcardPatterns, false, old);
    }
    for (const fresh of ["17.16.0", "17.16.0-dev.2", "17.27.5", "18.0.0"]) {
        assert.equal(featuresFromVersion(fresh).leadingWildcardPatterns, true, fresh);
    }
});

test("an unknown version turns every version flag off (old behaviour)", () => {
    for (const unknown of ["", "garbage", "17"]) {
        const f = featuresFromVersion(unknown, true);
        assert.equal(f.hooksLiveOnAttach, false, unknown);
        assert.equal(f.observerReplaySafe, false, unknown);
        assert.equal(f.leadingWildcardPatterns, false, unknown);
        assert.equal(f.moduleObserver, true, "moduleObserver is feature-detected, not version-derived");
    }
});

test("moduleObserver comes from the caller, not the version", () => {
    assert.equal(featuresFromVersion("17.28.1").moduleObserver, false);
    assert.equal(featuresFromVersion("17.0.0", true).moduleObserver, true);
});

test("the returned flags are frozen", () => {
    const f = featuresFromVersion("17.28.1");
    assert.ok(Object.isFrozen(f));
    assert.throws(() => { (f as any).hooksLiveOnAttach = false; });
});

test("fridaFeatures reads Frida.version and attachModuleObserver once, then caches", () => {
    const G = globalThis as any;
    const savedFrida = G.Frida;
    const savedObserver = G.Process.attachModuleObserver;
    try {
        G.Frida = { version: "17.28.1" };
        G.Process.attachModuleObserver = () => ({ detach() {} });
        resetFridaFeaturesForTests();
        const first = fridaFeatures();
        assert.equal(first.hooksLiveOnAttach, true);
        assert.equal(first.moduleObserver, true);

        G.Frida = { version: "17.15.0" };
        delete G.Process.attachModuleObserver;
        assert.equal(fridaFeatures(), first, "cached after the first call");

        resetFridaFeaturesForTests();
        const second = fridaFeatures();
        assert.equal(second.hooksLiveOnAttach, false);
        assert.equal(second.leadingWildcardPatterns, false);
        assert.equal(second.moduleObserver, false);
    } finally {
        G.Frida = savedFrida;
        if (savedObserver === undefined) delete G.Process.attachModuleObserver;
        else G.Process.attachModuleObserver = savedObserver;
        resetFridaFeaturesForTests();
    }
});

test("fridaFeatures without a Frida global is conservative", () => {
    const G = globalThis as any;
    const savedFrida = G.Frida;
    try {
        delete G.Frida;
        resetFridaFeaturesForTests();
        const f = fridaFeatures();
        assert.equal(f.hooksLiveOnAttach, false);
        assert.equal(f.observerReplaySafe, false);
        assert.equal(f.leadingWildcardPatterns, false);
    } finally {
        G.Frida = savedFrida;
        resetFridaFeaturesForTests();
    }
});
