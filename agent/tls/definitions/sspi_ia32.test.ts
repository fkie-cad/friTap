// SecBuffer walks in a 32-bit process (ia32 / WOW64, fkie-cad/friTap#72): the
// array stride is 12 bytes there, so a hardcoded 16 misses the data buffer.
//
// Run: npm run test:agent

import { before, test } from "node:test";
import assert from "node:assert/strict";
import "../../shared/frida-test-stubs.js";

const SECBUFFER_TYPE_DATA = 1;
const SECBUFFER_TYPE_TOKEN = 2;
const MODULE = "SspiCli.dll";

let call: any, take: any, addr: any;
let createSspiDefinition: any, SSPI_Windows: any, parseSecBuffers: any;
let SSPI_ADDRESSES: any;

before(async () => {
    // The stride is read when the agent modules load (the fakes load them too),
    // so set the pointer size before any of these imports.
    (globalThis as any).Process.pointerSize = 4;
    const fakes = await import("../../shared/write_hook_fakes.js");
    ({ call, take, addr } = fakes);
    fakes.installFakes();
    SSPI_ADDRESSES = { [MODULE]: { DecryptMessage: addr("decrypt"), EncryptMessage: addr("encrypt") } };
    ({ createSspiDefinition } = await import("./sspi.js"));
    ({ SSPI_Windows } = await import("../../legacy/tls/platforms/windows/sspi.js"));
    ({ parseSecBuffers } = await import("../../rc4/libs/rc4_memscan.js"));
});

/** Readable 32-bit memory: every pointer is a 4-byte offset into `mem`. */
function pointerInto(mem: Buffer, base: number): any {
    return {
        isNull: () => base === 0,
        add: (offset: number) => pointerInto(mem, base + offset),
        readU32: () => mem.readUInt32LE(base),
        readULong: () => mem.readUInt32LE(base),
        readPointer: () => pointerInto(mem, mem.readUInt32LE(base)),
        readByteArray: (n: number) => new Uint8Array(mem.subarray(base, base + n)).buffer,
    };
}

/** A SecBufferDesc laid out as ia32 Windows does: 12-byte header, 12-byte SecBuffers. */
function secBufferDesc(buffers: Array<{ type: number; data: string }>): any {
    const mem = Buffer.alloc(512);
    const desc = 16, array = 32;
    let data = 256;
    mem.writeUInt32LE(buffers.length, desc + 4);
    mem.writeUInt32LE(array, desc + 8);
    buffers.forEach((buffer, i) => {
        const at = array + i * 12;
        mem.writeUInt32LE(buffer.data.length, at);
        mem.writeUInt32LE(buffer.type, at + 4);
        mem.writeUInt32LE(data, at + 8);
        data += mem.write(buffer.data, data, "latin1");
    });
    return pointerInto(mem, desc);
}

function message(data: string): any {
    return secBufferDesc([
        { type: SECBUFFER_TYPE_TOKEN, data: "hdr" },
        { type: SECBUFFER_TYPE_DATA, data },
        { type: SECBUFFER_TYPE_TOKEN, data: "trailer" },
    ]);
}

function replayDecryptAndEncrypt(): void {
    call("decrypt", [addr("ctx"), message("inbound")], 0);
    call("encrypt", [addr("ctx"), 0, message("outbound")], 0);
}

test("legacy SSPI_Windows on ia32: captures the data buffer in both directions", () => {
    // Without the constructor, which resolves real exports.
    const hooker = Object.create(SSPI_Windows.prototype);
    hooker.addresses = SSPI_ADDRESSES;
    hooker.module_name = MODULE;
    hooker.install_plaintext_read_hook();
    hooker.install_plaintext_write_hook();
    replayDecryptAndEncrypt();
    assert.deepEqual(take(), ["inbound", "outbound"]);
});

test("modern SSPI definition on ia32: captures the data buffer in both directions", () => {
    createSspiDefinition().keylog.install(SSPI_ADDRESSES, MODULE, {}, false);
    replayDecryptAndEncrypt();
    assert.deepEqual(take(), ["inbound", "outbound"]);
});

test("RC4 memory scan on ia32: reads every SecBuffer", () => {
    const buffers = parseSecBuffers(message("cipher"));
    assert.deepEqual(buffers.map((b: any) => [b.cb, b.type]),
        [[3, SECBUFFER_TYPE_TOKEN], [6, SECBUFFER_TYPE_DATA], [7, SECBUFFER_TYPE_TOKEN]]);
});
