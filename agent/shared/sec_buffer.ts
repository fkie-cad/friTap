// SSPI SecBuffer { ULONG cbBuffer; ULONG BufferType; PVOID pvBuffer; }:
// 16 bytes in a 64-bit process, 12 in a 32-bit one (including WOW64).
export const SECBUFFER_STRIDE = Process.pointerSize === 8 ? 16 : 12;
