package com.subhanmalik.pcap;

import java.util.Arrays;

/**
 * A cursor over a byte array that reads unsigned integers in either byte
 * order. File-level fields (pcap headers) honour the capture's byte order,
 * while network headers always use big-endian accessors.
 */
public final class ByteReader {
    private final byte[] data;
    private final boolean littleEndian;
    private int pos;

    public ByteReader(byte[] data, boolean littleEndian) {
        this.data = data;
        this.littleEndian = littleEndian;
    }

    public int remaining() {
        return data.length - pos;
    }

    public int position() {
        return pos;
    }

    public void skip(int n) {
        pos += n;
    }

    public int u8() {
        return data[pos++] & 0xFF;
    }

    /** Unsigned 16-bit integer in the file's byte order. */
    public int u16() {
        int a = u8();
        int b = u8();
        return littleEndian ? (b << 8) | a : (a << 8) | b;
    }

    /** Unsigned 32-bit integer in the file's byte order. */
    public long u32() {
        long a = u8();
        long b = u8();
        long c = u8();
        long d = u8();
        return littleEndian ? (d << 24) | (c << 16) | (b << 8) | a
                            : (a << 24) | (b << 16) | (c << 8) | d;
    }

    /** Unsigned 16-bit integer in network byte order (big-endian). */
    public int u16be() {
        return (u8() << 8) | u8();
    }

    /** Unsigned 32-bit integer in network byte order (big-endian). */
    public long u32be() {
        return ((long) u8() << 24) | ((long) u8() << 16) | ((long) u8() << 8) | u8();
    }

    public byte[] bytes(int n) {
        byte[] out = Arrays.copyOfRange(data, pos, pos + n);
        pos += n;
        return out;
    }

    /** Peek at a byte at an absolute offset without moving the cursor. */
    public int peekU8(int offset) {
        return data[offset] & 0xFF;
    }
}
