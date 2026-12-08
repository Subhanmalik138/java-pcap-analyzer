package com.subhanmalik.pcap;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * Reads classic pcap files (libpcap format, not pcapng).
 *
 * <p>Handles all four magic numbers: microsecond and nanosecond timestamp
 * resolution, in both byte orders. Throws {@link PcapException} on a bad
 * magic, a short global header, or a truncated packet record — a capture
 * with a corrupt record is reported, not silently skipped.
 */
public final class PcapReader {
    private static final int GLOBAL_HEADER_LEN = 24;
    private static final int RECORD_HEADER_LEN = 16;

    private PcapReader() {
    }

    public static Capture readFile(Path path) {
        try {
            return readAll(Files.readAllBytes(path));
        } catch (IOException e) {
            throw new PcapException("cannot read capture file: " + path, e);
        }
    }

    public static Capture readAll(byte[] bytes) {
        if (bytes.length < GLOBAL_HEADER_LEN) {
            throw new PcapException(
                    "file too short for a pcap global header: " + bytes.length + " bytes");
        }

        boolean littleEndian;
        boolean nano;
        // Magic is compared on raw bytes, before any byte-order assumption.
        if (bytes[0] == (byte) 0xD4 && bytes[1] == (byte) 0xC3
                && bytes[2] == (byte) 0xB2 && bytes[3] == (byte) 0xA1) {
            littleEndian = true;
            nano = false;
        } else if (bytes[0] == (byte) 0xA1 && bytes[1] == (byte) 0xB2
                && bytes[2] == (byte) 0xC3 && bytes[3] == (byte) 0xD4) {
            littleEndian = false;
            nano = false;
        } else if (bytes[0] == (byte) 0x4D && bytes[1] == (byte) 0x3C
                && bytes[2] == (byte) 0xB2 && bytes[3] == (byte) 0xA1) {
            littleEndian = true;
            nano = true;
        } else if (bytes[0] == (byte) 0xA1 && bytes[1] == (byte) 0xB2
                && bytes[2] == (byte) 0x3C && bytes[3] == (byte) 0x4D) {
            littleEndian = false;
            nano = true;
        } else {
            throw new PcapException(String.format(
                    "not a pcap file: bad magic 0x%02X%02X%02X%02X "
                            + "(expected A1B2C3D4 / D4C3B2A1 / A1B23C4D / 4D3CB2A1)",
                    bytes[0], bytes[1], bytes[2], bytes[3]));
        }

        ByteReader r = new ByteReader(bytes, littleEndian);
        r.skip(4); // magic
        int major = r.u16();
        int minor = r.u16();
        if (major != 2 || minor != 4) {
            throw new PcapException(
                    "unsupported pcap version " + major + "." + minor + " (expected 2.4)");
        }
        r.skip(8); // thiszone + sigfigs (obsolete, ignored)
        r.u32(); // snaplen
        int linkType = (int) r.u32();

        List<RawPacket> packets = new ArrayList<>();
        int index = 0;
        while (r.remaining() > 0) {
            if (r.remaining() < RECORD_HEADER_LEN) {
                throw new PcapException(
                        "truncated packet header at packet " + index
                                + ": " + r.remaining() + " bytes left, need 16");
            }
            long tsSec = r.u32();
            long tsFrac = r.u32();
            long inclLen = r.u32();
            long origLen = r.u32();
            if (inclLen > r.remaining()) {
                throw new PcapException(
                        "truncated packet data at packet " + index
                                + ": header claims " + inclLen + " bytes, "
                                + r.remaining() + " remain");
            }
            if (inclLen > Integer.MAX_VALUE || origLen > Integer.MAX_VALUE) {
                throw new PcapException("packet " + index + " length overflows 32-bit int");
            }
            byte[] data = r.bytes((int) inclLen);
            long nanos = nano ? tsFrac : tsFrac * 1_000L;
            packets.add(new RawPacket(index, tsSec, nanos, (int) inclLen, (int) origLen, data));
            index++;
        }
        return new Capture(linkType, nano, packets);
    }
}
