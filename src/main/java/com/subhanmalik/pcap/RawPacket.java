package com.subhanmalik.pcap;

/** One raw packet record from a pcap file, before protocol decoding. */
public record RawPacket(
        int index,
        long timestampSec,
        long timestampNanos,
        int capturedLen,
        int originalLen,
        byte[] data) {

    /** True when the capture truncated this packet (captured < original). */
    public boolean isTruncated() {
        return capturedLen < originalLen;
    }
}
