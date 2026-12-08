package com.subhanmalik.pcap;

import java.util.List;

/** A parsed pcap file: its link-layer type and every packet record it holds. */
public record Capture(int linkType, boolean nanoResolution, List<RawPacket> packets) {

    /** Human-readable name for the capture's link-layer type, or "unknown". */
    public String linkTypeName() {
        return switch (linkType) {
            case 0 -> "BSD loopback";
            case 1 -> "Ethernet";
            case 12, 101 -> "Raw IP";
            case 113 -> "Linux cooked capture v1";
            default -> "unknown (" + linkType + ")";
        };
    }
}
