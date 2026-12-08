package com.subhanmalik.pcap;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * One-pass statistics over decoded packets, plus a 5-tuple flow table.
 * Flows are keyed by (protocol, src ip:port, dst ip:port) as first seen —
 * the table is a summary, not a stateful connection tracker.
 */
public final class Analyzer {

    private Analyzer() {
    }

    /** Aggregate counters and rankings for a packet list. */
    public static final class Stats {
        public final int totalPackets;
        public final long totalBytes; // sum of original (on-the-wire) lengths
        public final long totalCapturedBytes;
        public final int malformedCount;
        public final int truncatedCount;
        public final double firstTimestamp;
        public final double lastTimestamp;
        public final int minPacketSize;
        public final int maxPacketSize;
        public final Map<String, Long> protocolCounts; // insertion order = first seen
        public final Map<String, Long> etherTypeCounts;
        public final Map<String, Long> tcpFlagCounts;
        public final List<Map.Entry<String, Long>> topTalkers; // src IP -> packets
        public final List<Map.Entry<String, Long>> topPorts; // dst port -> packets

        private Stats(int totalPackets, long totalBytes, long totalCapturedBytes,
                      int malformedCount, int truncatedCount,
                      double firstTimestamp, double lastTimestamp,
                      int minPacketSize, int maxPacketSize,
                      Map<String, Long> protocolCounts, Map<String, Long> etherTypeCounts,
                      Map<String, Long> tcpFlagCounts,
                      List<Map.Entry<String, Long>> topTalkers,
                      List<Map.Entry<String, Long>> topPorts) {
            this.totalPackets = totalPackets;
            this.totalBytes = totalBytes;
            this.totalCapturedBytes = totalCapturedBytes;
            this.malformedCount = malformedCount;
            this.truncatedCount = truncatedCount;
            this.firstTimestamp = firstTimestamp;
            this.lastTimestamp = lastTimestamp;
            this.minPacketSize = minPacketSize;
            this.maxPacketSize = maxPacketSize;
            this.protocolCounts = protocolCounts;
            this.etherTypeCounts = etherTypeCounts;
            this.tcpFlagCounts = tcpFlagCounts;
            this.topTalkers = topTalkers;
            this.topPorts = topPorts;
        }

        /** Capture duration in seconds (0 when fewer than two packets). */
        public double durationSeconds() {
            return totalPackets < 2 ? 0 : lastTimestamp - firstTimestamp;
        }

        public double averagePacketSize() {
            return totalPackets == 0 ? 0 : (double) totalBytes / totalPackets;
        }
    }

    /** One 5-tuple flow (TCP/UDP only), summarised over the whole capture. */
    public static final class Flow {
        public final String protocol;
        public final String srcIp;
        public final int srcPort;
        public final String dstIp;
        public final int dstPort;
        public final long packets;
        public final long bytes;
        public final double firstSeen;
        public final double lastSeen;

        Flow(String protocol, String srcIp, int srcPort, String dstIp, int dstPort,
             long packets, long bytes, double firstSeen, double lastSeen) {
            this.protocol = protocol;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.packets = packets;
            this.bytes = bytes;
            this.firstSeen = firstSeen;
            this.lastSeen = lastSeen;
        }

        public double durationSeconds() {
            return lastSeen - firstSeen;
        }
    }

    public static Stats analyze(List<Packet> packets) {
        Map<String, Long> protocols = new LinkedHashMap<>();
        Map<String, Long> etherTypes = new LinkedHashMap<>();
        Map<String, Long> tcpFlags = new LinkedHashMap<>();
        Map<String, Long> talkers = new HashMap<>();
        Map<String, Long> ports = new HashMap<>();

        long totalBytes = 0;
        long totalCaptured = 0;
        int malformed = 0;
        int truncated = 0;
        int minSize = Integer.MAX_VALUE;
        int maxSize = 0;
        double first = Double.MAX_VALUE;
        double last = Double.MIN_VALUE;

        for (Packet p : packets) {
            totalBytes += p.originalLen;
            totalCaptured += p.capturedLen;
            if (p.malformed != null) {
                malformed++;
            }
            if (p.truncated) {
                truncated++;
            }
            minSize = Math.min(minSize, p.originalLen);
            maxSize = Math.max(maxSize, p.originalLen);
            double ts = p.timestampSeconds();
            first = Math.min(first, ts);
            last = Math.max(last, ts);

            protocols.merge(p.protocolName(), 1L, Long::sum);
            if (p.etherType != -1) {
                etherTypes.merge(String.format("0x%04x", p.etherType), 1L, Long::sum);
            }
            if (p.isTcp()) {
                for (String flag : p.tcpFlagString().split(",", -1)) {
                    if (!flag.isEmpty()) {
                        tcpFlags.merge(flag, 1L, Long::sum);
                    }
                }
            }
            if (p.srcIp != null) {
                talkers.merge(p.srcIp, 1L, Long::sum);
            }
            if (p.dstPort != -1) {
                ports.merge(String.valueOf(p.dstPort), 1L, Long::sum);
            }
        }

        return new Stats(
                packets.size(), totalBytes, totalCaptured, malformed, truncated,
                packets.isEmpty() ? 0 : first, packets.isEmpty() ? 0 : last,
                packets.isEmpty() ? 0 : minSize, maxSize,
                protocols, etherTypes, tcpFlags,
                topN(talkers, 10), topN(ports, 10));
    }

    /** TCP/UDP flows sorted by bytes, descending. */
    public static List<Flow> flows(List<Packet> packets) {
        Map<String, FlowAcc> acc = new LinkedHashMap<>();
        for (Packet p : packets) {
            if (!p.isTcp() && !p.isUdp()) {
                continue;
            }
            String key = p.protocolName() + "|" + p.srcIp + ":" + p.srcPort
                    + "|" + p.dstIp + ":" + p.dstPort;
            FlowAcc a = acc.get(key);
            double ts = p.timestampSeconds();
            if (a == null) {
                acc.put(key, new FlowAcc(p.protocolName(), p.srcIp, p.srcPort,
                        p.dstIp, p.dstPort, 1, p.originalLen, ts, ts));
            } else {
                a.packets++;
                a.bytes += p.originalLen;
                a.lastSeen = Math.max(a.lastSeen, ts);
            }
        }
        List<Flow> out = new ArrayList<>();
        for (FlowAcc a : acc.values()) {
            out.add(new Flow(a.protocol, a.srcIp, a.srcPort, a.dstIp, a.dstPort,
                    a.packets, a.bytes, a.firstSeen, a.lastSeen));
        }
        out.sort(Comparator.comparingLong((Flow f) -> f.bytes).reversed());
        return out;
    }

    private static List<Map.Entry<String, Long>> topN(Map<String, Long> counts, int n) {
        List<Map.Entry<String, Long>> entries = new ArrayList<>(counts.entrySet());
        entries.sort(Map.Entry.<String, Long>comparingByValue().reversed());
        return entries.subList(0, Math.min(n, entries.size()));
    }

    private static final class FlowAcc {
        final String protocol;
        final String srcIp;
        final int srcPort;
        final String dstIp;
        final int dstPort;
        long packets;
        long bytes;
        final double firstSeen;
        double lastSeen;

        FlowAcc(String protocol, String srcIp, int srcPort, String dstIp, int dstPort,
                long packets, long bytes, double firstSeen, double lastSeen) {
            this.protocol = protocol;
            this.srcIp = srcIp;
            this.srcPort = srcPort;
            this.dstIp = dstIp;
            this.dstPort = dstPort;
            this.packets = packets;
            this.bytes = bytes;
            this.firstSeen = firstSeen;
            this.lastSeen = lastSeen;
        }
    }
}
