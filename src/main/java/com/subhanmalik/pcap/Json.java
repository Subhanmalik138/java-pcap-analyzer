package com.subhanmalik.pcap;

import java.util.List;
import java.util.Map;

/**
 * Minimal hand-rolled JSON writer (no dependencies): renders stats, packet
 * lists and flow tables for {@code --json} output.
 */
public final class Json {

    private Json() {
    }

    public static String escape(String s) {
        if (s == null) {
            return "null";
        }
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                case '\b' -> sb.append("\\b");
                case '\f' -> sb.append("\\f");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.append('"').toString();
    }

    private static String strOrNull(String s) {
        return s == null ? "null" : escape(s);
    }

    private static String intOrNull(int v) {
        return v == -1 ? "null" : String.valueOf(v);
    }

    /** Renders a double as a plain decimal (never scientific notation). */
    private static String num(double v) {
        return String.format(java.util.Locale.ROOT, "%.6f", v);
    }

    private static String countsJson(Map<String, Long> counts) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Long> e : counts.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append(escape(e.getKey())).append(':').append(e.getValue());
        }
        return sb.append('}').toString();
    }

    private static String topJson(List<Map.Entry<String, Long>> entries) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < entries.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"key\":").append(escape(entries.get(i).getKey()))
                    .append(",\"packets\":").append(entries.get(i).getValue()).append('}');
        }
        return sb.append(']').toString();
    }

    public static String stats(Analyzer.Stats s) {
        return "{"
                + "\"total_packets\":" + s.totalPackets
                + ",\"total_bytes\":" + s.totalBytes
                + ",\"total_captured_bytes\":" + s.totalCapturedBytes
                + ",\"malformed_packets\":" + s.malformedCount
                + ",\"truncated_packets\":" + s.truncatedCount
                + ",\"first_timestamp\":" + num(s.firstTimestamp)
                + ",\"last_timestamp\":" + num(s.lastTimestamp)
                + ",\"duration_seconds\":" + num(s.durationSeconds())
                + ",\"min_packet_size\":" + s.minPacketSize
                + ",\"max_packet_size\":" + s.maxPacketSize
                + ",\"average_packet_size\":" + num(s.averagePacketSize())
                + ",\"protocols\":" + countsJson(s.protocolCounts)
                + ",\"ether_types\":" + countsJson(s.etherTypeCounts)
                + ",\"tcp_flags\":" + countsJson(s.tcpFlagCounts)
                + ",\"top_talkers\":" + topJson(s.topTalkers)
                + ",\"top_destination_ports\":" + topJson(s.topPorts)
                + "}";
    }

    public static String packet(Packet p) {
        return "{"
                + "\"index\":" + p.index
                + ",\"timestamp\":" + num(p.timestampSeconds())
                + ",\"captured_length\":" + p.capturedLen
                + ",\"original_length\":" + p.originalLen
                + ",\"truncated\":" + p.truncated
                + ",\"src_mac\":" + strOrNull(p.srcMac)
                + ",\"dst_mac\":" + strOrNull(p.dstMac)
                + ",\"vlan_id\":" + intOrNull(p.vlanId)
                + ",\"ether_type\":" + intOrNull(p.etherType)
                + ",\"ip_version\":" + (p.ipVersion == 0 ? "null" : p.ipVersion)
                + ",\"src_ip\":" + strOrNull(p.srcIp)
                + ",\"dst_ip\":" + strOrNull(p.dstIp)
                + ",\"ip_protocol\":" + intOrNull(p.ipProtocol)
                + ",\"protocol\":" + escape(p.protocolName())
                + ",\"ttl\":" + intOrNull(p.ttl)
                + ",\"src_port\":" + intOrNull(p.srcPort)
                + ",\"dst_port\":" + intOrNull(p.dstPort)
                + ",\"tcp_flags\":" + escape(p.tcpFlagString())
                + ",\"icmp_type\":" + intOrNull(p.icmpType)
                + ",\"icmp_code\":" + intOrNull(p.icmpCode)
                + ",\"payload_length\":" + p.payloadLength
                + ",\"malformed\":" + strOrNull(p.malformed)
                + "}";
    }

    public static String packets(List<Packet> packets) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < packets.size(); i++) {
            if (i > 0) {
                sb.append(',');
            }
            sb.append(packet(packets.get(i)));
        }
        return sb.append(']').toString();
    }

    public static String flows(List<Analyzer.Flow> flows) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < flows.size(); i++) {
            Analyzer.Flow f = flows.get(i);
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"protocol\":").append(escape(f.protocol))
                    .append(",\"src_ip\":").append(escape(f.srcIp))
                    .append(",\"src_port\":").append(f.srcPort)
                    .append(",\"dst_ip\":").append(escape(f.dstIp))
                    .append(",\"dst_port\":").append(f.dstPort)
                    .append(",\"packets\":").append(f.packets)
                    .append(",\"bytes\":").append(f.bytes)
                    .append(",\"first_seen\":").append(num(f.firstSeen))
                    .append(",\"last_seen\":").append(num(f.lastSeen))
                    .append(",\"duration_seconds\":").append(num(f.durationSeconds()))
                    .append('}');
        }
        return sb.append(']').toString();
    }
}
