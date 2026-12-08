package com.subhanmalik.pcap;

/**
 * A decoded packet: every layer the decoder managed to parse, with
 * {@code -1} / {@code null} for layers that do not apply. A packet that was
 * cut short still carries whatever was decoded, plus {@link #malformed} so
 * callers can tell a clean decode from a partial one.
 */
public final class Packet {
    // TCP flag bits (RFC 793 + RFC 3168).
    public static final int FLAG_FIN = 0x001;
    public static final int FLAG_SYN = 0x002;
    public static final int FLAG_RST = 0x004;
    public static final int FLAG_PSH = 0x008;
    public static final int FLAG_ACK = 0x010;
    public static final int FLAG_URG = 0x020;
    public static final int FLAG_ECE = 0x040;
    public static final int FLAG_CWR = 0x080;
    public static final int FLAG_NS = 0x100;

    // IP protocol numbers (IANA).
    public static final int PROTO_ICMP = 1;
    public static final int PROTO_TCP = 6;
    public static final int PROTO_UDP = 17;
    public static final int PROTO_ICMP6 = 58;

    public final int index;
    public final long timestampSec;
    public final long timestampNanos;
    public final int capturedLen;
    public final int originalLen;
    public final boolean truncated;

    public final String srcMac;
    public final String dstMac;
    public final int vlanId; // -1 when no 802.1Q tag
    public final int etherType; // -1 when no Ethernet header

    public final int ipVersion; // 0 when no IP header
    public final String srcIp;
    public final String dstIp;
    public final int ipProtocol; // -1 when no IP header
    public final int ttl; // -1 when no IP header

    public final int srcPort; // -1 when no TCP/UDP header
    public final int dstPort;
    public final long tcpSeq;
    public final long tcpAck;
    public final int tcpFlags;
    public final int tcpWindow;

    public final int icmpType; // -1 when no ICMP header
    public final int icmpCode;

    public final int arpOperation; // -1 when no ARP header
    public final String arpSenderIp;
    public final String arpTargetIp;

    public final int payloadLength;
    public final String malformed; // null when the decode was clean

    private Packet(Builder b) {
        this.index = b.index;
        this.timestampSec = b.timestampSec;
        this.timestampNanos = b.timestampNanos;
        this.capturedLen = b.capturedLen;
        this.originalLen = b.originalLen;
        this.truncated = b.truncated;
        this.srcMac = b.srcMac;
        this.dstMac = b.dstMac;
        this.vlanId = b.vlanId;
        this.etherType = b.etherType;
        this.ipVersion = b.ipVersion;
        this.srcIp = b.srcIp;
        this.dstIp = b.dstIp;
        this.ipProtocol = b.ipProtocol;
        this.ttl = b.ttl;
        this.srcPort = b.srcPort;
        this.dstPort = b.dstPort;
        this.tcpSeq = b.tcpSeq;
        this.tcpAck = b.tcpAck;
        this.tcpFlags = b.tcpFlags;
        this.tcpWindow = b.tcpWindow;
        this.icmpType = b.icmpType;
        this.icmpCode = b.icmpCode;
        this.arpOperation = b.arpOperation;
        this.arpSenderIp = b.arpSenderIp;
        this.arpTargetIp = b.arpTargetIp;
        this.payloadLength = b.payloadLength;
        this.malformed = b.malformed;
    }

    public static Builder builder(int index, long timestampSec, long timestampNanos,
                                  int capturedLen, int originalLen) {
        return new Builder(index, timestampSec, timestampNanos, capturedLen, originalLen);
    }

    public boolean hasIp() {
        return ipVersion != 0;
    }

    public boolean isTcp() {
        return ipProtocol == PROTO_TCP;
    }

    public boolean isUdp() {
        return ipProtocol == PROTO_UDP;
    }

    public boolean isIcmp() {
        return ipProtocol == PROTO_ICMP || ipProtocol == PROTO_ICMP6;
    }

    public boolean isArp() {
        return arpOperation != -1;
    }

    public boolean hasTcpFlag(int flag) {
        return (tcpFlags & flag) != 0;
    }

    /**
     * Compact flag string like "SYN,ACK". Flags are listed in tcpdump's
     * display order (FIN, SYN, RST, PSH, ACK, URG, ECE, CWR, NS).
     */
    public String tcpFlagString() {
        if (!isTcp()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        appendFlag(sb, FLAG_FIN, "FIN");
        appendFlag(sb, FLAG_SYN, "SYN");
        appendFlag(sb, FLAG_RST, "RST");
        appendFlag(sb, FLAG_PSH, "PSH");
        appendFlag(sb, FLAG_ACK, "ACK");
        appendFlag(sb, FLAG_URG, "URG");
        appendFlag(sb, FLAG_ECE, "ECE");
        appendFlag(sb, FLAG_CWR, "CWR");
        appendFlag(sb, FLAG_NS, "NS");
        return sb.toString();
    }

    private void appendFlag(StringBuilder sb, int flag, String name) {
        if ((tcpFlags & flag) != 0) {
            if (sb.length() > 0) {
                sb.append(',');
            }
            sb.append(name);
        }
    }

    /** Short protocol name for display: TCP, UDP, ICMP, ICMPv6, ARP, ... */
    public String protocolName() {
        if (isArp()) {
            return "ARP";
        }
        return switch (ipProtocol) {
            case PROTO_TCP -> "TCP";
            case PROTO_UDP -> "UDP";
            case PROTO_ICMP -> "ICMP";
            case PROTO_ICMP6 -> "ICMPv6";
            case 2 -> "IGMP";
            case 47 -> "GRE";
            case 89 -> "OSPF";
            case 132 -> "SCTP";
            case -1 -> etherType == 0x0806 ? "ARP" : "Non-IP";
            default -> "IP/" + ipProtocol;
        };
    }

    /** Timestamp as seconds with a fractional part, e.g. 1700000000.123456. */
    public double timestampSeconds() {
        return timestampSec + timestampNanos / 1_000_000_000.0;
    }

    public static final class Builder {
        private final int index;
        private final long timestampSec;
        private final long timestampNanos;
        private final int capturedLen;
        private final int originalLen;
        private boolean truncated;
        private String srcMac;
        private String dstMac;
        private int vlanId = -1;
        private int etherType = -1;
        private int ipVersion;
        private String srcIp;
        private String dstIp;
        private int ipProtocol = -1;
        private int ttl = -1;
        private int srcPort = -1;
        private int dstPort = -1;
        private long tcpSeq;
        private long tcpAck;
        private int tcpFlags;
        private int tcpWindow;
        private int icmpType = -1;
        private int icmpCode = -1;
        private int arpOperation = -1;
        private String arpSenderIp;
        private String arpTargetIp;
        private int payloadLength;
        private String malformed;

        private Builder(int index, long timestampSec, long timestampNanos,
                        int capturedLen, int originalLen) {
            this.index = index;
            this.timestampSec = timestampSec;
            this.timestampNanos = timestampNanos;
            this.capturedLen = capturedLen;
            this.originalLen = originalLen;
        }

        public Builder truncated(boolean v) { truncated = v; return this; }
        public Builder srcMac(String v) { srcMac = v; return this; }
        public Builder dstMac(String v) { dstMac = v; return this; }
        public Builder vlanId(int v) { vlanId = v; return this; }
        public Builder etherType(int v) { etherType = v; return this; }
        public Builder ipVersion(int v) { ipVersion = v; return this; }
        public Builder srcIp(String v) { srcIp = v; return this; }
        public Builder dstIp(String v) { dstIp = v; return this; }
        public Builder ipProtocol(int v) { ipProtocol = v; return this; }
        public Builder ttl(int v) { ttl = v; return this; }
        public Builder srcPort(int v) { srcPort = v; return this; }
        public Builder dstPort(int v) { dstPort = v; return this; }
        public Builder tcpSeq(long v) { tcpSeq = v; return this; }
        public Builder tcpAck(long v) { tcpAck = v; return this; }
        public Builder tcpFlags(int v) { tcpFlags = v; return this; }
        public Builder tcpWindow(int v) { tcpWindow = v; return this; }
        public Builder icmpType(int v) { icmpType = v; return this; }
        public Builder icmpCode(int v) { icmpCode = v; return this; }
        public Builder arpOperation(int v) { arpOperation = v; return this; }
        public Builder arpSenderIp(String v) { arpSenderIp = v; return this; }
        public Builder arpTargetIp(String v) { arpTargetIp = v; return this; }
        public Builder payloadLength(int v) { payloadLength = v; return this; }
        public Builder malformed(String v) { malformed = v; return this; }

        public Packet build() {
            return new Packet(this);
        }
    }
}
