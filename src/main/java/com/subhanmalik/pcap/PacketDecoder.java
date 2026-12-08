package com.subhanmalik.pcap;

import java.net.InetAddress;
import java.net.UnknownHostException;

/**
 * Decodes a raw packet record into {@link Packet}: link layer (Ethernet,
 * 802.1Q VLAN, Linux cooked capture, raw IP, BSD loopback), then IPv4 / IPv6
 * (including extension-header skipping), then TCP / UDP / ICMP / ARP.
 *
 * <p>A packet that ends mid-header is not dropped: the decoder records what
 * it could parse and sets {@code malformed} so callers can see the packet
 * was cut short instead of silently trusting partial fields.
 */
public final class PacketDecoder {

    private PacketDecoder() {
    }

    public static Packet decode(RawPacket raw, int linkType) {
        Packet.Builder b = Packet.builder(raw.index(), raw.timestampSec(), raw.timestampNanos(),
                raw.capturedLen(), raw.originalLen())
                .truncated(raw.isTruncated());
        byte[] data = raw.data();
        if (data.length == 0) {
            return b.malformed("empty packet").build();
        }

        ByteReader r = new ByteReader(data, false); // network byte order
        int etherType = -1;
        switch (linkType) {
            case 1 -> etherType = decodeEthernet(r, b);
            case 113 -> etherType = decodeLinuxCooked(r, b);
            case 12, 101 -> etherType = decodeRawIp(r, b);
            case 0 -> etherType = decodeLoopback(r, b);
            default -> b.malformed("unsupported link type " + linkType);
        }
        if (etherType == -1) {
            return finish(b, r); // malformed already set by the link decoder
        }

        switch (etherType) {
            case 0x0800 -> decodeIpv4(r, b);
            case 0x86DD -> decodeIpv6(r, b);
            case 0x0806 -> decodeArp(r, b);
            default -> b.malformed("unsupported EtherType 0x" + Integer.toHexString(etherType));
        }
        return finish(b, r);
    }

    private static Packet finish(Packet.Builder b, ByteReader r) {
        return b.payloadLength(Math.max(0, r.remaining())).build();
    }

    // ---- link layers ------------------------------------------------------

    /** Returns the EtherType, or -1 after setting malformed. */
    private static int decodeEthernet(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 14) {
            b.malformed("truncated Ethernet header: " + r.remaining() + " bytes");
            return -1;
        }
        b.dstMac(mac(r.bytes(6)));
        b.srcMac(mac(r.bytes(6)));
        int etherType = r.u16be();
        if (etherType == 0x8100) { // 802.1Q VLAN tag
            if (r.remaining() < 4) {
                b.malformed("truncated 802.1Q tag");
                return -1;
            }
            b.vlanId(r.u16be() & 0x0FFF);
            etherType = r.u16be();
        }
        b.etherType(etherType);
        return etherType;
    }

    /** Linux cooked capture v1 (SLL): 16-byte fixed header, protocol at offset 14. */
    private static int decodeLinuxCooked(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 16) {
            b.malformed("truncated Linux cooked header: " + r.remaining() + " bytes");
            return -1;
        }
        r.skip(14);
        int etherType = r.u16be();
        b.etherType(etherType);
        return etherType;
    }

    /** Raw IP: no link header; the IP version nibble decides the family. */
    private static int decodeRawIp(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 1) {
            b.malformed("truncated raw IP packet");
            return -1;
        }
        int version = r.peekU8(r.position()) >> 4;
        int etherType = switch (version) {
            case 4 -> 0x0800;
            case 6 -> 0x86DD;
            default -> -1;
        };
        if (etherType == -1) {
            b.malformed("unknown IP version " + version + " in raw IP packet");
            return -1;
        }
        b.etherType(etherType);
        return etherType;
    }

    /**
     * BSD loopback: a 4-byte address family in host byte order
     * (AF_INET = 2, AF_INET6 = 30), then the IP packet.
     */
    private static int decodeLoopback(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 4) {
            b.malformed("truncated loopback header");
            return -1;
        }
        byte[] fam = r.bytes(4);
        int family;
        if (fam[0] == 2 && fam[1] == 0 && fam[2] == 0 && fam[3] == 0
                || fam[0] == 0 && fam[1] == 0 && fam[2] == 0 && fam[3] == 2) {
            family = 2;
        } else if (fam[0] == 30 && fam[1] == 0 && fam[2] == 0 && fam[3] == 0
                || fam[0] == 0 && fam[1] == 0 && fam[2] == 0 && fam[3] == 30) {
            family = 30;
        } else {
            b.malformed("unsupported loopback address family");
            return -1;
        }
        int etherType = family == 2 ? 0x0800 : 0x86DD;
        b.etherType(etherType);
        return etherType;
    }

    // ---- network layer ----------------------------------------------------

    private static void decodeIpv4(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 20) {
            b.malformed("truncated IPv4 header: " + r.remaining() + " bytes");
            return;
        }
        int start = r.position();
        int vIhl = r.u8();
        if ((vIhl >> 4) != 4) {
            b.malformed("bad IPv4 version " + (vIhl >> 4));
            return;
        }
        int headerLen = (vIhl & 0x0F) * 4;
        if (headerLen < 20) {
            b.malformed("bad IPv4 header length " + headerLen);
            return;
        }
        r.skip(1); // TOS
        r.u16be(); // total length
        r.u16be(); // identification
        int flagsFrag = r.u16be();
        int fragmentOffset = flagsFrag & 0x1FFF;
        b.ttl(r.u8());
        int protocol = r.u8();
        r.u16be(); // header checksum
        byte[] src = r.bytes(4);
        byte[] dst = r.bytes(4);
        b.ipVersion(4)
                .srcIp(ipv4(src))
                .dstIp(ipv4(dst))
                .ipProtocol(protocol);
        if (r.position() - start < headerLen) {
            if (r.remaining() < headerLen - (r.position() - start)) {
                b.malformed("truncated IPv4 options");
                return;
            }
            r.skip(headerLen - (r.position() - start));
        }
        if (fragmentOffset != 0) {
            // Non-first fragment: no transport header to decode.
            b.malformed("non-first IPv4 fragment (offset " + fragmentOffset + ")");
            return;
        }
        decodeTransport(r, b, protocol);
    }

    private static void decodeIpv6(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 40) {
            b.malformed("truncated IPv6 header: " + r.remaining() + " bytes");
            return;
        }
        int first = r.u8();
        if ((first >> 4) != 6) {
            b.malformed("bad IPv6 version " + (first >> 4));
            return;
        }
        r.skip(3); // traffic class + flow label
        r.u16be(); // payload length
        int nextHeader = r.u8();
        b.ttl(r.u8());
        byte[] src = r.bytes(16);
        byte[] dst = r.bytes(16);
        b.ipVersion(6)
                .srcIp(ipv6(src))
                .dstIp(ipv6(dst));

        // Skip extension headers (Hop-by-Hop, Routing, Destination Options,
        // Fragment) until a transport protocol is reached.
        int hops = 0;
        while ((nextHeader == 0 || nextHeader == 43 || nextHeader == 60 || nextHeader == 44)
                && hops++ < 8) {
            if (nextHeader == 44) { // Fragment: fixed 8 bytes
                if (r.remaining() < 8) {
                    b.malformed("truncated IPv6 fragment header");
                    return;
                }
                nextHeader = r.u8();
                r.skip(7);
            } else {
                if (r.remaining() < 2) {
                    b.malformed("truncated IPv6 extension header");
                    return;
                }
                nextHeader = r.u8();
                int extLen = (r.u8() + 1) * 8;
                if (r.remaining() < extLen - 2) {
                    b.malformed("truncated IPv6 extension header");
                    return;
                }
                r.skip(extLen - 2);
            }
        }
        b.ipProtocol(nextHeader);
        decodeTransport(r, b, nextHeader);
    }

    // ---- transport layer --------------------------------------------------

    private static void decodeTransport(ByteReader r, Packet.Builder b, int protocol) {
        switch (protocol) {
            case Packet.PROTO_TCP -> decodeTcp(r, b);
            case Packet.PROTO_UDP -> decodeUdp(r, b);
            case Packet.PROTO_ICMP, Packet.PROTO_ICMP6 -> decodeIcmp(r, b);
            default -> {
                // Other protocols (IGMP, GRE, OSPF, ...) carry no port info.
            }
        }
    }

    private static void decodeTcp(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 20) {
            b.malformed("truncated TCP header: " + r.remaining() + " bytes");
            return;
        }
        b.srcPort(r.u16be());
        b.dstPort(r.u16be());
        b.tcpSeq(r.u32be());
        b.tcpAck(r.u32be());
        int offsetFlags = r.u16be();
        int headerLen = ((offsetFlags >> 12) & 0xF) * 4;
        b.tcpFlags(offsetFlags & 0x01FF);
        b.tcpWindow(r.u16be());
        r.u16be(); // checksum
        r.u16be(); // urgent pointer
        int consumed = 20;
        if (headerLen < 20) {
            b.malformed("bad TCP header length " + headerLen);
            return;
        }
        if (headerLen > consumed) {
            if (r.remaining() < headerLen - consumed) {
                b.malformed("truncated TCP options");
                return;
            }
            r.skip(headerLen - consumed);
        }
    }

    private static void decodeUdp(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 8) {
            b.malformed("truncated UDP header: " + r.remaining() + " bytes");
            return;
        }
        b.srcPort(r.u16be());
        b.dstPort(r.u16be());
        r.u16be(); // length
        r.u16be(); // checksum
    }

    private static void decodeIcmp(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 2) {
            b.malformed("truncated ICMP header: " + r.remaining() + " bytes");
            return;
        }
        b.icmpType(r.u8());
        b.icmpCode(r.u8());
    }

    // ---- ARP ---------------------------------------------------------------

    private static void decodeArp(ByteReader r, Packet.Builder b) {
        if (r.remaining() < 28) {
            b.malformed("truncated ARP packet: " + r.remaining() + " bytes");
            return;
        }
        r.u16be(); // hardware type
        r.u16be(); // protocol type
        int hlen = r.u8();
        int plen = r.u8();
        int op = r.u16be();
        if (hlen != 6 || plen != 4 || r.remaining() < 20) {
            b.malformed("unsupported ARP address lengths (hlen=" + hlen + ", plen=" + plen + ")");
            return;
        }
        r.skip(6); // sender hardware address
        byte[] senderIp = r.bytes(4);
        r.skip(6); // target hardware address
        byte[] targetIp = r.bytes(4);
        b.arpOperation(op)
                .arpSenderIp(ipv4(senderIp))
                .arpTargetIp(ipv4(targetIp));
    }

    // ---- formatting ---------------------------------------------------------

    private static String mac(byte[] addr) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < addr.length; i++) {
            if (i > 0) {
                sb.append(':');
            }
            sb.append(String.format("%02x", addr[i] & 0xFF));
        }
        return sb.toString();
    }

    private static String ipv4(byte[] addr) {
        return (addr[0] & 0xFF) + "." + (addr[1] & 0xFF)
                + "." + (addr[2] & 0xFF) + "." + (addr[3] & 0xFF);
    }

    private static String ipv6(byte[] addr) {
        try {
            return InetAddress.getByAddress(addr).getHostAddress();
        } catch (UnknownHostException e) {
            return "?";
        }
    }
}
