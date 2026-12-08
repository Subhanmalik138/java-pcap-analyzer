package com.subhanmalik.pcap;

import org.junit.jupiter.api.Test;

import java.util.function.Predicate;

import static org.junit.jupiter.api.Assertions.*;

class FilterTest {

    private static Packet tcp(String srcIp, String dstIp, int srcPort, int dstPort, int flags) {
        byte[] frame = TestPackets.tcpPacket(srcIp, dstIp, srcPort, dstPort, flags, new byte[0]);
        return PacketDecoder.decode(new RawPacket(0, 0, 0, frame.length, frame.length, frame), 1);
    }

    private static Packet udp(String srcIp, String dstIp, int srcPort, int dstPort) {
        byte[] frame = TestPackets.udpPacket(srcIp, dstIp, srcPort, dstPort, new byte[0]);
        return PacketDecoder.decode(new RawPacket(0, 0, 0, frame.length, frame.length, frame), 1);
    }

    private static Packet arp() {
        byte[] frame = TestPackets.arpPacket(1, "192.168.1.10", "192.168.1.1");
        return PacketDecoder.decode(new RawPacket(0, 0, 0, frame.length, frame.length, frame), 1);
    }

    private static Packet vlan(int id) {
        byte[] frame = TestPackets.vlanTcpPacket(id, "10.0.0.1", "10.0.0.2", 22);
        return PacketDecoder.decode(new RawPacket(0, 0, 0, frame.length, frame.length, frame), 1);
    }

    @Test
    void blankFilterMatchesEverything() {
        Predicate<Packet> f = Filter.parse(null);
        assertTrue(f.test(tcp("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN)));
        assertTrue(Filter.parse("   ").test(arp()));
    }

    @Test
    void protocolPrimitives() {
        Packet t = tcp("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN);
        Packet u = udp("10.0.0.1", "10.0.0.2", 53, 5353);
        assertTrue(Filter.parse("tcp").test(t));
        assertFalse(Filter.parse("tcp").test(u));
        assertTrue(Filter.parse("udp").test(u));
        assertFalse(Filter.parse("udp").test(t));
        assertTrue(Filter.parse("ip").test(t));
        assertFalse(Filter.parse("ip6").test(t));
        assertTrue(Filter.parse("arp").test(arp()));
        assertFalse(Filter.parse("arp").test(t));
    }

    @Test
    void portMatching() {
        Packet t = tcp("10.0.0.1", "10.0.0.2", 49152, 443, Packet.FLAG_SYN);
        assertTrue(Filter.parse("port 443").test(t));
        assertTrue(Filter.parse("dst port 443").test(t));
        assertFalse(Filter.parse("src port 443").test(t));
        assertTrue(Filter.parse("src port 49152").test(t));
        assertFalse(Filter.parse("port 80").test(t));
    }

    @Test
    void hostMatching() {
        Packet t = tcp("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN);
        assertTrue(Filter.parse("host 10.0.0.1").test(t));
        assertTrue(Filter.parse("src host 10.0.0.1").test(t));
        assertFalse(Filter.parse("dst host 10.0.0.1").test(t));
        assertTrue(Filter.parse("dst host 10.0.0.2").test(t));
        assertFalse(Filter.parse("host 10.0.0.9").test(t));
    }

    @Test
    void networkMatching() {
        Packet in = tcp("192.168.1.50", "10.0.0.2", 1, 80, Packet.FLAG_SYN);
        Packet out = tcp("172.16.0.5", "10.0.0.2", 1, 80, Packet.FLAG_SYN);
        assertTrue(Filter.parse("net 192.168.1.0/24").test(in));
        assertFalse(Filter.parse("net 192.168.1.0/24").test(out));
        assertTrue(Filter.parse("src net 192.168.0.0/16").test(in));
        assertFalse(Filter.parse("dst net 192.168.0.0/16").test(in));
        assertTrue(Filter.parse("net 0.0.0.0/0").test(in));
        assertTrue(Filter.parse("net 192.168.1.50/32").test(in));
        assertFalse(Filter.parse("net 192.168.1.51/32").test(in));
    }

    @Test
    void vlanMatching() {
        Packet tagged = vlan(100);
        Packet plain = tcp("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN);
        assertTrue(Filter.parse("vlan").test(tagged));
        assertFalse(Filter.parse("vlan").test(plain));
        assertTrue(Filter.parse("vlan 100").test(tagged));
        assertFalse(Filter.parse("vlan 200").test(tagged));
    }

    @Test
    void booleanCombinations() {
        Packet https = tcp("10.0.0.1", "10.0.0.2", 49152, 443, Packet.FLAG_SYN);
        Packet http = tcp("10.0.0.1", "10.0.0.2", 49152, 80, Packet.FLAG_SYN);
        Packet dns = udp("10.0.0.1", "8.8.8.8", 5353, 53);
        assertTrue(Filter.parse("tcp and port 443").test(https));
        assertFalse(Filter.parse("tcp and port 443").test(http));
        assertTrue(Filter.parse("tcp and (port 80 or port 443)").test(http));
        assertTrue(Filter.parse("tcp and (port 80 or port 443)").test(https));
        assertFalse(Filter.parse("tcp and (port 80 or port 443)").test(dns));
        assertTrue(Filter.parse("not tcp").test(dns));
        assertFalse(Filter.parse("not tcp").test(https));
        assertTrue(Filter.parse("udp or arp").test(dns));
        assertTrue(Filter.parse("not (tcp or udp)").test(arp()));
        assertTrue(Filter.parse("TCP AND PORT 443").test(https)); // case-insensitive keywords
    }

    @Test
    void rejectsUnknownPrimitive() {
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("sctp"));
    }

    @Test
    void rejectsBadPort() {
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("port 99999"));
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("port abc"));
    }

    @Test
    void rejectsBadIp() {
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("host 10.0.0.999"));
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("host not-an-ip"));
    }

    @Test
    void rejectsBadCidr() {
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("net 10.0.0.0"));
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("net 10.0.0.0/33"));
    }

    @Test
    void rejectsTrailingJunk() {
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("tcp banana"));
    }

    @Test
    void rejectsUnbalancedParens() {
        assertThrows(IllegalArgumentException.class, () -> Filter.parse("(tcp"));
    }
}
