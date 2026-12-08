package com.subhanmalik.pcap;

import org.junit.jupiter.api.Test;

import java.util.Arrays;

import static org.junit.jupiter.api.Assertions.*;

class PacketDecoderTest {

    private static Packet decode(byte[] frame, int linkType) {
        return PacketDecoder.decode(new RawPacket(0, 1_700_000_000L, 0, frame.length, frame.length, frame), linkType);
    }

    @Test
    void decodesEthernetIpv4Tcp() {
        Packet p = decode(TestPackets.tcpPacket("192.168.1.10", "93.184.216.34", 49152, 443,
                Packet.FLAG_SYN, new byte[0]), 1);
        assertNull(p.malformed);
        assertEquals("aa:bb:cc:dd:ee:02", p.srcMac);
        assertEquals("aa:bb:cc:dd:ee:01", p.dstMac);
        assertEquals(-1, p.vlanId);
        assertEquals(0x0800, p.etherType);
        assertEquals(4, p.ipVersion);
        assertEquals("192.168.1.10", p.srcIp);
        assertEquals("93.184.216.34", p.dstIp);
        assertEquals(6, p.ipProtocol);
        assertEquals(64, p.ttl);
        assertEquals(49152, p.srcPort);
        assertEquals(443, p.dstPort);
        assertEquals(1000L, p.tcpSeq);
        assertTrue(p.hasTcpFlag(Packet.FLAG_SYN));
        assertFalse(p.hasTcpFlag(Packet.FLAG_ACK));
        assertEquals("SYN", p.tcpFlagString());
        assertEquals("TCP", p.protocolName());
        assertEquals(0, p.payloadLength);
    }

    @Test
    void decodesTcpFlagsAndPayload() {
        byte[] payload = "GET / HTTP/1.1\r\n".getBytes();
        Packet p = decode(TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80,
                Packet.FLAG_PSH | Packet.FLAG_ACK, payload), 1);
        assertNull(p.malformed);
        assertEquals("PSH,ACK", p.tcpFlagString());
        assertEquals(payload.length, p.payloadLength);
    }

    @Test
    void decodesUdp() {
        Packet p = decode(TestPackets.udpPacket("8.8.8.8", "10.0.0.5", 53, 53535, new byte[]{9, 9}), 1);
        assertNull(p.malformed);
        assertEquals("UDP", p.protocolName());
        assertEquals(53, p.srcPort);
        assertEquals(53535, p.dstPort);
        assertEquals(2, p.payloadLength);
        assertTrue(p.isUdp());
    }

    @Test
    void decodesIcmpEcho() {
        Packet p = decode(TestPackets.icmpPacket("10.0.0.1", "10.0.0.2", 8, 0, new byte[]{0, 1, 2, 3}), 1);
        assertNull(p.malformed);
        assertEquals("ICMP", p.protocolName());
        assertEquals(8, p.icmpType);
        assertEquals(0, p.icmpCode);
        assertTrue(p.isIcmp());
    }

    @Test
    void decodesArpRequest() {
        Packet p = decode(TestPackets.arpPacket(1, "192.168.1.10", "192.168.1.1"), 1);
        assertNull(p.malformed);
        assertEquals("ARP", p.protocolName());
        assertEquals(1, p.arpOperation);
        assertEquals("192.168.1.10", p.arpSenderIp);
        assertEquals("192.168.1.1", p.arpTargetIp);
        assertTrue(p.isArp());
    }

    @Test
    void decodesIpv6Tcp() {
        Packet p = decode(TestPackets.ipv6TcpPacket("2001:db8::1", "2001:db8::2", 1234, 443,
                Packet.FLAG_SYN | Packet.FLAG_ACK), 1);
        assertNull(p.malformed);
        assertEquals(6, p.ipVersion);
        assertEquals("2001:db8:0:0:0:0:0:1", p.srcIp);
        assertEquals("2001:db8:0:0:0:0:0:2", p.dstIp);
        assertEquals("TCP", p.protocolName());
        assertEquals(443, p.dstPort);
        assertEquals("SYN,ACK", p.tcpFlagString());
    }

    @Test
    void decodesVlanTag() {
        Packet p = decode(TestPackets.vlanTcpPacket(100, "10.0.0.1", "10.0.0.2", 22), 1);
        assertNull(p.malformed);
        assertEquals(100, p.vlanId);
        assertEquals("TCP", p.protocolName());
        assertEquals(22, p.dstPort);
    }

    @Test
    void decodesRawIpLinkType() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN, new byte[0]);
        byte[] ipOnly = Arrays.copyOfRange(frame, 14, frame.length); // strip Ethernet
        Packet p = decode(ipOnly, 12);
        assertNull(p.malformed);
        assertEquals("TCP", p.protocolName());
        assertEquals("10.0.0.1", p.srcIp);
        assertNull(p.srcMac);
    }

    @Test
    void decodesLinuxCookedCapture() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN, new byte[0]);
        byte[] ipOnly = Arrays.copyOfRange(frame, 14, frame.length);
        byte[] sll = new byte[16 + ipOnly.length];
        // SLL header: packet type (2) + ARPHRD (2) + addr len (2) + addr (8) + protocol (2)
        sll[14] = 0x08;
        sll[15] = 0x00;
        System.arraycopy(ipOnly, 0, sll, 16, ipOnly.length);
        Packet p = decode(sll, 113);
        assertNull(p.malformed);
        assertEquals("TCP", p.protocolName());
        assertEquals("10.0.0.1", p.srcIp);
    }

    @Test
    void truncatedEthernetIsMalformedNotDropped() {
        Packet p = decode(new byte[]{0x01, 0x02, 0x03}, 1);
        assertNotNull(p.malformed);
        assertTrue(p.malformed.contains("truncated Ethernet"));
        assertEquals(0, p.ipVersion);
    }

    @Test
    void truncatedIpv4HeaderIsMalformed() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN, new byte[0]);
        byte[] cut = Arrays.copyOf(frame, 14 + 10); // Ethernet + half an IPv4 header
        Packet p = decode(cut, 1);
        assertNotNull(p.malformed);
        assertTrue(p.malformed.contains("truncated IPv4"));
    }

    @Test
    void truncatedTcpHeaderIsMalformed() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN, new byte[0]);
        byte[] cut = Arrays.copyOf(frame, 14 + 20 + 10); // Ethernet + IPv4 + half a TCP header
        Packet p = decode(cut, 1);
        assertNotNull(p.malformed);
        assertTrue(p.malformed.contains("truncated TCP"));
        assertEquals("10.0.0.1", p.srcIp); // IP layer still decoded
    }

    @Test
    void unsupportedLinkTypeIsMalformed() {
        Packet p = decode(TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0]), 999);
        assertNotNull(p.malformed);
        assertTrue(p.malformed.contains("unsupported link type"));
    }

    @Test
    void unknownEtherTypeIsMalformed() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0]);
        frame[12] = 0x12;
        frame[13] = 0x34; // EtherType 0x1234
        Packet p = decode(frame, 1);
        assertNotNull(p.malformed);
        assertTrue(p.malformed.contains("unsupported EtherType"));
    }

    @Test
    void emptyPacketIsMalformed() {
        Packet p = decode(new byte[0], 1);
        assertEquals("empty packet", p.malformed);
    }

    @Test
    void nonFirstIpv4FragmentHasNoTransport() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN, new byte[0]);
        // Set fragment offset to 1 (8 bytes in) in the IPv4 header at bytes 20-21.
        frame[20] = 0x20;
        frame[21] = 0x01;
        Packet p = decode(frame, 1);
        assertNotNull(p.malformed);
        assertTrue(p.malformed.contains("fragment"));
        assertEquals(-1, p.srcPort);
        assertEquals("10.0.0.1", p.srcIp);
    }
}
