package com.subhanmalik.pcap;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class JsonTest {

    private static Packet tcpPacket() {
        byte[] frame = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80,
                Packet.FLAG_SYN | Packet.FLAG_ACK, new byte[0]);
        return PacketDecoder.decode(new RawPacket(0, 1_700_000_000L, 500_000L, frame.length, frame.length, frame), 1);
    }

    @Test
    void escapesControlCharactersAndQuotes() {
        assertEquals("\"a\\\"b\\\\c\\nd\\te\"", Json.escape("a\"b\\c\nd\te"));
        assertEquals("\"\\u0001\"", Json.escape("\u0001"));
        assertEquals("null", Json.escape(null));
    }

    @Test
    void packetJsonHasExpectedFields() {
        String json = Json.packet(tcpPacket());
        assertTrue(json.contains("\"index\":0"));
        assertTrue(json.contains("\"src_ip\":\"10.0.0.1\""));
        assertTrue(json.contains("\"dst_port\":80"));
        assertTrue(json.contains("\"protocol\":\"TCP\""));
        assertTrue(json.contains("\"tcp_flags\":\"SYN,ACK\""));
        assertTrue(json.contains("\"timestamp\":1700000000.000500"));
        assertTrue(json.contains("\"malformed\":null"));
        assertTrue(json.contains("\"vlan_id\":null"));
    }

    @Test
    void statsJsonHasExpectedFields() {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN, new byte[0]),
                TestPackets.udpPacket("10.0.0.1", "8.8.8.8", 5353, 53, new byte[0])));
        List<Packet> packets = PcapReader.readAll(pcap).packets().stream()
                .map(r -> PacketDecoder.decode(r, 1)).toList();
        String json = Json.stats(Analyzer.analyze(packets));
        assertTrue(json.contains("\"total_packets\":2"));
        assertTrue(json.contains("\"TCP\":1"));
        assertTrue(json.contains("\"UDP\":1"));
        assertTrue(json.contains("\"SYN\":1"));
        assertTrue(json.contains("\"top_talkers\""));
    }

    @Test
    void flowsJsonRendersArray() {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN, new byte[0])));
        List<Packet> packets = PcapReader.readAll(pcap).packets().stream()
                .map(r -> PacketDecoder.decode(r, 1)).toList();
        String json = Json.flows(Analyzer.flows(packets));
        assertTrue(json.startsWith("[{"));
        assertTrue(json.contains("\"src_ip\":\"10.0.0.1\""));
        assertTrue(json.contains("\"dst_port\":80"));
        assertTrue(json.contains("\"packets\":1"));
        assertEquals("[]", Json.flows(List.of()));
        assertEquals("[]", Json.packets(List.of()));
    }
}
