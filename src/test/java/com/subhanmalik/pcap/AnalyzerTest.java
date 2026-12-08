package com.subhanmalik.pcap;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class AnalyzerTest {

    private static List<Packet> decodeAll(Capture c) {
        return c.packets().stream()
                .map(r -> PacketDecoder.decode(r, c.linkType()))
                .toList();
    }

    private static Capture sampleCapture() {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "93.184.216.34", 49152, 443, Packet.FLAG_SYN, new byte[0]),
                TestPackets.tcpPacket("93.184.216.34", "10.0.0.1", 443, 49152, Packet.FLAG_SYN | Packet.FLAG_ACK, new byte[0]),
                TestPackets.tcpPacket("10.0.0.1", "93.184.216.34", 49152, 443, Packet.FLAG_ACK, "hello".getBytes()),
                TestPackets.udpPacket("10.0.0.1", "8.8.8.8", 5353, 53, new byte[]{1, 2}),
                TestPackets.icmpPacket("10.0.0.1", "10.0.0.2", 8, 0, new byte[0]),
                TestPackets.arpPacket(1, "10.0.0.1", "10.0.0.2")));
        return PcapReader.readAll(pcap);
    }

    @Test
    void countsProtocolsAndSizes() {
        Analyzer.Stats s = Analyzer.analyze(decodeAll(sampleCapture()));
        assertEquals(6, s.totalPackets);
        assertEquals(3L, s.protocolCounts.get("TCP"));
        assertEquals(1L, s.protocolCounts.get("UDP"));
        assertEquals(1L, s.protocolCounts.get("ICMP"));
        assertEquals(1L, s.protocolCounts.get("ARP"));
        assertEquals(2L, s.tcpFlagCounts.get("SYN"));
        assertEquals(2L, s.tcpFlagCounts.get("ACK"));
        assertEquals(0, s.malformedCount);
        assertEquals(0, s.truncatedCount);
        assertTrue(s.totalBytes > 0);
        assertEquals(s.totalBytes, s.totalCapturedBytes);
        assertTrue(s.minPacketSize <= s.maxPacketSize);
        assertEquals(5.0, s.durationSeconds(), 0.0001); // 6 packets, 1s apart
        assertEquals(s.totalBytes / 6.0, s.averagePacketSize(), 0.001);
    }

    @Test
    void topTalkersAndPorts() {
        Analyzer.Stats s = Analyzer.analyze(decodeAll(sampleCapture()));
        assertEquals("10.0.0.1", s.topTalkers.get(0).getKey());
        assertEquals(4L, s.topTalkers.get(0).getValue()); // 2 TCP out + UDP + ICMP (ARP has no src IP)
        assertEquals("443", s.topPorts.get(0).getKey());
        assertEquals(2L, s.topPorts.get(0).getValue());
    }

    @Test
    void flowsGroupByFiveTuple() {
        List<Analyzer.Flow> flows = Analyzer.flows(decodeAll(sampleCapture()));
        // 2 TCP flows (out + back) + 1 UDP flow.
        assertEquals(3, flows.size());
        Analyzer.Flow biggest = flows.get(0);
        assertEquals("TCP", biggest.protocol);
        // The flow carrying the 5-byte payload is the biggest.
        assertTrue(biggest.bytes >= flows.get(1).bytes);
        Analyzer.Flow udp = flows.stream().filter(f -> f.protocol.equals("UDP")).findFirst().orElseThrow();
        assertEquals(1, udp.packets);
        assertEquals("10.0.0.1", udp.srcIp);
        assertEquals(53, udp.dstPort);
    }

    @Test
    void emptyCaptureStats() {
        Analyzer.Stats s = Analyzer.analyze(List.of());
        assertEquals(0, s.totalPackets);
        assertEquals(0, s.totalBytes);
        assertEquals(0, s.durationSeconds());
        assertEquals(0, s.averagePacketSize());
        assertTrue(Analyzer.flows(List.of()).isEmpty());
    }

    @Test
    void malformedPacketsAreCounted() {
        byte[] good = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN, new byte[0]);
        byte[] bad = Arrays.copyOf(good, 20); // cut mid-IPv4 header
        byte[] pcap = TestPackets.pcapFile(List.of(good, bad));
        Analyzer.Stats s = Analyzer.analyze(decodeAll(PcapReader.readAll(pcap)));
        assertEquals(2, s.totalPackets);
        assertEquals(1, s.malformedCount);
    }

    @Test
    void flowDurationSpansFirstToLastPacket() {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN, new byte[0]),
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_ACK, new byte[0]),
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_ACK, new byte[0])));
        List<Analyzer.Flow> flows = Analyzer.flows(decodeAll(PcapReader.readAll(pcap)));
        assertEquals(1, flows.size());
        assertEquals(3, flows.get(0).packets);
        assertEquals(2.0, flows.get(0).durationSeconds(), 0.0001);
    }
}
