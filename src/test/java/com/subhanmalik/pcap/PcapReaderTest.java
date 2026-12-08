package com.subhanmalik.pcap;

import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class PcapReaderTest {

    @Test
    void readsLittleEndianMicrosecondFile() {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1234, 80, Packet.FLAG_SYN, new byte[0]),
                TestPackets.udpPacket("10.0.0.2", "10.0.0.1", 53, 5353, new byte[]{1, 2, 3})));
        Capture c = PcapReader.readAll(pcap);
        assertEquals(1, c.linkType());
        assertFalse(c.nanoResolution());
        assertEquals(2, c.packets().size());
        assertEquals(1_700_000_000L, c.packets().get(0).timestampSec());
        assertEquals(0L, c.packets().get(0).timestampNanos());
        assertEquals(1_700_000_001L, c.packets().get(1).timestampSec());
        assertEquals("Ethernet", c.linkTypeName());
    }

    @Test
    void readsBigEndianFile() {
        byte[] pcap = TestPackets.pcapFile(
                List.of(TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0])),
                false, false);
        Capture c = PcapReader.readAll(pcap);
        assertEquals(1, c.packets().size());
        assertEquals(1_700_000_000L, c.packets().get(0).timestampSec());
    }

    @Test
    void readsNanosecondTimestamps() {
        byte[] pcap = TestPackets.pcapFile(
                List.of(TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0])),
                true, true);
        Capture c = PcapReader.readAll(pcap);
        assertTrue(c.nanoResolution());
        // The test helper writes ts_frac = 0, so nanos stay 0 here; the flag is the point.
        assertEquals(0L, c.packets().get(0).timestampNanos());
    }

    @Test
    void microsecondFractionsBecomeNanoseconds() {
        // Build a file by hand with ts_usec = 123456.
        byte[] packet = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0]);
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(24 + 16 + packet.length)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN);
        buf.putInt(0xA1B2C3D4);
        buf.putShort((short) 2);
        buf.putShort((short) 4);
        buf.putInt(0);
        buf.putInt(0);
        buf.putInt(65535);
        buf.putInt(1);
        buf.putInt(1_700_000_000);
        buf.putInt(123456);
        buf.putInt(packet.length);
        buf.putInt(packet.length);
        buf.put(packet);
        Capture c = PcapReader.readAll(buf.array());
        assertEquals(123_456_000L, c.packets().get(0).timestampNanos());
    }

    @Test
    void rejectsBadMagic() {
        byte[] junk = new byte[64];
        PcapException e = assertThrows(PcapException.class, () -> PcapReader.readAll(junk));
        assertTrue(e.getMessage().contains("bad magic"));
    }

    @Test
    void rejectsShortFile() {
        PcapException e = assertThrows(PcapException.class, () -> PcapReader.readAll(new byte[10]));
        assertTrue(e.getMessage().contains("too short"));
    }

    @Test
    void rejectsTruncatedRecordHeader() {
        byte[] first = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0]);
        byte[] pcap = TestPackets.pcapFile(List.of(first,
                TestPackets.udpPacket("10.0.0.2", "10.0.0.1", 53, 5353, new byte[]{1, 2, 3})));
        // Cut 10 bytes into the second record's header: 24 global + 16 header
        // + first packet + 10 bytes of the next record header (< 16).
        byte[] cut = java.util.Arrays.copyOf(pcap, 24 + 16 + first.length + 10);
        PcapException e = assertThrows(PcapException.class, () -> PcapReader.readAll(cut));
        assertTrue(e.getMessage().contains("truncated packet header"));
    }

    @Test
    void rejectsTruncatedPacketData() {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0])));
        // Corrupt the incl_len of the only record to claim far more than present.
        byte[] bad = pcap.clone();
        java.nio.ByteBuffer.wrap(bad).order(java.nio.ByteOrder.LITTLE_ENDIAN)
                .putInt(24 + 8, 10_000);
        PcapException e = assertThrows(PcapException.class, () -> PcapReader.readAll(bad));
        assertTrue(e.getMessage().contains("truncated packet data"));
    }

    @Test
    void emptyCaptureHasZeroPackets() {
        byte[] pcap = TestPackets.pcapFile(List.of());
        Capture c = PcapReader.readAll(pcap);
        assertEquals(0, c.packets().size());
    }

    @Test
    void truncatedPacketFlagIsPreserved() {
        byte[] packet = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 2, Packet.FLAG_ACK, new byte[0]);
        // Write a record where orig_len > incl_len (capture cut the packet short).
        java.nio.ByteBuffer buf = java.nio.ByteBuffer.allocate(24 + 16 + packet.length)
                .order(java.nio.ByteOrder.LITTLE_ENDIAN);
        buf.putInt(0xA1B2C3D4);
        buf.putShort((short) 2);
        buf.putShort((short) 4);
        buf.putInt(0);
        buf.putInt(0);
        buf.putInt(65535);
        buf.putInt(1);
        buf.putInt(1_700_000_000);
        buf.putInt(0);
        buf.putInt(packet.length);
        buf.putInt(packet.length + 100);
        buf.put(packet);
        Capture c = PcapReader.readAll(buf.array());
        assertTrue(c.packets().get(0).isTruncated());
    }
}
