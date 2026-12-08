package com.subhanmalik.pcap;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

class MainTest {

    @TempDir
    Path tmp;

    private Path writeSample() throws Exception {
        byte[] pcap = TestPackets.pcapFile(List.of(
                TestPackets.tcpPacket("10.0.0.1", "93.184.216.34", 49152, 443, Packet.FLAG_SYN, new byte[0]),
                TestPackets.tcpPacket("93.184.216.34", "10.0.0.1", 443, 49152, Packet.FLAG_SYN | Packet.FLAG_ACK, new byte[0]),
                TestPackets.udpPacket("10.0.0.1", "8.8.8.8", 5353, 53, new byte[]{1})));
        Path file = tmp.resolve("sample.pcap");
        Files.write(file, pcap);
        return file;
    }

    private static final class Out {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        final PrintStream stream = new PrintStream(bytes, true, StandardCharsets.UTF_8);

        String text() {
            return bytes.toString(StandardCharsets.UTF_8);
        }
    }

    @Test
    void summaryPrintsCounts() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        Out err = new Out();
        assertEquals(0, Main.run(new String[]{"summary", file.toString()}, out.stream, err.stream));
        String text = out.text();
        assertTrue(text.contains("Packets: 3"));
        assertTrue(text.contains("TCP: 2"));
        assertTrue(text.contains("UDP: 1"));
        assertTrue(text.contains("Link type: Ethernet"));
    }

    @Test
    void summaryJsonIsValidShape() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        assertEquals(0, Main.run(new String[]{"summary", file.toString(), "--json"}, out.stream, out.stream));
        String json = out.text().trim();
        assertTrue(json.startsWith("{"));
        assertTrue(json.contains("\"total_packets\":3"));
    }

    @Test
    void packetsWithFilterAndLimit() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        assertEquals(0, Main.run(new String[]{"packets", file.toString(),
                "--filter", "tcp and port 443", "--limit", "1"}, out.stream, out.stream));
        String[] lines = out.text().trim().split("\n");
        assertEquals(1, lines.length);
        assertTrue(lines[0].contains("TCP"));
        assertTrue(lines[0].contains("443"));
    }

    @Test
    void packetsJsonOutput() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        assertEquals(0, Main.run(new String[]{"packets", file.toString(), "--json"}, out.stream, out.stream));
        String json = out.text().trim();
        assertTrue(json.startsWith("[{"));
        assertTrue(json.contains("\"protocol\":\"TCP\""));
    }

    @Test
    void flowsListsFiveTuples() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        assertEquals(0, Main.run(new String[]{"flows", file.toString()}, out.stream, out.stream));
        String text = out.text();
        assertTrue(text.contains("10.0.0.1:49152"));
        assertTrue(text.contains("93.184.216.34:443"));
    }

    @Test
    void checkPassesOnCleanCapture() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        assertEquals(0, Main.run(new String[]{"check", file.toString()}, out.stream, out.stream));
        assertTrue(out.text().startsWith("OK: 3 packets"));
    }

    @Test
    void checkFailsOnMalformedPacket() throws Exception {
        byte[] good = TestPackets.tcpPacket("10.0.0.1", "10.0.0.2", 1, 80, Packet.FLAG_SYN, new byte[0]);
        byte[] bad = java.util.Arrays.copyOf(good, 20);
        Path file = tmp.resolve("bad.pcap");
        Files.write(file, TestPackets.pcapFile(List.of(good, bad)));
        Out out = new Out();
        Out err = new Out();
        assertEquals(2, Main.run(new String[]{"check", file.toString()}, out.stream, err.stream));
        assertTrue(err.text().contains("INVALID"));
    }

    @Test
    void missingFileExitsTwo() {
        Out out = new Out();
        Out err = new Out();
        assertEquals(2, Main.run(new String[]{"summary", tmp.resolve("nope.pcap").toString()},
                out.stream, err.stream));
        assertTrue(err.text().contains("error:"));
    }

    @Test
    void notAPcapFileExitsTwo() throws Exception {
        Path file = tmp.resolve("junk.pcap");
        Files.writeString(file, "this is not a pcap file at all, just text........");
        Out out = new Out();
        Out err = new Out();
        assertEquals(2, Main.run(new String[]{"summary", file.toString()}, out.stream, err.stream));
        assertTrue(err.text().contains("bad magic"));
    }

    @Test
    void unknownCommandExitsOne() {
        Out out = new Out();
        Out err = new Out();
        assertEquals(1, Main.run(new String[]{"explode", "x.pcap"}, out.stream, err.stream));
        assertTrue(err.text().contains("unknown command"));
    }

    @Test
    void missingFileArgumentExitsOne() {
        Out out = new Out();
        assertEquals(1, Main.run(new String[]{"summary"}, out.stream, out.stream));
    }

    @Test
    void badFilterExitsOne() throws Exception {
        Path file = writeSample();
        Out out = new Out();
        Out err = new Out();
        assertEquals(1, Main.run(new String[]{"packets", file.toString(),
                "--filter", "port 99999"}, out.stream, err.stream));
        assertTrue(err.text().contains("error:"));
    }

    @Test
    void helpAndVersionExitZero() {
        Out out = new Out();
        assertEquals(0, Main.run(new String[]{"--help"}, out.stream, out.stream));
        assertTrue(out.text().contains("Usage:"));
        assertEquals(0, Main.run(new String[]{"--version"}, out.stream, out.stream));
        assertTrue(out.text().contains("pcap-analyzer"));
    }
}
