package com.subhanmalik.pcap;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.List;

/** Builds synthetic packets and pcap files for tests (no real captures needed). */
final class TestPackets {

    private TestPackets() {
    }

    static byte[] mac(String s) {
        String[] parts = s.split(":");
        byte[] out = new byte[6];
        for (int i = 0; i < 6; i++) {
            out[i] = (byte) Integer.parseInt(parts[i], 16);
        }
        return out;
    }

    static byte[] ipv4(String s) {
        String[] parts = s.split("\\.");
        byte[] out = new byte[4];
        for (int i = 0; i < 4; i++) {
            out[i] = (byte) Integer.parseInt(parts[i]);
        }
        return out;
    }

    private static byte[] ethernet(byte[] dstMac, byte[] srcMac, int etherType, byte[] payload) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.write(dstMac);
            d.write(srcMac);
            d.writeShort(etherType);
            d.write(payload);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    static byte[] ipv4Header(String srcIp, String dstIp, int protocol, int totalLen, int ttl) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.writeByte(0x45); // version 4, IHL 5
            d.writeByte(0); // TOS
            d.writeShort(totalLen);
            d.writeShort(0x1234); // identification
            d.writeShort(0x4000); // don't fragment
            d.writeByte(ttl);
            d.writeByte(protocol);
            d.writeShort(0); // checksum (not validated)
            d.write(ipv4(srcIp));
            d.write(ipv4(dstIp));
            return bos.toByteArray();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    static byte[] tcpHeader(int srcPort, int dstPort, int flags, long seq, long ack, byte[] payload) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.writeShort(srcPort);
            d.writeShort(dstPort);
            d.writeInt((int) seq);
            d.writeInt((int) ack);
            d.writeShort((5 << 12) | flags); // data offset 5, flags
            d.writeShort(64240); // window
            d.writeShort(0); // checksum
            d.writeShort(0); // urgent pointer
            d.write(payload);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    static byte[] udpHeader(int srcPort, int dstPort, byte[] payload) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.writeShort(srcPort);
            d.writeShort(dstPort);
            d.writeShort(8 + payload.length);
            d.writeShort(0);
            d.write(payload);
            return bos.toByteArray();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** Ethernet / IPv4 / TCP, flags as Packet.FLAG_* bits. */
    static byte[] tcpPacket(String srcIp, String dstIp, int srcPort, int dstPort,
                            int flags, byte[] payload) {
        byte[] tcp = tcpHeader(srcPort, dstPort, flags, 1000, 0, payload);
        byte[] ip = ipv4Header(srcIp, dstIp, 6, 20 + tcp.length, 64);
        return ethernet(mac("aa:bb:cc:dd:ee:01"), mac("aa:bb:cc:dd:ee:02"), 0x0800,
                concat(ip, tcp));
    }

    /** Ethernet / IPv4 / UDP. */
    static byte[] udpPacket(String srcIp, String dstIp, int srcPort, int dstPort, byte[] payload) {
        byte[] udp = udpHeader(srcPort, dstPort, payload);
        byte[] ip = ipv4Header(srcIp, dstIp, 17, 20 + udp.length, 64);
        return ethernet(mac("aa:bb:cc:dd:ee:01"), mac("aa:bb:cc:dd:ee:02"), 0x0800,
                concat(ip, udp));
    }

    /** Ethernet / IPv4 / ICMP. */
    static byte[] icmpPacket(String srcIp, String dstIp, int type, int code, byte[] payload) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.writeByte(type);
            d.writeByte(code);
            d.writeShort(0);
            d.write(payload);
            byte[] icmp = bos.toByteArray();
            byte[] ip = ipv4Header(srcIp, dstIp, 1, 20 + icmp.length, 64);
            return ethernet(mac("aa:bb:cc:dd:ee:01"), mac("aa:bb:cc:dd:ee:02"), 0x0800,
                    concat(ip, icmp));
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** Ethernet / ARP request or reply. */
    static byte[] arpPacket(int op, String senderIp, String targetIp) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.writeShort(1); // Ethernet
            d.writeShort(0x0800); // IPv4
            d.writeByte(6);
            d.writeByte(4);
            d.writeShort(op);
            d.write(mac("aa:bb:cc:dd:ee:01"));
            d.write(ipv4(senderIp));
            d.write(mac("00:00:00:00:00:00"));
            d.write(ipv4(targetIp));
            return ethernet(mac("ff:ff:ff:ff:ff:ff"), mac("aa:bb:cc:dd:ee:01"), 0x0806,
                    bos.toByteArray());
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** Ethernet / IPv6 / TCP. */
    static byte[] ipv6TcpPacket(String srcIp, String dstIp, int srcPort, int dstPort, int flags) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            byte[] tcp = tcpHeader(srcPort, dstPort, flags, 500, 0, new byte[0]);
            d.writeInt(0x60000000); // version 6
            d.writeShort(tcp.length); // payload length
            d.writeByte(6); // next header: TCP
            d.writeByte(64); // hop limit
            d.write(ipv6Bytes(srcIp));
            d.write(ipv6Bytes(dstIp));
            d.write(tcp);
            return ethernet(mac("aa:bb:cc:dd:ee:01"), mac("aa:bb:cc:dd:ee:02"), 0x86DD,
                    bos.toByteArray());
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    /** Ethernet / 802.1Q VLAN / IPv4 / TCP. */
    static byte[] vlanTcpPacket(int vlanId, String srcIp, String dstIp, int dstPort) {
        try {
            ByteArrayOutputStream bos = new ByteArrayOutputStream();
            DataOutputStream d = new DataOutputStream(bos);
            d.write(mac("aa:bb:cc:dd:ee:01"));
            d.write(mac("aa:bb:cc:dd:ee:02"));
            d.writeShort(0x8100);
            d.writeShort(vlanId);
            d.writeShort(0x0800);
            byte[] tcp = tcpHeader(1234, dstPort, Packet.FLAG_SYN, 1, 0, new byte[0]);
            byte[] ip = ipv4Header(srcIp, dstIp, 6, 20 + tcp.length, 64);
            d.write(concat(ip, tcp));
            return bos.toByteArray();
        } catch (IOException e) {
            throw new AssertionError(e);
        }
    }

    static byte[] ipv6Bytes(String ip) {
        try {
            return java.net.InetAddress.getByName(ip).getAddress();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    static byte[] concat(byte[] a, byte[] b) {
        byte[] out = new byte[a.length + b.length];
        System.arraycopy(a, 0, out, 0, a.length);
        System.arraycopy(b, 0, out, a.length, b.length);
        return out;
    }

    /** Wraps packet frames in a classic pcap file (microsecond, little-endian). */
    static byte[] pcapFile(List<byte[]> packets) {
        return pcapFile(packets, true, false);
    }

    static byte[] pcapFile(List<byte[]> packets, boolean littleEndian, boolean nano) {
        ByteOrder order = littleEndian ? ByteOrder.LITTLE_ENDIAN : ByteOrder.BIG_ENDIAN;
        ByteBuffer buf = ByteBuffer.allocate(24 + packets.stream()
                .mapToInt(p -> 16 + p.length).sum());
        buf.order(order);
        buf.putInt(nano ? 0xA1B23C4D : 0xA1B2C3D4);
        buf.putShort((short) 2);
        buf.putShort((short) 4);
        buf.putInt(0); // thiszone
        buf.putInt(0); // sigfigs
        buf.putInt(65535); // snaplen
        buf.putInt(1); // Ethernet
        long ts = 1_700_000_000L;
        for (byte[] p : packets) {
            buf.putInt((int) ts);
            buf.putInt(0);
            buf.putInt(p.length);
            buf.putInt(p.length);
            buf.put(p);
            ts++;
        }
        return buf.array();
    }
}
