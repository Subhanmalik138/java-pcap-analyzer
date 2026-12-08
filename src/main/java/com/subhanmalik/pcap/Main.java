package com.subhanmalik.pcap;

import java.io.PrintStream;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Predicate;

/**
 * CLI entry point.
 *
 * <pre>
 *   pcap-analyzer summary &lt;file&gt; [--json]
 *   pcap-analyzer packets &lt;file&gt; [--filter "&lt;expr&gt;"] [--limit N] [--json]
 *   pcap-analyzer flows   &lt;file&gt; [--limit N] [--json]
 *   pcap-analyzer check   &lt;file&gt;
 * </pre>
 *
 * Exit codes: 0 ok, 1 usage error, 2 file / parse error (including a
 * structurally invalid capture or malformed packets under {@code check}).
 */
public final class Main {
    private static final String VERSION = "1.0.0";

    private Main() {
    }

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err));
    }

    static int run(String[] args, PrintStream out, PrintStream err) {
        if (args.length == 0 || args[0].equals("--help") || args[0].equals("-h")
                || args[0].equals("help")) {
            printUsage(out);
            return 0;
        }
        if (args[0].equals("--version") || args[0].equals("-V")) {
            out.println("pcap-analyzer " + VERSION);
            return 0;
        }

        String command = args[0];
        if (!command.equals("summary") && !command.equals("packets")
                && !command.equals("flows") && !command.equals("check")) {
            err.println("error: unknown command '" + command + "'");
            printUsage(err);
            return 1;
        }
        if (args.length < 2) {
            err.println("error: '" + command + "' needs a capture file");
            printUsage(err);
            return 1;
        }

        Options opts = parseOptions(args, err);
        if (opts == null) {
            return 1;
        }

        Capture capture;
        try {
            capture = PcapReader.readFile(Path.of(opts.file));
        } catch (PcapException e) {
            err.println("error: " + e.getMessage());
            return 2;
        }

        List<Packet> packets = new ArrayList<>();
        for (RawPacket raw : capture.packets()) {
            packets.add(PacketDecoder.decode(raw, capture.linkType()));
        }

        try {
            return switch (command) {
                case "summary" -> summary(capture, packets, opts, out);
                case "packets" -> listPackets(packets, opts, out);
                case "flows" -> listFlows(packets, opts, out);
                case "check" -> check(capture, packets, out, err);
                default -> 1;
            };
        } catch (IllegalArgumentException e) {
            err.println("error: " + e.getMessage());
            return 1;
        }
    }

    private static final class Options {
        String file;
        String filter;
        int limit = -1;
        boolean json;
    }

    private static Options parseOptions(String[] args, PrintStream err) {
        Options o = new Options();
        o.file = args[1];
        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--filter" -> {
                    if (i + 1 >= args.length) {
                        err.println("error: --filter needs an expression");
                        return null;
                    }
                    o.filter = args[++i];
                }
                case "--limit" -> {
                    if (i + 1 >= args.length) {
                        err.println("error: --limit needs a number");
                        return null;
                    }
                    try {
                        o.limit = Integer.parseInt(args[++i]);
                    } catch (NumberFormatException e) {
                        err.println("error: --limit needs a number, got '" + args[i] + "'");
                        return null;
                    }
                    if (o.limit < 0) {
                        err.println("error: --limit must be >= 0");
                        return null;
                    }
                }
                case "--json" -> o.json = true;
                default -> {
                    err.println("error: unknown option '" + args[i] + "'");
                    return null;
                }
            }
        }
        return o;
    }

    private static int summary(Capture capture, List<Packet> packets, Options opts, PrintStream out) {
        Analyzer.Stats stats = Analyzer.analyze(packets);
        if (opts.json) {
            out.println(Json.stats(stats));
            return 0;
        }
        out.println("Capture: " + opts.file);
        out.println("Link type: " + capture.linkTypeName()
                + (capture.nanoResolution() ? " (nanosecond timestamps)" : ""));
        out.println("Packets: " + stats.totalPackets);
        out.println("Bytes (on the wire): " + stats.totalBytes
                + "  (captured: " + stats.totalCapturedBytes + ")");
        out.printf("Duration: %.6f s%n", stats.durationSeconds());
        out.println("Packet size: min " + stats.minPacketSize
                + ", max " + stats.maxPacketSize
                + ", avg " + String.format("%.1f", stats.averagePacketSize()));
        out.println("Malformed: " + stats.malformedCount
                + "   Truncated: " + stats.truncatedCount);
        out.println();
        printCounts(out, "Protocols", stats.protocolCounts);
        printCounts(out, "EtherTypes", stats.etherTypeCounts);
        printCounts(out, "TCP flags", stats.tcpFlagCounts);
        printTop(out, "Top talkers (source IP)", stats.topTalkers);
        printTop(out, "Top destination ports", stats.topPorts);
        return 0;
    }

    private static void printCounts(PrintStream out, String title, Map<String, Long> counts) {
        if (counts.isEmpty()) {
            return;
        }
        out.println(title + ":");
        counts.forEach((k, v) -> out.println("  " + k + ": " + v));
    }

    private static void printTop(PrintStream out, String title, List<Map.Entry<String, Long>> top) {
        if (top.isEmpty()) {
            return;
        }
        out.println(title + ":");
        top.forEach(e -> out.println("  " + e.getKey() + ": " + e.getValue() + " packets"));
    }

    private static int listPackets(List<Packet> packets, Options opts, PrintStream out) {
        Predicate<Packet> filter = Filter.parse(opts.filter);
        List<Packet> shown = new ArrayList<>();
        for (Packet p : packets) {
            if (filter.test(p)) {
                shown.add(p);
            }
            if (opts.limit >= 0 && shown.size() >= opts.limit) {
                break;
            }
        }
        if (opts.json) {
            out.println(Json.packets(shown));
            return 0;
        }
        for (Packet p : shown) {
            StringBuilder line = new StringBuilder();
            line.append(String.format("#%-5d %12.6f  ", p.index, p.timestampSeconds()));
            if (p.hasIp()) {
                line.append(p.srcIp);
                if (p.srcPort != -1) {
                    line.append(':').append(p.srcPort);
                }
                line.append(" > ").append(p.dstIp);
                if (p.dstPort != -1) {
                    line.append(':').append(p.dstPort);
                }
                line.append(' ');
            } else if (p.isArp()) {
                line.append(p.arpSenderIp).append(" > ").append(p.arpTargetIp).append(' ');
            } else if (p.srcMac != null) {
                line.append(p.srcMac).append(" > ").append(p.dstMac).append(' ');
            }
            line.append(p.protocolName());
            if (p.isTcp() && !p.tcpFlagString().isEmpty()) {
                line.append(" [").append(p.tcpFlagString()).append(']');
            }
            if (p.icmpType != -1) {
                line.append(" type=").append(p.icmpType).append(" code=").append(p.icmpCode);
            }
            if (p.vlanId != -1) {
                line.append(" vlan=").append(p.vlanId);
            }
            line.append(" len=").append(p.originalLen);
            if (p.malformed != null) {
                line.append("  MALFORMED: ").append(p.malformed);
            }
            out.println(line);
        }
        return 0;
    }

    private static int listFlows(List<Packet> packets, Options opts, PrintStream out) {
        List<Analyzer.Flow> flows = Analyzer.flows(packets);
        if (opts.limit >= 0 && flows.size() > opts.limit) {
            flows = flows.subList(0, opts.limit);
        }
        if (opts.json) {
            out.println(Json.flows(flows));
            return 0;
        }
        if (flows.isEmpty()) {
            out.println("No TCP/UDP flows in this capture.");
            return 0;
        }
        out.printf("%-5s %-21s %-21s %8s %10s %10s%n",
                "Proto", "Source", "Destination", "Packets", "Bytes", "Duration");
        for (Analyzer.Flow f : flows) {
            out.printf("%-5s %-21s %-21s %8d %10d %9.3fs%n",
                    f.protocol, f.srcIp + ":" + f.srcPort, f.dstIp + ":" + f.dstPort,
                    f.packets, f.bytes, f.durationSeconds());
        }
        return 0;
    }

    private static int check(Capture capture, List<Packet> packets, PrintStream out, PrintStream err) {
        Analyzer.Stats stats = Analyzer.analyze(packets);
        if (stats.malformedCount == 0) {
            out.println("OK: " + stats.totalPackets + " packets, link type "
                    + capture.linkTypeName() + ", no malformed packets");
            return 0;
        }
        err.println("INVALID: " + stats.malformedCount + " of " + stats.totalPackets
                + " packets are malformed");
        for (Packet p : packets) {
            if (p.malformed != null) {
                err.println("  #" + p.index + ": " + p.malformed);
            }
        }
        return 2;
    }

    private static void printUsage(PrintStream out) {
        out.println("pcap-analyzer " + VERSION + " — PCAP network capture analyzer");
        out.println();
        out.println("Usage:");
        out.println("  pcap-analyzer summary <file> [--json]");
        out.println("  pcap-analyzer packets <file> [--filter \"<expr>\"] [--limit N] [--json]");
        out.println("  pcap-analyzer flows   <file> [--limit N] [--json]");
        out.println("  pcap-analyzer check   <file>");
        out.println();
        out.println("Filter language (BPF-lite): tcp, udp, icmp, icmp6, arp, ip, ip6, vlan [id],");
        out.println("  [src|dst] host <ip>, [src|dst] net <cidr>, [src|dst] port <n>,");
        out.println("  combined with and / or / not and parentheses.");
        out.println();
        out.println("Examples:");
        out.println("  pcap-analyzer summary capture.pcap");
        out.println("  pcap-analyzer packets capture.pcap --filter \"tcp and port 443\" --limit 20");
        out.println("  pcap-analyzer flows capture.pcap --json");
    }
}
