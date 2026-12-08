# PcapLens — PCAP Network Capture Analyzer

A zero-dependency Java CLI that reads classic pcap files and tells you what's
inside them: per-packet protocol decoding, capture summaries, 5-tuple flow
tables, and a small BPF-inspired filter language. Built for inspecting
captures on machines where Wireshark or tshark isn't available — and for
anyone who wants to see how the pcap format and the TCP/IP stack actually
fit together, byte by byte.

## What it does

- **Parses classic pcap files** — all four magic numbers: microsecond and
  nanosecond timestamps, little- and big-endian. Corrupt files are reported
  with the exact record that failed, not silently skipped.
- **Decodes packets** — Ethernet (including 802.1Q VLAN tags), Linux cooked
  capture, raw IP and BSD loopback; IPv4 and IPv6 (with extension-header
  skipping); TCP, UDP, ICMP/ICMPv6 and ARP. A packet cut short mid-header is
  kept with whatever was decoded, flagged as malformed — never dropped.
- **Summarises captures** — packet/byte counts, duration, size range,
  protocol and EtherType breakdowns, TCP flag counts, top talkers and top
  destination ports.
- **Lists flows** — 5-tuple (protocol, src ip:port, dst ip:port) tables with
  packet/byte counts and durations, biggest first.
- **Filters packets** with a small BPF-lite language (see below).
- **Validates captures** — `check` exits non-zero on structurally invalid
  files or malformed packets, so it works as a CI gate.
- **Emits JSON** — every command takes `--json` for scripting.

## Design decisions

1. **Zero dependencies, JDK only.** The pcap format and every protocol are
   parsed by hand. That is the point: the interesting work here *is* the
   parsing — byte order, header lengths, extension headers, fragmentation.
   Nothing to install beyond a JDK 17+.
2. **Decode is total, never throwing.** `PacketDecoder` returns a `Packet`
   for every record, even a truncated one, and records the reason in
   `malformed`. Analysis code never has to guess whether a packet was
   skipped, and `check` can point at the exact packet that is broken.
3. **The reader is strict about structure, lenient about content.**
   A bad magic or a truncated record header is a hard error (the file
   cannot be trusted); a short packet body is data, reported per packet.
   That split mirrors how real capture tools behave.
4. **Filters are a real little language, not string matching.** A
   recursive-descent parser turns `tcp and port 443` into a composable
   predicate, so `and`/`or`/`not` and parentheses nest the way you'd expect.
   Unqualified `host`/`net`/`port` match either direction, `src`/`dst`
   pin one.

## Usage

Build (needs JDK 17+):

```bash
./build.sh            # compiles and builds out/pcap-analyzer.jar
./build.sh test       # compiles and runs the JUnit suite
```

Run:

```bash
java -jar out/pcap-analyzer.jar summary examples/sample.pcap
java -jar out/pcap-analyzer.jar packets examples/sample.pcap --filter "tcp and port 443"
java -jar out/pcap-analyzer.jar flows examples/sample.pcap --json
java -jar out/pcap-analyzer.jar check examples/sample.pcap
```

### Filter language

```
tcp, udp, icmp, icmp6, arp, ip, ip6, vlan [id]
[src|dst] host <ipv4>
[src|dst] net <cidr>        # e.g. net 192.168.0.0/16
[src|dst] port <number>
```

Combined with `and`, `or`, `not` and parentheses. Keywords are
case-insensitive.

```
tcp and port 443
src host 10.0.0.1 or dst net 192.168.0.0/16
not arp and udp
tcp and (port 80 or port 443)
```

### Example output

```
$ java -jar out/pcap-analyzer.jar summary examples/sample.pcap
Capture: examples/sample.pcap
Link type: Ethernet
Packets: 6
Bytes (on the wire): 331  (captured: 331)
Duration: 5.000000 s
Packet size: min 42, max 91, avg 55.2
Malformed: 0   Truncated: 0

Protocols:
  TCP: 3
  UDP: 1
  ICMP: 1
  ARP: 1
```

## Exit codes

| Code | Meaning |
| ---- | ------- |
| 0 | Success (for `check`: no malformed packets) |
| 1 | Usage error (unknown command, bad option, bad filter) |
| 2 | File error — unreadable file, bad magic, truncated record, or malformed packets under `check` |

## Project layout

```
src/main/java/com/subhanmalik/pcap/
  PcapReader.java     classic pcap parsing (magic, byte order, nano/micro)
  PacketDecoder.java  link / network / transport decoding
  Packet.java         decoded packet model (builder, TCP flag helpers)
  Filter.java         BPF-lite filter language (recursive-descent parser)
  Analyzer.java       one-pass stats + 5-tuple flow table
  Json.java           hand-rolled JSON writer for --json output
  Main.java           CLI (summary / packets / flows / check)
src/test/java/com/subhanmalik/pcap/
  TestPackets.java    synthetic packet + pcap builders (no real captures needed)
  PcapReaderTest, PacketDecoderTest, FilterTest, AnalyzerTest, JsonTest, MainTest
examples/sample.pcap  a 6-packet capture (TCP handshake + HTTP, DNS, ping, ARP)
```

## Tests

62 JUnit 5 tests, run with `./build.sh test`. The suite builds its own
packets and pcap files byte by byte (see `TestPackets`), so no fixture
captures are needed: both byte orders, nano/micro timestamps, VLAN tags,
IPv6, truncated headers, corrupt magics, every filter primitive, flow
grouping, and CLI exit codes are covered.

## Tech stack

- Java 17, no runtime dependencies
- JUnit 5 (test only, fetched once by `build.sh` if missing)

## Limitations

- Classic pcap only — pcapng files are rejected with a clear error.
- No live capture and no BPF kernel filters; this is an offline file
  analyzer, not a sniffer.
- IPv6 extension headers beyond Hop-by-Hop / Routing / Destination
  Options / Fragment are treated as the transport protocol.
- Non-first IPv4 fragments are reported as malformed (no reassembly).
