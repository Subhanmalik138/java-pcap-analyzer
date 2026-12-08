package com.subhanmalik.pcap;

import java.util.ArrayList;
import java.util.List;
import java.util.function.Predicate;

/**
 * A small BPF-inspired filter language, parsed with a recursive-descent
 * parser. Grammar:
 *
 * <pre>
 *   expr      := or
 *   or        := and ( "or" and )*
 *   and       := unary ( "and" unary )*
 *   unary     := "not" unary | "(" expr ")" | primitive
 *   primitive := "tcp" | "udp" | "icmp" | "icmp6" | "arp" | "ip" | "ip6"
 *              | "vlan" [ number ]
 *              | [ "src" | "dst" ] "host" ipv4
 *              | [ "src" | "dst" ] "net" cidr
 *              | [ "src" | "dst" ] "port" number
 * </pre>
 *
 * <p>Examples: {@code tcp and port 443}, {@code src host 10.0.0.1 or dst net 192.168.0.0/16},
 * {@code not arp and udp}.
 */
public final class Filter {

    private Filter() {
    }

    /** Parses {@code text} into a packet predicate; null/blank matches everything. */
    public static Predicate<Packet> parse(String text) {
        if (text == null || text.isBlank()) {
            return p -> true;
        }
        List<String> tokens = tokenize(text);
        Parser parser = new Parser(tokens);
        Predicate<Packet> result = parser.parseOr();
        if (parser.hasMore()) {
            throw new IllegalArgumentException(
                    "unexpected token '" + parser.peek() + "' in filter '" + text + "'");
        }
        return result;
    }

    private static List<String> tokenize(String text) {
        String spaced = text.replace("(", " ( ").replace(")", " ) ");
        List<String> tokens = new ArrayList<>();
        for (String t : spaced.trim().split("\\s+")) {
            if (!t.isEmpty()) {
                tokens.add(t);
            }
        }
        return tokens;
    }

    private static final class Parser {
        private final List<String> tokens;
        private int pos;

        Parser(List<String> tokens) {
            this.tokens = tokens;
        }

        boolean hasMore() {
            return pos < tokens.size();
        }

        String peek() {
            return hasMore() ? tokens.get(pos) : "";
        }

        String next() {
            return hasMore() ? tokens.get(pos++) : "";
        }

        boolean accept(String word) {
            if (hasMore() && tokens.get(pos).equalsIgnoreCase(word)) {
                pos++;
                return true;
            }
            return false;
        }

        void expect(String word) {
            if (!accept(word)) {
                throw new IllegalArgumentException(
                        "expected '" + word + "' but found '" + peek() + "'");
            }
        }

        Predicate<Packet> parseOr() {
            Predicate<Packet> left = parseAnd();
            while (accept("or")) {
                Predicate<Packet> right = parseAnd();
                Predicate<Packet> l = left;
                left = p -> l.test(p) || right.test(p);
            }
            return left;
        }

        Predicate<Packet> parseAnd() {
            Predicate<Packet> left = parseUnary();
            while (accept("and")) {
                Predicate<Packet> right = parseUnary();
                Predicate<Packet> l = left;
                left = p -> l.test(p) && right.test(p);
            }
            return left;
        }

        Predicate<Packet> parseUnary() {
            if (accept("not")) {
                Predicate<Packet> inner = parseUnary();
                return inner.negate();
            }
            if (accept("(")) {
                Predicate<Packet> inner = parseOr();
                expect(")");
                return inner;
            }
            return parsePrimitive();
        }

        Predicate<Packet> parsePrimitive() {
            String word = next().toLowerCase();
            return switch (word) {
                case "tcp" -> Packet::isTcp;
                case "udp" -> Packet::isUdp;
                case "icmp" -> p -> p.ipProtocol == Packet.PROTO_ICMP;
                case "icmp6" -> p -> p.ipProtocol == Packet.PROTO_ICMP6;
                case "arp" -> Packet::isArp;
                case "ip" -> p -> p.ipVersion == 4;
                case "ip6" -> p -> p.ipVersion == 6;
                case "vlan" -> {
                    if (hasMore() && isNumber(peek())) {
                        int id = number(next(), 0, 4095, "VLAN id");
                        yield p -> p.vlanId == id;
                    }
                    yield p -> p.vlanId != -1;
                }
                case "src", "dst" -> {
                    boolean src = word.equals("src");
                    String kind = next().toLowerCase();
                    String value = next();
                    yield qualified(src, kind, value);
                }
                case "host", "net", "port" -> {
                    // Unqualified: match either direction.
                    String value = next();
                    Predicate<Packet> s = qualified(true, word, value);
                    Predicate<Packet> d = qualified(false, word, value);
                    yield p -> s.test(p) || d.test(p);
                }
                default -> throw new IllegalArgumentException(
                        "unknown filter primitive '" + word + "'");
            };
        }

        /** Builds a predicate for one direction from an already-read value token. */
        private Predicate<Packet> qualified(boolean src, String kind, String value) {
            return switch (kind) {
                case "host" -> {
                    requireIpv4(value);
                    yield p -> value.equals(src ? p.srcIp : p.dstIp);
                }
                case "net" -> networkPredicate(value, src);
                case "port" -> {
                    int port = number(value, 0, 65535, "port");
                    yield p -> (src ? p.srcPort : p.dstPort) == port;
                }
                default -> throw new IllegalArgumentException(
                        "expected host, net or port after qualifier, found '" + kind + "'");
            };
        }

        private Predicate<Packet> networkPredicate(String cidr, boolean src) {
            String[] parts = cidr.split("/", -1);
            if (parts.length != 2) {
                throw new IllegalArgumentException(
                        "bad CIDR '" + cidr + "' (expected a.b.c.d/prefix)");
            }
            requireIpv4(parts[0]);
            int prefix = number(parts[1], 0, 32, "CIDR prefix");
            long network = ipv4Long(parts[0]);
            long mask = prefix == 0 ? 0L : 0xFFFFFFFFL << (32 - prefix);
            long masked = network & mask;
            return p -> {
                String ip = src ? p.srcIp : p.dstIp;
                if (ip == null) {
                    return false;
                }
                return (ipv4Long(ip) & mask) == masked;
            };
        }
    }

    private static boolean isNumber(String s) {
        if (s.isEmpty()) {
            return false;
        }
        for (int i = 0; i < s.length(); i++) {
            if (!Character.isDigit(s.charAt(i))) {
                return false;
            }
        }
        return true;
    }

    private static int number(String s, int min, int max, String what) {
        if (!isNumber(s)) {
            throw new IllegalArgumentException("expected a number for " + what + ", found '" + s + "'");
        }
        int value;
        try {
            value = Integer.parseInt(s);
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("number out of range for " + what + ": '" + s + "'");
        }
        if (value < min || value > max) {
            throw new IllegalArgumentException(
                    what + " must be between " + min + " and " + max + ", found " + value);
        }
        return value;
    }

    private static void requireIpv4(String ip) {
        String[] parts = ip.split("\\.", -1);
        if (parts.length != 4) {
            throw new IllegalArgumentException("bad IPv4 address '" + ip + "'");
        }
        for (String part : parts) {
            number(part, 0, 255, "IPv4 octet");
        }
    }

    private static long ipv4Long(String ip) {
        String[] parts = ip.split("\\.");
        long value = 0;
        for (String part : parts) {
            value = (value << 8) | Integer.parseInt(part);
        }
        return value;
    }
}
