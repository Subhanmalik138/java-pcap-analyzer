package com.subhanmalik.pcap;

/** Thrown when a capture file is structurally invalid or cannot be parsed. */
public class PcapException extends RuntimeException {
    public PcapException(String message) {
        super(message);
    }

    public PcapException(String message, Throwable cause) {
        super(message, cause);
    }
}
