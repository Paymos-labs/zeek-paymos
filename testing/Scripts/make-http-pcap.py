#!/usr/bin/env python3
"""Minimal zero-dependency PCAP generator for Zeek HTTP integration tests.

Reads a JSON array of connection definitions from stdin (or a JSON file path)
and writes a valid Ethernet/IPv4/TCP PCAP file with RFC 1071 checksums and
deterministic timestamps so Zeek's HTTP analyzer and network_time() execute
end-to-end without committing binary traces.
"""

import json
import socket
import struct
import sys

ETH_SRC = b"\x02\x00\x00\x00\x00\x01"
ETH_DST = b"\x02\x00\x00\x00\x00\x02"
ETH_TYPE_IPV4 = 0x0800
MSS = 1400


def checksum16(data: bytes) -> int:
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) + data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def build_tcp_frame(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes,
    ip_id: int,
    client_to_server: bool,
) -> bytes:
    src_bytes = socket.inet_aton(src_ip)
    dst_bytes = socket.inet_aton(dst_ip)

    tcp_hdr_no_csum = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (5 << 4),
        flags,
        65535,
        0,
        0,
    )
    pseudo = struct.pack("!4s4sBBH", src_bytes, dst_bytes, 0, 6, len(tcp_hdr_no_csum) + len(payload))
    tcp_csum = checksum16(pseudo + tcp_hdr_no_csum + payload)
    tcp_hdr = struct.pack(
        "!HHIIBBHHH",
        src_port,
        dst_port,
        seq & 0xFFFFFFFF,
        ack & 0xFFFFFFFF,
        (5 << 4),
        flags,
        65535,
        tcp_csum,
        0,
    )

    total_len = 20 + len(tcp_hdr) + len(payload)
    ip_hdr_no_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,
        64,
        6,
        0,
        src_bytes,
        dst_bytes,
    )
    ip_csum = checksum16(ip_hdr_no_csum)
    ip_hdr = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        0,
        total_len,
        ip_id & 0xFFFF,
        0x4000,
        64,
        6,
        ip_csum,
        src_bytes,
        dst_bytes,
    )

    eth_hdr = (ETH_DST + ETH_SRC if client_to_server else ETH_SRC + ETH_DST) + struct.pack("!H", ETH_TYPE_IPV4)
    return eth_hdr + ip_hdr + tcp_hdr + payload


def write_pcap(out_path: str, connections: list) -> None:
    packets = []
    ip_id = 1

    for idx, conn in enumerate(connections):
        c_ip = conn.get("src_ip", "10.0.0.10")
        s_ip = conn.get("dst_ip", "198.51.100.10")
        c_port = int(conn.get("src_port", 40000 + idx))
        s_port = int(conn.get("dst_port", 80))
        ts = float(conn.get("ts", 1700000000.0))

        c_seq = 1000 + idx * 100000
        s_seq = 5000 + idx * 100000

        def emit(c2s: bool, flags: int, payload: bytes = b"") -> None:
            nonlocal ts, ip_id, c_seq, s_seq
            if c2s:
                frame = build_tcp_frame(c_ip, s_ip, c_port, s_port, c_seq, s_seq, flags, payload, ip_id, True)
                c_seq += len(payload) + (1 if (flags & 0x03) else 0)
            else:
                frame = build_tcp_frame(s_ip, c_ip, s_port, c_port, s_seq, c_seq, flags, payload, ip_id, False)
                s_seq += len(payload) + (1 if (flags & 0x03) else 0)
            packets.append((ts, frame))
            ts += 0.001
            ip_id += 1

        # TCP 3-way handshake
        emit(True, 0x02)   # SYN
        emit(False, 0x12)  # SYN-ACK
        emit(True, 0x10)   # ACK

        for ex in conn.get("exchanges", []):
            req_bytes = ex["request"].encode("utf-8") if isinstance(ex.get("request"), str) else b""
            for off in range(0, len(req_bytes), MSS):
                emit(True, 0x18, req_bytes[off : off + MSS])
            if req_bytes:
                emit(False, 0x10)

            responses = ex.get("responses")
            if responses is None:
                resp = ex.get("response")
                responses = [resp] if resp else []

            for resp_str in responses:
                resp_bytes = resp_str.encode("utf-8")
                for off in range(0, len(resp_bytes), MSS):
                    emit(False, 0x18, resp_bytes[off : off + MSS])
                if resp_bytes:
                    emit(True, 0x10)

        # TCP teardown
        emit(True, 0x11)   # FIN-ACK
        emit(False, 0x11)  # FIN-ACK
        emit(True, 0x10)   # ACK

    with open(out_path, "wb") as fh:
        # Global PCAP header (little-endian, microsecond timestamps, Ethernet linktype 1)
        fh.write(struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        for pkt_ts, frame in packets:
            total_usec = int(round(pkt_ts * 1_000_000))
            sec, usec = divmod(total_usec, 1_000_000)
            fh.write(struct.pack("<IIII", sec, usec, len(frame), len(frame)))
            fh.write(frame)


def main() -> int:
    if len(sys.argv) < 2:
        sys.stderr.write("usage: make-http-pcap.py <output.pcap> [spec.json]\n")
        return 1
    out_path = sys.argv[1]
    if len(sys.argv) >= 3:
        with open(sys.argv[2], "r", encoding="utf-8") as fh:
            spec = json.load(fh)
    else:
        spec = json.load(sys.stdin)
    write_pcap(out_path, spec)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
