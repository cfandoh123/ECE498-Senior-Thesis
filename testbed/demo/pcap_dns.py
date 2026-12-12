"""Read TCP DNS on a selected port from tcpdump PCAPs, without extra packages.

The original capture stays untouched. TCP payloads are reassembled by flow so
DNS evidence does not depend on tcpdump recognizing a nonstandard server port.
This lab uses IPv4 and classic PCAP with Ethernet or Linux cooked headers.
"""
from collections import defaultdict
from pathlib import Path
import socket
import struct


def dns_name(message, offset):
    """Decode a possibly compressed DNS name and its following offset, rejecting pointer
    loops.
    """
    labels, visited, end = [], set(), None
    while True:
        if offset in visited or offset >= len(message):
            raise ValueError("Invalid compressed DNS name")
        visited.add(offset)
        length = message[offset]
        offset += 1
        if length & 0xc0 == 0xc0:
            if offset >= len(message):
                raise ValueError("Truncated DNS pointer")
            if end is None:
                end = offset + 1
            offset = ((length & 0x3f) << 8) | message[offset]
            continue
        if length & 0xc0 or offset + length > len(message):
            raise ValueError("Invalid DNS label")
        if length == 0:
            return ".".join(labels).lower() + ".", end if end is not None else offset
        labels.append(message[offset:offset + length].decode("ascii"))
        offset += length


def read_dns_tcp(path, port=5300):
    """Reassemble captured IPv4 TCP streams and decode DNS messages on the chosen port.

    Support classic PCAP with Ethernet or Linux cooked headers. Reject fragments,
    unsupported formats and ambiguous/truncated data instead of silently inventing DNS
    evidence.
    """
    data = Path(path).read_bytes()
    if len(data) < 24:
        raise ValueError("Truncated PCAP header")
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        endian = "<"
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        endian = ">"
    else:
        raise ValueError("Expected classic PCAP")
    link = struct.unpack_from(endian + "I", data, 20)[0] & 0xffff
    if link not in (1, 113, 276):
        raise ValueError("Unsupported PCAP link type: " + str(link))
    flows = defaultdict(list)
    offset = 24
    while offset < len(data):
        if offset + 16 > len(data):
            raise ValueError("Truncated PCAP packet header")
        size = struct.unpack_from(endian + "I", data, offset + 8)[0]
        offset += 16
        packet = data[offset:offset + size]
        if len(packet) != size:
            raise ValueError("Truncated captured packet")
        offset += size
        ip_offset, protocol_offset = {1: (14, 12), 113: (16, 14), 276: (20, 0)}[link]
        if len(packet) < ip_offset + 20 or packet[protocol_offset:protocol_offset + 2] != b"\x08\x00":
            continue
        header = (packet[ip_offset] & 0x0f) * 4
        total = struct.unpack_from("!H", packet, ip_offset + 2)[0]
        if packet[ip_offset + 9] != 6:
            continue
        if struct.unpack_from("!H", packet, ip_offset + 6)[0] & 0x3fff:
            raise ValueError("Fragmented TCP requires a different decoder")
        tcp = ip_offset + header
        if len(packet) < tcp + 20:
            raise ValueError("Truncated TCP header")
        source_port, dest_port, sequence = struct.unpack_from("!HHI", packet, tcp)
        if port not in (source_port, dest_port):
            continue
        tcp_size = (packet[tcp + 12] >> 4) * 4
        payload = packet[tcp + tcp_size:ip_offset + total]
        if not payload:
            continue
        flow = (socket.inet_ntoa(packet[ip_offset + 12:ip_offset + 16]), source_port,
                socket.inet_ntoa(packet[ip_offset + 16:ip_offset + 20]), dest_port)
        flows[flow].append((sequence, payload))
    records = []
    for flow, segments in flows.items():
        segments.sort(key=lambda value: value[0])
        start = segments[0][0]
        stream = bytearray()
        for sequence, payload in segments:
            position = sequence - start
            if position > len(stream):
                raise ValueError("Gap in captured DNS TCP stream")
            overlap = min(len(payload), len(stream) - position)
            if stream[position:position + overlap] != payload[:overlap]:
                raise ValueError("Conflicting TCP retransmission")
            stream.extend(payload[overlap:])
        offset = 0
        while offset < len(stream):
            if offset + 2 > len(stream):
                raise ValueError("Incomplete DNS TCP length")
            size = struct.unpack_from("!H", stream, offset)[0]
            offset += 2
            message = stream[offset:offset + size]
            if size < 12 or len(message) != size:
                raise ValueError("Incomplete DNS TCP message")
            offset += size
            identifier, flags, questions, answers = struct.unpack_from("!HHHH", message, 0)
            cursor = 12
            for _ in range(questions):
                name, cursor = dns_name(message, cursor)
                qtype, qclass = struct.unpack_from("!HH", message, cursor)
                cursor += 4
                records.append(dict(source=flow[0], source_port=flow[1], destination=flow[2],
                                    destination_port=flow[3], id=identifier, name=name, qtype=qtype,
                                    qclass=qclass, response=bool(flags & 0x8000), rcode=flags & 0x0f,
                                    answer_count=answers))
    return records
