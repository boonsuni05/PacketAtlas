"""Generate deterministic Ethernet/IPv4 PCAPs with Python's standard library."""
from pathlib import Path
from struct import pack
from socket import inet_aton

HERE = Path(__file__).resolve().parent
CLIENT, SERVER = map(inet_aton, ("192.0.2.10", "192.0.2.53"))
QUESTION = b"\x03api\x07example\x04test\0" + pack("!HH", 1, 1)


def checksum(data):
    data += bytes(len(data) % 2)
    total = sum(int.from_bytes(data[i:i+2], "big") for i in range(0, len(data), 2))
    while total >> 16:
        total = (total & 65535) + (total >> 16)
    return total ^ 65535


def frame(proto, segment, reply):
    src, dst = (SERVER, CLIENT) if reply else (CLIENT, SERVER)
    if proto == 6:
        pseudo = src + dst + pack("!BBH", 0, proto, len(segment))
        segment = segment[:16] + pack("!H", checksum(pseudo + segment)) + segment[18:]
    ip = pack("!BBHHHBBH", 69, 0, 20+len(segment), 1, 0, 64, proto, 0) + src + dst
    a, b = bytes.fromhex("020000000001"), bytes.fromhex("020000000002")
    return (a+b if reply else b+a) + b"\x08\0" + ip[:10] + pack("!H", checksum(ip)) + ip[12:] + segment


def scenario(port, dns_ms, tcp_ms, retry=False, partial=False):
    def dns(reply):
        answer = b"\xc0\x0c" + pack("!HHIH", 1, 1, 60, 4) + SERVER if reply else b""
        msg = pack("!6H", port, 0x8180 if reply else 0x0100, 1, int(reply), 0, 0) + QUESTION + answer
        ports = (53, port) if reply else (port, 53)
        return frame(17, pack("!4H", *ports, 8+len(msg), 0) + msg, reply)

    def tcp(flags, seq, ack, reply=False):
        ports = (443, port+1) if reply else (port+1, 443)
        return frame(6, pack("!HHIIHHHH", *ports, seq, ack, 0x5000+flags, 4096, 0, 0), reply)

    yield 0, dns(False)
    if retry:
        yield 5, dns(False)
    yield dns_ms, dns(True)
    yield 500, tcp(2, port, 0)
    if retry:
        yield 504, tcp(2, port, 0)
    yield 510, tcp(18, 1000, port+1, True)
    if not partial:
        yield 500+tcp_ms, tcp(16, port+1, 1001)


def write(name, epoch, events):
    with (HERE / (name + ".pcap")).open("wb") as out:
        out.write(pack("<IHHIIII", 0xa1b2c3d4, 2, 4, 0, 0, 65535, 1))
        for ms, data in events:
            out.write(pack("<IIII", epoch + ms//1000, ms%1000*1000, len(data), len(data)) + data)


if __name__ == "__main__":
    write("baseline", 1600000000, scenario(40000, 20, 30))
    write("candidate", 1700000000, scenario(50000, 400, 32))
    write("unchanged", 1800000000, scenario(55000, 20, 30))
    write("retries", 1800000000, scenario(55000, 20, 30, retry=True, partial=True))
    repeated = list(scenario(41000, 20, 30))
    repeated.extend((ms+1000, data) for ms, data in scenario(42000, 25, 35))
    write("ambiguous", 1600000000, repeated)
