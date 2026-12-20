"""Disposable isolated dual-stack lab only. Record synthetic probes, never IPs or packet bodies."""
import asyncio
import csv
import datetime
import ipaddress
import re
import sys

DEST = ("198.18.0.2", "2001:db8:1::2")
CLIENT = {"198.18.0.10", "2001:db8:1::10"}
RELAY = {"198.18.0.20", "2001:db8:1::20"}
output = csv.writer(sys.stdout, lineterminator="\n")


def event(peer, kind, app):
    family = ipaddress.ip_address(peer).version
    route = "direct" if peer in CLIENT else "via" if peer in RELAY else "unknown"
    output.writerow((datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="milliseconds"),
                     "v" + str(family), kind, app, route))
    sys.stdout.flush()


def dns(data, peer):
    if len(data) < 18 or data[4:6] != b"\0\1":
        return None
    n = data[12]
    label = data[13:13+n].lower()
    if not re.fullmatch(rb"[ab][or]-[0-9]{1,20}", label):
        return None
    suffix = b"\x02yg\x04test\0"
    start = 13+n
    end = start+len(suffix)+4
    if data[start:end-4].lower() != suffix or len(data) < end:
        return None
    event(peer, "dns-os" if label[1:2] == b"o" else "dns-raw", chr(label[0]).upper())
    return data[:2] + b"\x81\x83\0\1" + bytes(6) + data[12:end]  # synthetic NXDOMAIN


class Datagram(asyncio.DatagramProtocol):
    def __init__(self, port):
        self.port = port

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        if self.port == 53:
            answer = dns(data, addr[0])
            if answer:
                self.transport.sendto(answer, addr)
        elif data in (b"YA", b"YB"):
            event(addr[0], "udp", chr(data[1]))
            self.transport.sendto(data, addr)


async def tcp(reader, writer):
    try:
        while True:
            data = await reader.readexactly(3)
            if data[:1] != b"Y" or data[1] not in b"AB" or data[2] not in b"NP":
                break
            event(writer.get_extra_info("peername")[0], "tcp-new" if data[2] == 78 else "tcp-held", chr(data[1]))
            writer.write(data)
            await writer.drain()
    except (asyncio.IncompleteReadError, OSError):
        pass
    finally:
        writer.close()


async def main():
    loop = asyncio.get_running_loop()
    servers = []
    for address in DEST:
        servers.append(await asyncio.start_server(tcp, address, 18080))
        for port in (18081, 53):
            await loop.create_datagram_endpoint(lambda: Datagram(port), local_addr=(address, port))
    output.writerow(("utc", "family", "protocol", "app", "route"))
    await asyncio.gather(*(s.serve_forever() for s in servers))


if __name__ == "__main__":
    asyncio.run(main())
