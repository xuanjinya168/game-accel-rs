#!/usr/bin/env python3
"""Measure the public source addresses of fresh TCP and UDP connections."""
import argparse
import asyncio
import ipaddress
import socket
import sys

# The UDP response (one source IP) always fits inside the request.
REQUEST = b"GameAccel egress check v1".ljust(64, b" ") + b"\n"


class UdpReflector(asyncio.DatagramProtocol):
    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, peer):
        if data == REQUEST:
            self.transport.sendto(peer[0].encode("ascii") + b"\n", peer)


async def tcp_reflect(reader, writer):
    try:
        if await asyncio.wait_for(reader.readexactly(len(REQUEST)), 3) == REQUEST:
            writer.write(writer.get_extra_info("peername")[0].encode("ascii") + b"\n")
            await writer.drain()
    except (OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
        pass
    finally:
        writer.close()


async def serve(address, port):
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    async with await asyncio.start_server(tcp_reflect, str(address), port, family=family) as tcp:
        udp, _ = await asyncio.get_running_loop().create_datagram_endpoint(
            UdpReflector, local_addr=(str(address), port), family=family
        )
        try:
            print(f"TCP/UDP reflector listening on {address} port {port}", flush=True)
            await tcp.serve_forever()
        finally:
            udp.close()


def probe(address, port, transport):
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    with socket.socket(family, transport) as conn:
        conn.settimeout(4)
        conn.connect((str(address), port))
        conn.sendall(REQUEST)
        if transport == socket.SOCK_STREAM:
            with conn.makefile("rb") as reader:
                response = reader.readline(65)
        else:
            response = conn.recv(65)
        return ipaddress.ip_address(response.decode("ascii").strip())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    server = commands.add_parser("serve", help="run on each controlled target host")
    server.add_argument("--bind", type=ipaddress.ip_address, required=True)
    check = commands.add_parser("check", help="run after selecting the matching GameAccel mode")
    routes = {
        "rule": ("local", "primary"),
        "global": ("primary", "primary"),
        "dual": ("secondary", "primary"),
        "dual-down": ("local", "primary"),
        "direct": ("local", "local"),
    }
    check.add_argument("--mode", required=True, choices=routes)
    for name in ("domestic", "foreign", "local", "primary", "secondary"):
        check.add_argument("--" + name, required=True, type=ipaddress.ip_address)
    for subparser in (server, check):
        subparser.add_argument("--port", type=int, default=18443)
    args = parser.parse_args()
    if not 1 <= args.port <= 65535:
        parser.error("invalid port")
    if args.command == "serve":
        asyncio.run(serve(args.bind, args.port))
        return 0
    if len({args.local, args.primary, args.secondary}) != 3 or args.domestic == args.foreign:
        parser.error("supply three distinguishable exits and two distinct targets")
    if len({addr.version for addr in (args.domestic, args.foreign, args.local, args.primary, args.secondary)}) != 1:
        parser.error("run IPv4 and IPv6 separately")
    passed = True
    for region, exit_name in zip(("domestic", "foreign"), routes[args.mode]):
        target = getattr(args, region)
        expected = getattr(args, exit_name)
        for transport in (socket.SOCK_STREAM, socket.SOCK_DGRAM):
            try:
                observed = probe(target, args.port, transport)
            except (ValueError, OSError) as exc:
                observed = str(exc)
            ok = observed == expected
            protocol = "TCP" if transport == socket.SOCK_STREAM else "UDP"
            print(f"{'PASS' if ok else 'FAIL'} {args.mode} {region} {target} {protocol} expected={expected} observed={observed}")
            passed &= ok
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
