"""Data-connection helpers (PASV/PORT).

Kept separate from session.py (command dispatch) so the two transfer
modes stay easy to test in isolation and easy to harden in v2 --
see spec NFR-6 ("protocol layer separated from network layer") and
I1/I4.
"""
import asyncio


async def open_passive_listener(bind_host: str):
    """Start a one-shot listener for an incoming PASV data connection.

    Returns (server, port, connection_future). The caller awaits
    connection_future to get (reader, writer) once the client
    connects, and must call server.close() when done with the data
    connection.
    """
    loop = asyncio.get_event_loop()
    conn_future = loop.create_future()

    async def _on_connect(reader, writer):
        if not conn_future.done():
            conn_future.set_result((reader, writer))
        else:
            # A second, unexpected connection to this one-shot port.
            writer.close()

    server = await asyncio.start_server(_on_connect, bind_host, 0)
    port = server.sockets[0].getsockname()[1]
    return server, port, conn_future


def format_pasv_reply(host: str, port: int) -> str:
    h1, h2, h3, h4 = host.split(".")
    p1, p2 = port // 256, port % 256
    return f"({h1},{h2},{h3},{h4},{p1},{p2})"


async def open_active_connection(ip: str, port: int, timeout: float = 10.0):
    """Connect out to a client-specified address for PORT mode.

    The baseline policy performs no validation of (ip, port) before
    this is called -- that is precisely the FTP bounce primitive
    under study in experiment E3 (spec section 6).
    """
    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(ip, port), timeout=timeout
    )
    return reader, writer


def parse_port_args(args: str):
    """Parse an RFC 959 PORT argument: h1,h2,h3,h4,p1,p2 -> (ip, port).

    Each field is a single byte (0-255) per RFC 959. Without this
    check a value like 999 reaches asyncio.open_connection as part of
    `port = p1*256+p2`, which can exceed 65535 and raises an uncaught
    OverflowError deep inside the socket layer -- this validates up
    front and raises ValueError instead, which the caller already
    turns into a clean 501.
    """
    parts = args.split(",")
    if len(parts) != 6:
        raise ValueError("PORT requires 6 comma-separated fields")
    try:
        octets = [int(x) for x in parts]
    except ValueError:
        raise ValueError("PORT fields must be integers")
    if any(o < 0 or o > 255 for o in octets):
        raise ValueError("PORT fields must each be in 0-255")
    h1, h2, h3, h4, p1, p2 = octets
    ip = f"{h1}.{h2}.{h3}.{h4}"
    port = p1 * 256 + p2
    return ip, port
