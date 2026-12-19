"""Minimal TCP listener used as the third-party 'victim' host in E3
(FTP bounce). It only logs who connected to it and immediately
closes -- it never sends or requests anything that would make this
usable against a host outside the lab.
"""
import asyncio
import json
import time


async def handle(reader, writer):
    peer = writer.get_extra_info("peername")
    print(json.dumps({"ts": time.time(), "event": "connection", "from": peer}), flush=True)
    writer.close()


async def main():
    server = await asyncio.start_server(handle, "0.0.0.0", 9999)
    print(json.dumps({"event": "victim listening", "port": 9999}), flush=True)
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    asyncio.run(main())
