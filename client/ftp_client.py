"""Minimal FTP client for the lab.

This is deliberately small -- just enough to drive the experiments
and sanity-check the server's behavior by hand. Interoperability
with real-world clients (lftp, curl, ftplib) is checked separately;
see tests/test_interop.md.

Usage (interactive):
    python -m client.ftp_client HOST PORT
    ftp> login alice lab-secret-1
    ftp> mode pasv        # or: mode port
    ftp> ls
    ftp> get remote.txt local.txt
    ftp> put local.txt remote.txt
    ftp> quit
"""
import asyncio
import socket
import sys


class FTPClient:
    def __init__(self, host, port):
        self.host = host
        self.port = port
        self.reader = None
        self.writer = None
        self.mode = "pasv"

    async def connect(self):
        self.reader, self.writer = await asyncio.open_connection(self.host, self.port)
        print((await self._read_reply()).strip())

    async def _send(self, line: str):
        self.writer.write((line + "\r\n").encode())
        await self.writer.drain()

    async def _read_reply(self) -> str:
        line = await self.reader.readline()
        return line.decode(errors="replace")

    async def command(self, line: str) -> str:
        await self._send(line)
        return (await self._read_reply()).strip()

    async def login(self, user, password):
        print(await self.command(f"USER {user}"))
        print(await self.command(f"PASS {password}"))

    @staticmethod
    def _parse_pasv(reply: str):
        inside = reply[reply.find("(") + 1 : reply.find(")")]
        h1, h2, h3, h4, p1, p2 = (int(x) for x in inside.split(","))
        return f"{h1}.{h2}.{h3}.{h4}", int(p1) * 256 + int(p2)

    @staticmethod
    def _port_command(ip: str, port: int) -> str:
        h1, h2, h3, h4 = ip.split(".")
        p1, p2 = port // 256, port % 256
        return f"PORT {h1},{h2},{h3},{h4},{p1},{p2}"

    async def _open_data_then_run(self, transfer_cmd: str):
        """Set up PASV/PORT, issue the transfer command, and return the
        connected data (reader, writer). Caller still needs to read the
        150/226 control replies around the actual transfer."""
        if self.mode == "pasv":
            reply = await self.command("PASV")
            print(reply)
            host, port = self._parse_pasv(reply)
            data_reader, data_writer = await asyncio.open_connection(host, port)
            print(await self.command(transfer_cmd))  # 150
            return data_reader, data_writer

        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("0.0.0.0", 0))
        listener.listen(1)
        listener.setblocking(False)
        my_ip = self.writer.get_extra_info("sockname")[0]
        my_port = listener.getsockname()[1]
        print(await self.command(self._port_command(my_ip, my_port)))  # 200
        await self._send(transfer_cmd)
        loop = asyncio.get_event_loop()
        conn, _ = await loop.sock_accept(listener)
        data_reader, data_writer = await asyncio.open_connection(sock=conn)
        print((await self._read_reply()).strip())  # 150
        return data_reader, data_writer

    async def ls(self):
        data_reader, data_writer = await self._open_data_then_run("LIST")
        data = await data_reader.read(-1)
        print(data.decode(errors="replace"), end="")
        data_writer.close()
        print(await self._read_reply())  # 226

    async def get(self, remote, local):
        data_reader, data_writer = await self._open_data_then_run(f"RETR {remote}")
        with open(local, "wb") as f:
            while True:
                chunk = await data_reader.read(65536)
                if not chunk:
                    break
                f.write(chunk)
        data_writer.close()
        print(await self._read_reply())

    async def put(self, local, remote):
        data_reader, data_writer = await self._open_data_then_run(f"STOR {remote}")
        with open(local, "rb") as f:
            while True:
                chunk = f.read(65536)
                if not chunk:
                    break
                data_writer.write(chunk)
                await data_writer.drain()
        data_writer.close()
        print(await self._read_reply())


async def repl(host, port):
    client = FTPClient(host, int(port))
    await client.connect()
    loop = asyncio.get_event_loop()
    while True:
        try:
            line = await loop.run_in_executor(None, input, "ftp> ")
        except EOFError:
            break
        line = line.strip()
        if not line:
            continue
        parts = line.split()
        cmd = parts[0].lower()
        try:
            if cmd == "login":
                await client.login(parts[1], parts[2])
            elif cmd == "mode":
                client.mode = parts[1]
                print(f"mode set to {client.mode}")
            elif cmd == "ls":
                await client.ls()
            elif cmd == "get":
                await client.get(parts[1], parts[2])
            elif cmd == "put":
                await client.put(parts[1], parts[2])
            elif cmd in ("quit", "bye"):
                print(await client.command("QUIT"))
                break
            else:
                print(await client.command(line))
        except Exception as e:  # keep the REPL alive on a bad command
            print(f"error: {e}")


if __name__ == "__main__":
    if len(sys.argv) != 3:
        print("usage: python -m client.ftp_client HOST PORT")
        sys.exit(1)
    asyncio.run(repl(sys.argv[1], sys.argv[2]))
