"""Protocol robustness (spec 5.2 NFR-4, section 6 E5): malformed/oversized
input, fragmentation, abrupt disconnects, timeouts -- the server must
answer with an error or close just that session, never die."""
import asyncio

import pytest

from conftest import (
    RawFTP, RunningServer, abrupt_rst, code_of, make_config,
    part_files, passive_download,
)

READ_TIMEOUT = 5.0


async def _logged_in(srv):
    raw = await RawFTP.connect(srv.port)
    await raw.login_ok()
    return raw


async def test_overlong_line_500_session_usable(users):
    cfg = make_config(max_command_line=1024)
    async with RunningServer(users, config=cfg) as srv:
        raw = await _logged_in(srv)
        try:
            await raw.send_raw(b"A" * 2000 + b"\r\n")
            code = code_of(await raw.read_line())
            assert code == 500, f"overlong line -> {code}"
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_fragmented_command_is_parsed(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            for chunk in (b"P", b"W", b"D\r", b"\n"):
                await raw.send_raw(chunk)
                await asyncio.sleep(0.05)
            assert code_of(await raw.read_line()) == 257
        finally:
            await raw.close()


async def test_pipelined_commands_both_answered(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            await raw.send_raw(b"PWD\r\nSYST\r\nNOOP\r\n")
            codes = [code_of(await raw.read_line()) for _ in range(3)]
            assert codes == [257, 215, 200]
        finally:
            await raw.close()


async def test_bare_lf_500_session_alive(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            await raw.send_raw(b"SYST\n")
            assert code_of(await raw.read_line()) == 500
            assert await raw.cmd_code("SYST") == 215
        finally:
            await raw.close()


async def test_blank_line_500_session_alive(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            await raw.send_raw(b"\r\n")
            assert code_of(await raw.read_line()) == 500
            await raw.send_raw(b"   \r\n")
            assert code_of(await raw.read_line()) == 500
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


@pytest.mark.parametrize("payload", [
    b"\xff\xfe\r\n",
    b"\x00\r\n",
    b"NOOP\x00junk\r\n",
    b"P\xffD\r\n",
])
async def test_invalid_bytes_error_no_crash(users, payload):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            await raw.send_raw(payload)
            code = code_of(await raw.read_line())
            assert code in (500, 502), f"{payload!r} -> {code}"
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_truncated_command_then_eof_server_survives(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        await raw.send_raw(b"PW")  # partial line, never terminated
        await raw.close()
        raw2 = await _logged_in(srv)
        try:
            assert await raw2.cmd_code("PWD") == 257
        finally:
            await raw2.close()


async def test_huge_line_without_lf_closes_session_server_survives(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            chunk = b"A" * 65536
            sent = 0
            try:
                while sent < 1_100_000:  # past the 1MB discard cap
                    raw.writer.write(chunk)
                    await asyncio.wait_for(raw.writer.drain(), timeout=5)
                    sent += len(chunk)
            except (ConnectionError, BrokenPipeError, OSError, asyncio.TimeoutError):
                pass  # server hung up on us mid-send: acceptable
            # session must be closed now (EOF or reset), not answered 500-style
            try:
                got = await asyncio.wait_for(raw.reader.read(4096), timeout=3)
                assert got == b"", f"expected server-side close, got {got[:80]!r}"
            except (ConnectionError, OSError):
                pass
        finally:
            await raw.close()
        raw2 = await _logged_in(srv)
        try:
            assert await raw2.cmd_code("PWD") == 257
        finally:
            await raw2.close()


async def test_abrupt_rst_on_control_server_survives(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        abrupt_rst(raw.writer)
        await asyncio.sleep(0.1)  # let the server notice the reset
        raw2 = await _logged_in(srv)
        try:
            assert await raw2.cmd_code("PWD") == 257
        finally:
            await raw2.close()


async def test_idle_timeout_421_then_close(users):
    cfg = make_config(idle_timeout_seconds=0.5)
    async with RunningServer(users, config=cfg) as srv:
        raw = await _logged_in(srv)
        try:
            line = await asyncio.wait_for(raw.reader.readline(), timeout=3)
            assert code_of(line) == 421, f"idle line -> {line!r}"
            eof = await asyncio.wait_for(raw.reader.readline(), timeout=3)
            assert eof == b""
        finally:
            await raw.close()


async def test_data_connection_not_established_425(users):
    async with RunningServer(users) as srv:
        raw = await _logged_in(srv)
        try:
            # neither PASV nor PORT was issued
            assert await raw.cmd_code("LIST") == 425
            assert await raw.cmd_code("RETR greeting.txt") == 425
            assert await raw.cmd_code("PWD") == 257
        finally:
            await raw.close()


async def test_incomplete_stor_times_out_426_no_temp_left(users, alice_root):
    keep = alice_root / "keep.txt"
    keep.write_bytes(b"original\n")
    cfg = make_config(data_timeout_seconds=0.3)
    async with RunningServer(users, config=cfg) as srv:
        raw = await _logged_in(srv)
        try:
            dr, dw, _h, _p = await raw.pasv_connect()
            code, _ = await raw.command("STOR keep.txt")
            assert code == 150
            dw.write(b"partial data, then silence")
            await dw.drain()
            # hold the data connection open past the data timeout: the
            # server must abort the transfer (426), not hang or commit.
            final = await raw.read_line(timeout=3)
            assert code_of(final) == 426, f"incomplete transfer -> {final!r}"
            assert keep.read_bytes() == b"original\n"
            assert part_files(alice_root) == []
            dw.close()
        finally:
            await raw.close()


async def test_several_malformed_clients_then_valid_client(users):
    async with RunningServer(users) as srv:
        async def malformed(payload: bytes, rst=False):
            r = await RawFTP.connect(srv.port)
            try:
                await r.login_ok()
                r.writer.write(payload)
                await r.writer.drain()
                await asyncio.sleep(0.05)
            except (ConnectionError, OSError):
                pass
            finally:
                if rst:
                    abrupt_rst(r.writer)
                else:
                    await r.close()

        payloads = [
            b"A" * 3000 + b"\r\n",       # overlong
            b"\xff\x00garbage\r\n",      # invalid bytes
            b"NOOP\n",                   # bare LF
            b"PARTIAL-WITHOUT-CRLF",     # truncated, then EOF
            b"BOGUS\r\n",                # unknown command
        ]
        await asyncio.gather(*(malformed(p, rst=(i == 4)) for i, p in enumerate(payloads)))
        await asyncio.sleep(0.1)

        raw = await _logged_in(srv)
        try:
            assert await raw.cmd_code("PWD") == 257
            data, final = await passive_download(raw, "LIST")
            assert final == 226 and b"greeting.txt" in data
        finally:
            await raw.close()
