import asyncio

import pytest

from server import data_connection as dc
from server.security import SecurityPolicy
from server.session import AUTHENTICATED, ClientSession
from conftest import (RawFTP, RunningServer, code_of, make_capture_logger,
                      make_config, parse_pasv_reply)


# ---------------------------------------------------------------------------
# Pure helpers
# ---------------------------------------------------------------------------

def test_parse_port_args_valid():
    assert dc.parse_port_args("127,0,0,1,4,1") == ("127.0.0.1", 1025)
    assert dc.parse_port_args(" 192,168,0,10,255,255 ") == ("192.168.0.10", 65535)
    assert dc.parse_port_args("10,0,0,1,0,0") == ("10.0.0.1", 0)


@pytest.mark.parametrize("bad", [
    "", "127,0,0,1,4", "127,0,0,1,4,1,9", "256,0,0,1,4,1", "127,0,0,1,4,-1",
    "127,0,0,1,4,abc", "127,0,0,1,4,+1", "127,0,0,1,4, 1", "127,0,0,1,4,1_0",
    "127.0.0.1,1,2,3,4", "١٢٧,0,0,1,4,1",
])
def test_parse_port_args_rejects_malformed(bad):
    with pytest.raises(ValueError):
        dc.parse_port_args(bad)


def test_format_pasv_reply():
    assert dc.format_pasv_reply("172.28.0.10", 1025) == "(172,28,0,10,4,1)"
    assert dc.format_pasv_reply("127.0.0.1", 65535) == "(127,0,0,1,255,255)"


# ---------------------------------------------------------------------------
# End-to-end over a real in-process server
# ---------------------------------------------------------------------------

def test_pasv_reply_and_one_shot_listener(users):
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                await ftp.login_ok()
                code, text = await ftp.command("PASV")
                assert code == 227
                host, port = parse_pasv_reply(text)
                assert host == "127.0.0.1" and 0 < port < 65536
                dr, dw = await asyncio.open_connection(host, port)
                await asyncio.sleep(0.05)  # let the accept loop close the listener
                with pytest.raises(OSError):
                    await asyncio.open_connection(host, port)
                dw.close()
            finally:
                await ftp.close()
    asyncio.run(scenario())


def test_second_pasv_replaces_first_listener(users):
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                await ftp.login_ok()
                c1, t1 = await ftp.command("PASV")
                c2, t2 = await ftp.command("PASV")
                assert (c1, c2) == (227, 227)
                h1, p1 = parse_pasv_reply(t1)
                h2, p2 = parse_pasv_reply(t2)
                assert p1 != p2
                await asyncio.sleep(0.05)
                with pytest.raises(OSError):
                    await asyncio.open_connection(h1, p1)  # old listener closed
                _dr, dw = await asyncio.open_connection(h2, p2)
                dw.close()
            finally:
                await ftp.close()
    asyncio.run(scenario())


def test_pasv_then_port_releases_pasv_listener(users):
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                await ftp.login_ok()
                _, text = await ftp.command("PASV")
                host, port = parse_pasv_reply(text)
                code, _ = await ftp.command("PORT 127,0,0,1,200,1")
                assert code == 200
                await asyncio.sleep(0.05)
                with pytest.raises(OSError):
                    await asyncio.open_connection(host, port)
            finally:
                await ftp.close()
    asyncio.run(scenario())


def test_malformed_port_keeps_existing_pasv(users):
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                await ftp.login_ok()
                _, text = await ftp.command("PASV")
                host, port = parse_pasv_reply(text)
                code, _ = await ftp.command("PORT 256,0,0,1,1,1")
                assert code == 501
                _dr, dw = await asyncio.open_connection(host, port)  # still alive
                dw.close()
            finally:
                await ftp.close()
    asyncio.run(scenario())


@pytest.mark.parametrize("arg", [
    "", "1,2,3,4,5", "1,2,3,4,5,6,7", "256,0,0,1,1,1",
    "127,0,0,1,-1,1", "a,b,c,d,e,f",
])
def test_port_rejects_malformed_arguments(users, arg):
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                await ftp.login_ok()
                code, _ = await ftp.command(f"PORT {arg}".rstrip())
                assert code == 501
            finally:
                await ftp.close()
    asyncio.run(scenario())


def test_baseline_port_accepts_third_party_ip(users):
    # Spec-faithful baseline (FR-7): PORT to ANY host is accepted. This is
    # the protocol prerequisite for E3 (FTP bounce); V2Policy rejects it.
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                await ftp.login_ok()
                code, _ = await ftp.command("PORT 172,28,0,30,39,15")
                assert code == 200
            finally:
                await ftp.close()
    asyncio.run(scenario())


def test_pasv_and_port_require_login(users):
    async def scenario():
        async with RunningServer(users) as srv:
            ftp = await RawFTP.connect(srv.port)
            try:
                assert (await ftp.command("PASV"))[0] == 530
                assert (await ftp.command("PORT 127,0,0,1,4,1"))[0] == 530
            finally:
                await ftp.close()
    asyncio.run(scenario())


# ---------------------------------------------------------------------------
# Session-level lifecycle (drives ClientSession directly, no command loop)
# ---------------------------------------------------------------------------

async def _make_session(users, config, policy=None):
    """Real ClientSession on an accepted stream pair, already authenticated."""
    accepted = asyncio.get_running_loop().create_future()

    async def _on_connect(reader, writer):
        accepted.set_result((reader, writer))

    listener = await asyncio.start_server(_on_connect, "127.0.0.1", 0)
    port = listener.sockets[0].getsockname()[1]
    client_reader, client_writer = await asyncio.open_connection("127.0.0.1", port)
    server_reader, server_writer = await accepted
    logger, _handler = make_capture_logger()
    session = ClientSession(server_reader, server_writer, users,
                            policy or SecurityPolicy(), logger, config)
    session.st.state = AUTHENTICATED
    session.st.user = users["alice"]
    return session, client_reader, client_writer, listener


async def _close_all(*writers):
    for w in writers:
        try:
            w.close()
        except Exception:
            pass


def test_pasv_timeout_resets_and_allows_retry(users):
    async def scenario():
        config = make_config(data_timeout_seconds=0.05)
        session, cr, cw, listener = await _make_session(users, config)
        try:
            await session.handler.dispatch("PASV", "")
            assert code_of(await asyncio.wait_for(cr.readline(), 2)) == 227
            with pytest.raises(OSError):
                await session._obtain_pending_connection()
            assert session.st.pasv_server is None
            assert session.st.pasv_future is None
            assert session._pending_data is None

            # retry after timeout: fresh listener works and pending closes
            await session.handler.dispatch("PASV", "")
            text = (await asyncio.wait_for(cr.readline(), 2)).decode()
            host, port = parse_pasv_reply(text)
            dr, dw = await asyncio.open_connection(host, port)
            pending = await session._obtain_pending_connection()
            assert pending.peer_ip == "127.0.0.1" and pending.is_passive
            assert session._pending_data is pending
            session._reset_data()
            assert session._pending_data is None
            assert await asyncio.wait_for(dr.read(), 2) == b""  # raw socket closed
            await _close_all(dw, cw, session.writer)
        finally:
            listener.close()
    asyncio.run(scenario())


def test_port_target_is_one_shot_and_active_connect(users):
    async def scenario():
        accepted = asyncio.get_running_loop().create_future()

        async def _on_connect(reader, writer):
            accepted.set_result((reader, writer))

        active = await asyncio.start_server(_on_connect, "127.0.0.1", 0)
        aport = active.sockets[0].getsockname()[1]
        session, cr, cw, listener = await _make_session(users, make_config())
        try:
            arg = f"127,0,0,1,{aport // 256},{aport % 256}"
            await session.handler.dispatch("PORT", arg)
            assert code_of(await asyncio.wait_for(cr.readline(), 2)) == 200
            pending = await session._obtain_pending_connection()
            assert not pending.is_passive and pending.peer_ip == "127.0.0.1"
            assert session.st.port_target is None          # consumed once
            ar, aw = await asyncio.wait_for(accepted, 2)   # server dialed out
            with pytest.raises(OSError):
                await session._obtain_pending_connection()  # nothing left -> 425
            session._reset_data()                           # closes pending raw sock
            assert await asyncio.wait_for(ar.read(), 2) == b""
            await _close_all(aw, cw, session.writer)
        finally:
            listener.close()
            active.close()
    asyncio.run(scenario())


def test_port_to_closed_port_fails_and_clears_target(users):
    async def scenario():
        # Reserve then release an ephemeral port so nothing is listening there.
        probe = await asyncio.start_server(lambda r, w: None, "127.0.0.1", 0)
        dead_port = probe.sockets[0].getsockname()[1]
        probe.close()
        await probe.wait_closed()
        session, cr, cw, listener = await _make_session(users, make_config())
        try:
            arg = f"127,0,0,1,{dead_port // 256},{dead_port % 256}"
            await session.handler.dispatch("PORT", arg)
            assert code_of(await asyncio.wait_for(cr.readline(), 2)) == 200
            with pytest.raises(OSError):
                await session._obtain_pending_connection()
            assert session.st.port_target is None  # failed connect is still one-shot
            await _close_all(cw, session.writer)
        finally:
            listener.close()
    asyncio.run(scenario())


def test_reset_data_closes_pasv_listener(users):
    async def scenario():
        session, cr, cw, listener = await _make_session(users, make_config())
        try:
            await session.handler.dispatch("PASV", "")
            text = (await asyncio.wait_for(cr.readline(), 2)).decode()
            host, port = parse_pasv_reply(text)
            session._reset_data()
            assert session.st.pasv_server is None and session.st.pasv_future is None
            await asyncio.sleep(0.05)
            with pytest.raises(OSError):
                await asyncio.open_connection(host, port)
            await _close_all(cw, session.writer)
        finally:
            listener.close()
    asyncio.run(scenario())
