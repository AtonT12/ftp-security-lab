import asyncio
from collections import deque

from server.command_parser import CommandLineReader, MAX_DISCARD_BYTES


class ChunkReader:
	def __init__(self, *chunks):
		self.chunks = deque(chunks)

	async def read(self, size):
		if not self.chunks:
			return b""
		chunk = self.chunks.popleft()
		if len(chunk) > size:
			self.chunks.appendleft(chunk[size:])
			chunk = chunk[:size]
		return chunk


class BlockingReader:
	async def read(self, size):
		await asyncio.Future()


def test_split_command_across_chunks():
	async def scenario():
		parser = CommandLineReader(ChunkReader(b"PW", b"D\r", b"\n"))
		return await parser.read_line()

	result = asyncio.run(scenario())

	assert result.kind == "line"
	assert result.text == "PWD"


def test_pipelined_commands_are_returned_separately():
	async def scenario():
		parser = CommandLineReader(ChunkReader(b"PWD\r\nSYST\r\n"))
		return await parser.read_line(), await parser.read_line()

	first, second = asyncio.run(scenario())

	assert (first.kind, first.text) == ("line", "PWD")
	assert (second.kind, second.text) == ("line", "SYST")


def test_bare_lf_is_distinguished():
	async def scenario():
		return await CommandLineReader(ChunkReader(b"PWD\n")).read_line()

	result = asyncio.run(scenario())

	assert result.kind == "bare_lf"
	assert result.text == "PWD"


def test_overlong_line_is_discarded_without_losing_next_command():
	async def scenario():
		parser = CommandLineReader(
			ChunkReader(b"123456789\r\nPWD\r\n"), max_line_bytes=8)
		return await parser.read_line(), await parser.read_line()

	too_long, next_line = asyncio.run(scenario())

	assert too_long.kind == "too_long"
	assert (next_line.kind, next_line.text) == ("line", "PWD")


def test_more_than_one_mb_without_newline_requests_close():
	async def scenario():
		data = b"x" * (MAX_DISCARD_BYTES + 1)
		parser = CommandLineReader(ChunkReader(data))
		return await parser.read_line()

	result = asyncio.run(scenario())

	assert result.kind == "too_long_close"


def test_idle_timeout_is_reported():
	async def scenario():
		parser = CommandLineReader(BlockingReader(), idle_timeout=0.01)
		return await parser.read_line()

	result = asyncio.run(scenario())

	assert result.kind == "timeout"


def test_eof_discards_partial_line():
	async def scenario():
		parser = CommandLineReader(ChunkReader(b"PWD"))
		return await parser.read_line()

	result = asyncio.run(scenario())

	assert result.kind == "eof"
	assert result.text is None
