"""CRLF line framing with max-length enforcement (NFR-4) + parsing.

CommandLineReader.read_line() returns a LineResult:
  kind="line"         text without CRLF (a complete, well-formed line)
  kind="bare_lf"      line ended LF without CR -> caller replies 500
  kind="too_long"     line (incl. CRLF) exceeded max_line_bytes; the
                      line has been consumed through its LF
  kind="too_long_close" >1MB without LF; caller should close
  kind="timeout"      idle timeout waiting for more bytes
  kind="eof"          peer closed (partial line at EOF is discarded)

TCP fragmentation is handled by buffering across read() calls.
"""
import asyncio
from dataclasses import dataclass

MAX_DISCARD_BYTES = 1_000_000


@dataclass
class LineResult:
    kind: str
    text: str | None = None
    raw: bytes = b""


def parse_command(text: str):
    """Split 'CMD arg...' -> (CMD upper-cased, arg). Blank -> ('', '')."""
    if not text or not text.strip():
        return "", ""
    cmd, sep, arg = text.partition(" ")
    if not sep:
        # Tolerate a tab separator too.
        cmd, sep, arg = text.partition("\t")
    return cmd.strip().upper(), arg


class CommandLineReader:
    def __init__(self, reader, max_line_bytes: int = 1024, idle_timeout=None):
        self.reader = reader
        self.max_line_bytes = int(max_line_bytes)
        self.idle_timeout = idle_timeout
        self._buf = bytearray()
        self._discarding = False
        self._discard_count = 0

    def has_buffered_data(self) -> bool:
        return bool(self._buf)

    async def _read_chunk(self):
        if self.idle_timeout is None:
            return await self.reader.read(4096)
        return await asyncio.wait_for(
            self.reader.read(4096), timeout=self.idle_timeout)

    async def read_line(self) -> LineResult:
        while True:
            idx = self._buf.find(b"\n")
            if idx >= 0:
                raw = bytes(self._buf[:idx + 1])
                del self._buf[:idx + 1]
                if self._discarding:
                    self._discarding = False
                    self._discard_count = 0
                    return LineResult("too_long", raw=raw)
                if len(raw) > self.max_line_bytes:
                    return LineResult("too_long", raw=raw)
                if raw.endswith(b"\r\n"):
                    return LineResult(
                        "line", text=raw[:-2].decode("utf-8", errors="replace"), raw=raw)
                return LineResult(
                    "bare_lf", text=raw[:-1].decode("utf-8", errors="replace"), raw=raw)

            if self._discarding:
                self._discard_count += len(self._buf)
                self._buf.clear()
                if self._discard_count > MAX_DISCARD_BYTES:
                    self._discarding = False
                    self._discard_count = 0
                    return LineResult("too_long_close")
            elif len(self._buf) > self.max_line_bytes:
                # Already longer than any legal line (CRLF would only add).
                self._discarding = True
                self._discard_count = len(self._buf)
                self._buf.clear()
                continue

            try:
                chunk = await self._read_chunk()
            except (asyncio.TimeoutError, TimeoutError):
                return LineResult("timeout")
            if not chunk:
                return LineResult("eof")
            self._buf.extend(chunk)
