"""
tarstream_core — stream a remote TAR archive without storing it.

Containers handled here:

* plain ``.tar``            headers are read with HTTP Range requests, so only
                            the entries that are still missing are downloaded
                            and an interrupted run resumes per file
* ``.tar.gz`` / ``.tgz``    streamed and decompressed on the fly
* ``.tar.bz2`` / ``.tbz2``  ditto
* ``.tar.xz`` / ``.txz``    ditto
* ``.tar.zst`` / ``.tzst``  ditto
* ``.gz`` / ``.bz2`` / ``.xz`` / ``.zst`` holding a single file

Only the extracted files are written: the archive itself is streamed through a
decompressor that never materialises it on disk.  A compressed stream cannot be
resumed in the middle, so those containers are read once from the start (entries
that are already complete are skipped instead of rewritten).
"""

from __future__ import annotations

import bz2
import contextlib
import lzma
import os
import struct
import zlib
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import unquote, urlparse

import requests

try:
    import zstandard as _zstandard
except Exception:  # pragma: no cover - only disables .zst streaming
    _zstandard = None

from zipstream_core import (
    CHUNK,
    BadArchive,
    HttpRangeFile,
    LinkError,
    StopRequested,
    safe_relative_path,
)

BLOCK = 512
GZIP_MAGIC = b"\x1f\x8b"
BZIP2_MAGIC = b"BZh"
XZ_MAGIC = b"\xfd7zXZ\x00"
ZSTD_MAGIC = b"\x28\xb5\x2f\xfd"

COMPRESSION_NAMES = {
    "gzip": "gzip",
    "bzip2": "bzip2",
    "xz": "xz",
    "zstd": "zstandard",
}

# extensions stripped when naming the output of a single compressed file
_SINGLE_SUFFIXES = (".tgz", ".tbz2", ".tbz", ".txz", ".tzst",
                    ".gz", ".bz2", ".xz", ".zst")


class TarError(BadArchive):
    """A TAR archive (or compressed stream) could not be processed."""


@dataclass
class TarEntry:
    name: str
    rel_path: Optional[str]
    size: int
    kind: str          # file | dir | symlink | hardlink | device | fifo | sparse
    linkname: str = ""

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"

    @property
    def is_link(self) -> bool:
        return self.kind in ("symlink", "hardlink")


# ---------------------------------------------------------------------------
# header parsing
# ---------------------------------------------------------------------------
def _number(buf: bytes) -> int:
    """Decode a TAR numeric field (octal, or GNU base-256)."""
    if not buf:
        return 0
    if buf[0] & 0x80:
        value = int.from_bytes(buf[1:], "big")
        if buf[0] & 0x40:                      # negative, not expected here
            value -= 1 << (8 * (len(buf) - 1))
        return value
    text = buf.split(b"\0")[0].strip()
    if not text:
        return 0
    try:
        return int(text, 8)
    except ValueError:
        return 0


def _checksum_ok(block: bytes) -> bool:
    try:
        stored = int(block[148:156].split(b"\0")[0].strip() or b"0", 8)
    except ValueError:
        return False
    unsigned = sum(block[:148]) + 32 * 8 + sum(block[156:])
    signed = (sum(struct.unpack("148b", block[:148])) + 256 +
              sum(struct.unpack("356b", block[156:])))
    return stored in (unsigned, signed)


def is_tar_header(block: bytes) -> bool:
    block = block[:BLOCK]
    if len(block) < BLOCK or block == b"\0" * BLOCK:
        return False
    if block[257:262] == b"ustar":
        return True
    return _checksum_ok(block)


def _compression_of(head: bytes) -> Optional[str]:
    if head.startswith(GZIP_MAGIC):
        return "gzip"
    if head.startswith(BZIP2_MAGIC):
        return "bzip2"
    if head.startswith(XZ_MAGIC):
        return "xz"
    if head.startswith(ZSTD_MAGIC):
        return "zstd"
    return None


def looks_like_archive(head: bytes) -> bool:
    """True when ``head`` (the first bytes of a remote file) is TAR-ish."""
    return _compression_of(head) is not None or is_tar_header(head[:BLOCK])


def _text(raw: bytes) -> str:
    return raw.split(b"\0")[0].decode("utf-8", "surrogateescape")


def _parse_header(block: bytes) -> Optional[dict]:
    if len(block) < BLOCK or block == b"\0" * BLOCK or not _checksum_ok(block):
        return None
    name = _text(block[0:100])
    prefix = _text(block[345:500])
    if prefix:
        name = prefix + "/" + name
    typeflag = block[156:157].decode("latin-1") or "\0"
    return {
        "name": name,
        "size": _number(block[124:136]),
        "type": typeflag,
        "linkname": _text(block[157:257]),
    }


def _parse_pax(data: bytes) -> dict:
    out = {}
    pos = 0
    while pos < len(data):
        space = data.find(b" ", pos)
        if space < 0:
            break
        try:
            length = int(data[pos:space])
        except ValueError:
            break
        if length <= 0 or pos + length > len(data):
            break
        record = data[space + 1:pos + length]
        key, sep, value = record.partition(b"=")
        if sep:
            out[key.decode("utf-8", "replace")] = \
                value.rstrip(b"\n").decode("utf-8", "surrogateescape")
        pos += length
    return out


def _make_entry(name: str, size: int, typeflag: str, linkname: str) -> TarEntry:
    if typeflag == "5" or name.endswith("/"):
        kind = "dir"
    elif typeflag in ("2", "1"):
        kind = "symlink" if typeflag == "2" else "hardlink"
    elif typeflag in ("3", "4"):
        kind = "device"
    elif typeflag == "6":
        kind = "fifo"
    elif typeflag == "S":
        kind = "sparse"
    else:
        kind = "file"
    return TarEntry(name=name, rel_path=safe_relative_path(name), size=size,
                    kind=kind, linkname=linkname)


def _pad(size: int) -> int:
    rem = size % BLOCK
    return size + (BLOCK - rem) if rem else size


def _single_name(name: str) -> str:
    lower = name.lower()
    for suffix in _SINGLE_SUFFIXES:
        if lower.endswith(suffix):
            base = name[:-len(suffix)]
            if suffix in (".tgz", ".tbz2", ".tbz", ".txz", ".tzst"):
                base += ".tar"
            return base or "output"
    return name + ".out"


def _make_decompressor(compression: str):
    if compression == "gzip":
        return zlib.decompressobj(16 + zlib.MAX_WBITS)
    if compression == "bzip2":
        return bz2.BZ2Decompressor()
    if compression == "xz":
        return lzma.LZMADecompressor()
    if compression == "zstd":
        if _zstandard is None:
            raise TarError("streaming .zst archives needs the 'zstandard' "
                           "package (pip install zstandard)")
        return _zstandard.ZstdDecompressor().decompressobj()
    raise TarError(f"unsupported compression: {compression}")


class _StreamReader:
    """Sequential reader over an HTTP response run through a decompressor."""

    def __init__(self, response, decompressor, on_chunk=None, stop_event=None):
        self._iter = response.iter_content(CHUNK)
        self._dec = decompressor
        self._on_chunk = on_chunk or (lambda n: None)
        self._stop = stop_event
        self._done = False
        self._flushed = False
        self.buf = bytearray()

    def _next_raw(self) -> Optional[bytes]:
        while True:
            try:
                chunk = next(self._iter)
            except StopIteration:
                return None
            if chunk:
                return chunk

    def _step(self) -> bool:
        if self._done:
            return False
        if self._flushed:
            self._done = True
            return False
        chunk = self._next_raw()
        if chunk is None:
            self._flushed = True
            tail = b""
            flush = getattr(self._dec, "flush", None)
            if flush is not None:
                with contextlib.suppress(Exception):
                    tail = flush() or b""
            if tail:
                self.buf += tail
                return True
            self._done = True
            return False
        if self._stop is not None and self._stop.is_set():
            raise StopRequested
        self._on_chunk(len(chunk))
        if getattr(self._dec, "eof", False):
            return True                      # trailing bytes after the stream
        try:
            out = self._dec.decompress(chunk)
        except Exception as e:
            raise TarError(f"the compressed stream is corrupt: {e}") from e
        if out:
            self.buf += out
        return True

    def read(self, n: int) -> bytes:
        while len(self.buf) < n and self._step():
            pass
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def read_exact(self, n: int) -> bytes:
        out = self.read(n)
        if len(out) != n:
            raise TarError("the compressed stream ended unexpectedly")
        return out

    def discard(self, n: int) -> None:
        while n > 0:
            chunk = self.read(min(n, CHUNK))
            if not chunk:
                return
            n -= len(chunk)


class RemoteTar:
    """A TAR archive (optionally compressed) streamed over HTTP."""

    def __init__(self, url: str, headers: Optional[dict] = None,
                 session=None, timeout=(15, 90)):
        self.url = url
        self.timeout = timeout
        self.http = HttpRangeFile(url, session=session, headers=headers,
                                  timeout=timeout)
        self.name = self._default_name(url)
        self.output_name = _single_name(self.name)
        self.size = 0
        self.compression: Optional[str] = None
        self.entries: list[TarEntry] = []
        self.single_file = False

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *exc):
        self.close()

    @staticmethod
    def _default_name(url: str) -> str:
        name = unquote(os.path.basename(urlparse(url).path)) or "archive.tar"
        return name

    def open(self) -> None:
        self.http.probe()
        self.size = self.http.size
        if self.http.suggested_name:
            self.name = self.http.suggested_name
        self.output_name = _single_name(self.name)

        head = self.http.read_at(0, BLOCK)
        if not head:
            raise TarError("the link returned an empty file")
        self.compression = _compression_of(head)
        if self.compression is None and not is_tar_header(head):
            raise TarError("this file is not a TAR archive")
        if self.compression is None:
            self.entries = self._index_plain()

    def close(self) -> None:
        self.http.close()

    # -- plain TAR: header-only indexing over Range requests --------------
    def _index_plain(self) -> list[TarEntry]:
        entries: list[TarEntry] = []
        pos = 0
        long_name = None
        pax: dict = {}
        while pos + BLOCK <= self.size:
            block = self.http.read_at(pos, BLOCK)
            if len(block) < BLOCK or block == b"\0" * BLOCK:
                break
            header = _parse_header(block)
            if header is None:
                raise TarError(f"the TAR header at byte {pos} is corrupt")
            typeflag, size = header["type"], header["size"]
            data_pos = pos + BLOCK
            if typeflag == "L":
                long_name = _text(self.http.read_at(data_pos, size))
            elif typeflag == "x":
                pax = _parse_pax(self.http.read_at(data_pos, size))
            elif typeflag in ("K", "g"):
                pass
            else:
                name = pax.get("path") or long_name or header["name"]
                if "size" in pax:
                    with contextlib.suppress(ValueError):
                        size = int(pax["size"])
                linkname = pax.get("linkpath", header["linkname"])
                entries.append(_make_entry(name, size, typeflag, linkname))
                long_name, pax = None, {}
            pos = data_pos + _pad(size)
        return entries

    # -- extraction -------------------------------------------------------
    def extract_all(self, dest_dir: str, stop_event=None,
                    on_progress: Optional[Callable[[int], None]] = None,
                    log: Optional[Callable[[str], None]] = None) -> None:
        log = log or (lambda m: None)
        on_progress = on_progress or (lambda n: None)
        dest_dir = os.path.abspath(dest_dir)
        os.makedirs(dest_dir, exist_ok=True)

        if self.compression is None:
            files = sum(1 for e in self.entries if e.kind == "file")
            log(f"TAR: {files} file(s), plain archive — reading entries with "
                f"Range requests (no archive copy)")
            self._extract_plain(dest_dir, stop_event, on_progress, log)
            return

        label = COMPRESSION_NAMES.get(self.compression, self.compression)
        log(f"TAR: {label}-compressed — streaming and decompressing on the fly "
            f"(no archive copy)")
        response = requests.get(self.url, headers=dict(self.http.headers),
                                stream=True, timeout=self.timeout,
                                allow_redirects=True)
        try:
            if response.status_code not in (200, 206):
                raise LinkError(f"server returned HTTP {response.status_code} "
                                f"while streaming the archive")
            reader = _StreamReader(response,
                                   _make_decompressor(self.compression),
                                   on_chunk=on_progress, stop_event=stop_event)
            head = reader.read(BLOCK)
            if is_tar_header(head):
                reader.buf[:0] = head
                self._extract_stream(dest_dir, reader, stop_event,
                                     on_progress, log)
            else:
                self.single_file = True
                self._extract_single(dest_dir, reader, head, log)
        finally:
            with contextlib.suppress(Exception):
                response.close()

    def _extract_single(self, dest_dir: str, reader: _StreamReader,
                        head: bytes, log) -> None:
        dest = os.path.join(dest_dir, os.path.basename(self.output_name))
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        part = dest + ".part"
        log(f"Single compressed file — writing {os.path.basename(dest)}")
        written = 0
        try:
            with open(part, "wb") as f:
                if head:
                    f.write(head)
                    written += len(head)
                while True:
                    chunk = reader.read(CHUNK)
                    if not chunk:
                        break
                    f.write(chunk)
                    written += len(chunk)
            os.replace(part, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(part)
            raise
        log(f"Extracted {os.path.basename(dest)} ({written} bytes)")

    def _extract_plain(self, dest_dir: str, stop_event, on_progress, log) -> None:
        pos = 0
        long_name = None
        pax: dict = {}
        while pos + BLOCK <= self.size:
            if stop_event is not None and stop_event.is_set():
                raise StopRequested
            block = self.http.read_at(pos, BLOCK)
            if len(block) < BLOCK or block == b"\0" * BLOCK:
                break
            header = _parse_header(block)
            if header is None:
                raise TarError(f"the TAR header at byte {pos} is corrupt")
            typeflag, size = header["type"], header["size"]
            data_pos = pos + BLOCK
            if typeflag in ("L", "x", "K", "g"):
                payload = self.http.read_at(data_pos, size)
                if typeflag == "L":
                    long_name = _text(payload)
                elif typeflag == "x":
                    pax = _parse_pax(payload)
                pos = data_pos + _pad(size)
                continue

            name = pax.get("path") or long_name or header["name"]
            if "size" in pax:
                with contextlib.suppress(ValueError):
                    size = int(pax["size"])
            linkname = pax.get("linkpath", header["linkname"])
            entry = _make_entry(name, size, typeflag, linkname)
            long_name, pax = None, {}
            pos = data_pos + _pad(size)

            self._take_plain(entry, data_pos, dest_dir, stop_event,
                             on_progress, log)

    def _take_plain(self, entry: TarEntry, data_pos: int, dest_dir: str,
                    stop_event, on_progress, log) -> None:
        if entry.kind == "dir":
            if entry.rel_path:
                os.makedirs(os.path.join(dest_dir,
                                         *entry.rel_path.split("/")),
                            exist_ok=True)
            return
        if entry.rel_path is None:
            log(f"skipped unsafe path inside the TAR: {entry.name}")
            return
        if entry.kind != "file":
            log(f"skipped {entry.kind}: {entry.rel_path}")
            return
        dest = os.path.join(dest_dir, *entry.rel_path.split("/"))
        if os.path.exists(dest) and os.path.getsize(dest) == entry.size:
            on_progress(entry.size)
            return
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        part = dest + ".part"
        done = 0
        try:
            with open(part, "wb") as f:
                while done < entry.size:
                    if stop_event is not None and stop_event.is_set():
                        raise StopRequested
                    chunk = self.http.read_at(
                        data_pos + done, min(CHUNK, entry.size - done))
                    if not chunk:
                        raise TarError(f"the archive ended inside "
                                       f"{entry.rel_path}")
                    f.write(chunk)
                    done += len(chunk)
                    on_progress(len(chunk))
            os.replace(part, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(part)
            raise

    def _extract_stream(self, dest_dir: str, reader: _StreamReader,
                        stop_event, on_progress, log) -> None:
        long_name = None
        pax: dict = {}
        while True:
            if stop_event is not None and stop_event.is_set():
                raise StopRequested
            block = reader.read(BLOCK)
            if len(block) < BLOCK or block == b"\0" * BLOCK:
                break
            header = _parse_header(block)
            if header is None:
                raise TarError("the TAR header stream is corrupt")

            typeflag, size = header["type"], header["size"]
            if typeflag == "L":
                long_name = _text(reader.read_exact(size))
                reader.discard(_pad(size) - size)
                continue
            if typeflag == "K":
                reader.discard(_pad(size))
                continue
            if typeflag == "x":
                pax = _parse_pax(reader.read_exact(size))
                reader.discard(_pad(size) - size)
                continue
            if typeflag == "g":
                reader.discard(_pad(size))
                continue

            name = pax.get("path") or long_name or header["name"]
            if "size" in pax:
                with contextlib.suppress(ValueError):
                    size = int(pax["size"])
            linkname = pax.get("linkpath", header["linkname"])
            entry = _make_entry(name, size, typeflag, linkname)
            long_name, pax = None, {}
            self.entries.append(entry)

            if entry.kind == "dir":
                if entry.rel_path:
                    os.makedirs(os.path.join(dest_dir,
                                             *entry.rel_path.split("/")),
                                exist_ok=True)
            elif entry.rel_path is None:
                log(f"skipped unsafe path inside the TAR: {entry.name}")
                reader.discard(size)
            elif entry.kind != "file":
                log(f"skipped {entry.kind}: {entry.rel_path}")
                reader.discard(size)
            else:
                self._take_stream(reader, entry, size, dest_dir, log)
            reader.discard(_pad(size) - size)

    def _take_stream(self, reader: _StreamReader, entry: TarEntry, size: int,
                     dest_dir: str, log) -> None:
        dest = os.path.join(dest_dir, *entry.rel_path.split("/"))
        if os.path.exists(dest) and os.path.getsize(dest) == size:
            reader.discard(size)
            return
        os.makedirs(os.path.dirname(dest), exist_ok=True)
        part = dest + ".part"
        written = 0
        try:
            with open(part, "wb") as f:
                remaining = size
                while remaining > 0:
                    chunk = reader.read(min(CHUNK, remaining))
                    if not chunk:
                        raise TarError(f"the archive ended inside "
                                       f"{entry.rel_path}")
                    f.write(chunk)
                    written += len(chunk)
                    remaining -= len(chunk)
            if written != size:
                raise TarError(f"{entry.rel_path} is short "
                               f"({written} of {size} bytes)")
            os.replace(part, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.remove(part)
            raise
