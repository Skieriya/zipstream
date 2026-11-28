"""
zipstream_core — remote ZIP streaming extractor.

Design goals
------------
* Read the ZIP central directory and entry data with HTTP Range requests only.
* Never store the archive or a second copy of an entry: the only bytes written
  are the final extracted file (plus a small ``.part`` while it is in flight,
  which becomes the file itself).
* Support every compression method that has a free decoder:
  stored, deflate, deflate64, bzip2, LZMA, XZ, Zstandard, PPMd.
* Decrypt ZipCrypto and WinZip AES archives when a password is supplied.
* Resolve legacy (non-UTF-8) file names instead of producing mojibake.
* Resume an interrupted entry using a CRC-checked ``.part`` + ``.ck`` sidecar.

The module has no GUI dependency and can be exercised headlessly.
"""

from __future__ import annotations

import bz2
import contextlib
import json
import lzma
import os
import re
import struct
import sys
import time
import zipfile
import zlib
from dataclasses import dataclass, field
from typing import Callable, Iterable, Iterator, Optional
from urllib.parse import unquote, urlparse

try:
    import requests
except Exception:  # pragma: no cover - requests is a hard requirement
    requests = None

# ---------------------------------------------------------------------------
# Optional compression backends.  Each is probed independently so that a
# missing wheel only disables the formats that need it.
# ---------------------------------------------------------------------------
try:
    import inflate64 as _inflate64
except Exception:
    _inflate64 = None

try:
    import zstandard as _zstandard
except Exception:
    _zstandard = None

try:
    import pyppmd as _pyppmd
except Exception:
    _pyppmd = None

try:
    from Crypto.Cipher import AES as _AES
    from Crypto.Hash import HMAC as _HMAC, SHA1 as _SHA1
    from Crypto.Protocol.KDF import PBKDF2 as _PBKDF2
    from Crypto.Util import Counter as _Counter
except Exception:  # pragma: no cover
    _AES = _HMAC = _SHA1 = _PBKDF2 = _Counter = None

CHUNK = 1024 * 1024
BLOCK = 256 * 1024
SYNC_EVERY = 128 << 20
REWIND = 1 << 20
MAX_NAME = 240

# compression methods
M_STORED = 0
M_DEFLATED = 8
M_DEFLATED64 = 9
M_IMPLODED = 10
M_BZIP2 = 12
M_LZMA = 14
M_ZSTD = 93
M_ZSTD_LEGACY = 20
M_XZ = 95
M_PPMD = 98
M_AES = 99

METHOD_NAMES = {
    0: "stored", 1: "shrink", 2: "reduce (1)", 3: "reduce (2)", 4: "reduce (3)",
    5: "reduce (4)", 6: "implode", 7: "tokenize", 8: "deflate", 9: "deflate64",
    10: "implode", 12: "bzip2", 14: "lzma", 18: "terse", 19: "lz77",
    20: "zstandard (legacy id 20)", 93: "zstandard", 94: "mp3", 95: "xz",
    96: "jpeg", 97: "wavpack", 98: "ppmd", 99: "aes",
}


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------
class ZipStreamError(Exception):
    """Base class for all user-visible failures."""


class LinkError(ZipStreamError):
    pass


class RangeNotSupported(LinkError):
    pass


class BadArchive(ZipStreamError):
    pass


class UnsupportedFormat(ZipStreamError):
    def __init__(self, method: int, detail: str = ""):
        self.method = int(method)
        name = METHOD_NAMES.get(self.method, "unknown")
        super().__init__(f"compression method {self.method} ({name}) is not supported"
                         + (f" — {detail}" if detail else ""))


class PasswordRequired(ZipStreamError):
    pass


class BadPassword(ZipStreamError):
    pass


class CorruptEntry(ZipStreamError):
    pass


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------
def load_json(path: str) -> dict:
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_json(path: str, data: dict) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, path)


def human_bytes(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or unit == "TB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.2f} {unit}"
        n /= 1024
    return f"{n:.2f} TB"


def display_name(url: str) -> str:
    name = os.path.basename(urlparse(url).path) or "archive.zip"
    if not name.lower().endswith(".zip"):
        name += ".zip"
    return name


def parse_content_disposition(value: str) -> Optional[str]:
    if not value:
        return None
    m = re.search(r"filename\*\s*=\s*([^']*)''([^;]+)", value, re.I)
    if m:
        try:
            return unquote(m.group(2).strip().strip('"'))
        except Exception:
            return m.group(2).strip().strip('"')
    m = re.search(r'filename\s*=\s*"([^"]+)"', value, re.I)
    if m:
        return m.group(1).strip()
    m = re.search(r"filename\s*=\s*([^;]+)", value, re.I)
    if m:
        return m.group(1).strip().strip('"')
    return None


_INVALID_FS = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WIN_RESERVED = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_PATH_SPLIT = re.compile(r"[/\\]+")


def _safe_component(part: str) -> str:
    part = _INVALID_FS.sub("_", part)
    part = part.rstrip(" .")
    if not part:
        return ""
    if part.upper().split(".")[0] in _WIN_RESERVED:
        part = "_" + part
    if len(part) > MAX_NAME:
        stem, dot, ext = part.rpartition(".")
        if dot and len(ext) <= 16:
            part = stem[: MAX_NAME - len(ext) - 1] + "." + ext
        else:
            part = part[:MAX_NAME]
    return part


def safe_relative_path(name: str) -> Optional[str]:
    """
    Turn an archive member name into a safe relative path.

    Returns ``None`` when the name is absolute or tries to escape the
    destination (Zip-Slip).  ``..`` is dropped rather than allowed to climb.
    """
    name = name.replace("\\", "/")
    if name.startswith("/") or re.match(r"^[A-Za-z]:", name):
        return None
    parts = []
    for part in _PATH_SPLIT.split(name):
        if part in ("", "."):
            continue
        if part == "..":
            # Never allow climbing above the destination.
            return None
        cleaned = _safe_component(part)
        if cleaned:
            parts.append(cleaned)
    return "/".join(parts) if parts else None


def _win_long(path: str) -> str:
    """Use the extended-length prefix for very long paths on Windows."""
    if os.name != "nt":
        return path
    path = os.path.abspath(path)
    if len(path) >= 248 and not path.startswith("\\\\?\\"):
        return "\\\\?\\" + path
    return path


def crc32_file(path: str, limit: Optional[int] = None) -> int:
    crc = 0
    left = limit
    with open(path, "rb") as f:
        while left is None or left > 0:
            want = CHUNK if left is None else min(CHUNK, left)
            data = f.read(want)
            if not data:
                break
            crc = zlib.crc32(data, crc)
            if left is not None:
                left -= len(data)
    return crc & 0xFFFFFFFF


# ---------------------------------------------------------------------------
# Legacy file-name decoding
# ---------------------------------------------------------------------------
_UTF8_VALID = re.compile(r"^[\x00-\x7f]*$")


def _name_is_sane(text: str) -> bool:
    if not text:
        return False
    if "\ufffd" in text:
        return False
    for ch in text:
        o = ord(ch)
        if o < 0x20 and ch not in "\t":
            return False
        if 0x7F <= o <= 0x9F:
            return False
    return True


def _decode_legacy_name(raw: bytes) -> str:
    """
    Decode a ZIP name that has no UTF-8 flag and no Unicode Path extra field.

    Old Windows tools stored the system ANSI code page (often GBK/Shift-JIS),
    while Info-ZIP used CP437.  Try the plausible encodings and score the
    result by how much real text it contains instead of blindly assuming CP437.
    """
    if not raw:
        return ""
    if _UTF8_VALID.match(raw.decode("latin-1")):
        return raw.decode("ascii")
    try:
        return raw.decode("utf-8")
    except UnicodeDecodeError:
        pass

    # Statistical detection handles the common ANSI-code-page archives
    # (GBK/Shift-JIS/CP949/CP125x) far better than a fixed guess.
    try:
        import chardet  # type: ignore
        guess = chardet.detect(raw).get("encoding")
        if guess:
            try:
                text = raw.decode(guess)
            except (UnicodeDecodeError, LookupError):
                text = None
            if text is not None and _name_is_sane(text):
                return text
    except Exception:
        pass

    candidates = []
    try:
        import locale
        ansi = locale.getpreferredencoding(False)
        if ansi and ansi.lower() not in ("utf-8", "utf8"):
            candidates.append(ansi)
    except Exception:
        pass
    candidates += ["cp437", "gb18030", "cp932", "cp949", "cp1251", "cp1252"]

    best = None
    best_score = -1e9
    seen = set()
    for enc in candidates:
        if enc in seen:
            continue
        seen.add(enc)
        try:
            text = raw.decode(enc)
        except (UnicodeDecodeError, LookupError):
            continue
        score = 0
        for ch in text:
            o = ord(ch)
            if o < 0x20:
                score -= 8
            elif ch in "\t":
                score += 0
            elif 0x7F <= o <= 0x9F:
                score -= 4
            elif 0x4E00 <= o <= 0x9FFF:       # CJK
                score += 6
            elif 0x3040 <= o <= 0x30FF:       # kana
                score += 8
            elif 0xAC00 <= o <= 0xD7AF:       # hangul
                score += 8
            elif o >= 0xA0:
                score += 2                      # accented Latin etc.
            else:
                score += 1
        if "\ufffd" in text:
            score -= 20
        # Prefer the system ANSI/CP437 when there is no script signal.
        if enc in ("cp437", "cp1252") or enc == (candidates[0] if candidates else ""):
            score += 1
        if score > best_score:
            best = text
            best_score = score
    if best is not None:
        return best
    return raw.decode("cp437", "replace")


def entry_display_name(info: zipfile.ZipInfo) -> str:
    """Best-effort correct name for a central-directory entry."""
    raw = None
    try:
        # stdlib decodes the raw bytes as CP437 unless the UTF-8 flag is set,
        # so this round-trips back to the original bytes.
        raw = info.filename.encode("cp437")
    except (UnicodeEncodeError, AttributeError):
        raw = None

    if info.flag_bits & 0x800:
        return info.filename

    # Info-ZIP Unicode Path extra field (0x7075) always wins.
    if raw is not None:
        extra = getattr(info, "extra", b"") or b""
        pos = 0
        while pos + 4 <= len(extra):
            tag, size = struct.unpack_from("<HH", extra, pos)
            body = extra[pos + 4:pos + 4 + size]
            if tag == 0x7075 and len(body) >= 5 and body[0] == 1:
                name_crc = struct.unpack_from("<I", body, 1)[0]
                if zlib.crc32(raw) & 0xFFFFFFFF == name_crc:
                    try:
                        return body[5:].decode("utf-8")
                    except UnicodeDecodeError:
                        pass
            pos += 4 + size
        return _decode_legacy_name(raw)
    return info.filename


# ---------------------------------------------------------------------------
# HTTP range access
# ---------------------------------------------------------------------------
class HttpRangeFile:
    """A seekable, read-only file object backed by HTTP Range requests."""

    def __init__(self, url: str, session=None, headers: Optional[dict] = None,
                 timeout=(15, 90), retries: int = 2):
        if requests is None:
            raise ZipStreamError("the 'requests' package is required")
        self.url = url
        self.session = session or requests.Session()
        self.timeout = timeout
        self.retries = retries
        self.headers = {
            "User-Agent": "ZipStream/2.0 (+https://example.invalid)",
            "Accept-Encoding": "identity",
        }
        if headers:
            self.headers.update(headers)
        self.size = -1
        self.range_ok = False
        self.final_url = url
        self.suggested_name = None
        self._pos = 0
        self._cache_start = 0
        self._cache = b""
        self._closed = False

    # -- probing ----------------------------------------------------------
    def probe(self) -> None:
        """Determine size, Range support and a suggested file name."""
        last_error = None

        # Some servers only allow HEAD, some only GET.  Try GET with a one-byte
        # range first because it also proves Range support.
        try:
            res = self.session.get(self.url, headers={**self.headers,
                                                      "Range": "bytes=0-0"},
                                   stream=True, timeout=self.timeout,
                                   allow_redirects=True)
        except requests.RequestException as e:
            raise LinkError(f"could not connect: {e}") from e

        try:
            self.final_url = res.url
            if res.status_code == 401:
                raise LinkError("link requires authentication (HTTP 401)")
            if res.status_code == 403:
                raise LinkError("link rejected (HTTP 403 — expired or private)")
            if res.status_code == 410:
                raise LinkError("link is gone (HTTP 410)")
            if res.status_code == 404:
                raise LinkError("file not found (HTTP 404)")
            if res.status_code == 416:
                cr = res.headers.get("Content-Range", "")
                m = re.search(r"/(\d+)\s*$", cr)
                self.size = int(m.group(1)) if m else 0
                if self.size == 0:
                    raise BadArchive("the remote file is empty")
                self.range_ok = True
            elif res.status_code == 206:
                cr = res.headers.get("Content-Range", "")
                m = re.match(r"bytes\s+(\d+)-(\d+)/(\d+|\*)", cr)
                if not m or m.group(3) == "*":
                    raise LinkError(f"unexpected Content-Range from server: {cr!r}")
                self.size = int(m.group(3))
                self.range_ok = True
            elif res.status_code == 200:
                # Server ignored the Range header.  We can still learn the size
                # but random access is impossible.
                cl = res.headers.get("Content-Length")
                if not cl:
                    raise RangeNotSupported(
                        "the server does not support HTTP Range requests, so the "
                        "archive cannot be read without downloading it completely")
                self.size = int(cl)
                self.range_ok = False
            else:
                raise LinkError(f"server returned HTTP {res.status_code}")

            cd = res.headers.get("Content-Disposition")
            self.suggested_name = parse_content_disposition(cd)
        finally:
            try:
                res.close()
            except Exception:
                pass

        if not self.range_ok:
            raise RangeNotSupported(
                "the server ignores HTTP Range requests; remote streaming needs "
                "a host that returns 206 Partial Content (Google Drive, Dropbox "
                "and most CDNs do)")
        if self.size < 0:
            raise LinkError("could not determine the remote file size")
        if self.size < 22:
            raise BadArchive("the remote file is too small to be a ZIP archive")

    # -- low level --------------------------------------------------------
    def _fetch(self, start: int, end: int) -> bytes:
        """Fetch an inclusive byte range, retrying transient failures."""
        if start < 0 or end < start:
            return b""
        end = min(end, self.size - 1)
        want = end - start + 1
        headers = {**self.headers, "Range": f"bytes={start}-{end}"}
        last = None
        for attempt in range(self.retries + 1):
            try:
                res = self.session.get(self.url, headers=headers, stream=True,
                                       timeout=self.timeout, allow_redirects=True)
            except requests.RequestException as e:
                last = e
                time.sleep(0.4 * (attempt + 1))
                continue
            try:
                if res.status_code == 206:
                    self.size = self._size_from_content_range(res, self.size)
                elif res.status_code == 200:
                    # Range ignored — the server is sending the whole file.
                    raise RangeNotSupported(
                        "the server stopped honouring HTTP Range requests")
                elif res.status_code in (401, 403, 410, 404):
                    raise LinkError(f"server returned HTTP {res.status_code}")
                else:
                    raise LinkError(f"unexpected HTTP {res.status_code} for range "
                                    f"{start}-{end}")
                chunks = []
                got = 0
                for piece in res.iter_content(256 * 1024):
                    if not piece:
                        continue
                    chunks.append(piece)
                    got += len(piece)
                    if got >= want:
                        break
                data = b"".join(chunks)
                if len(data) < want:
                    raise LinkError("connection closed before the requested data "
                                    "arrived")
                return data[:want]
            except (requests.RequestException, LinkError) as e:
                last = e
                if isinstance(e, RangeNotSupported):
                    raise
                time.sleep(0.4 * (attempt + 1))
            finally:
                try:
                    res.close()
                except Exception:
                    pass
        if isinstance(last, LinkError):
            raise last
        raise LinkError(f"failed to read bytes {start}-{end}: {last}")

    @staticmethod
    def _size_from_content_range(res, fallback: int) -> int:
        m = re.search(r"/(\d+)\s*$", res.headers.get("Content-Range", "") or "")
        return int(m.group(1)) if m else fallback

    def read_at(self, offset: int, size: int) -> bytes:
        if size <= 0 or offset >= self.size:
            return b""
        size = min(size, self.size - offset)
        # Serve from the block cache when possible.
        if self._cache and self._cache_start <= offset and \
                offset + size <= self._cache_start + len(self._cache):
            rel = offset - self._cache_start
            return self._cache[rel:rel + size]
        # For small reads (headers, directory entries) cache an aligned block.
        if size <= BLOCK:
            start = (offset // BLOCK) * BLOCK
            end = min(self.size, start + max(BLOCK, size))
            self._cache = self._fetch(start, end - 1)
            self._cache_start = start
            rel = offset - start
            return self._cache[rel:rel + size]
        out = []
        pos = offset
        left = size
        while left > 0:
            n = min(BLOCK, left)
            out.append(self._fetch(pos, pos + n - 1))
            pos += n
            left -= n
        return b"".join(out)

    @contextlib.contextmanager
    def stream_at(self, offset: int, length: int) -> Iterator[Iterable[bytes]]:
        """Yield an iterator of chunks for exactly ``length`` bytes."""
        if length <= 0:
            yield iter(())
            return
        end = min(self.size - 1, offset + length - 1)
        want = end - offset + 1
        headers = {**self.headers, "Range": f"bytes={offset}-{end}"}
        res = self.session.get(self.url, headers=headers, stream=True,
                               timeout=self.timeout, allow_redirects=True)
        try:
            if res.status_code == 200:
                raise RangeNotSupported("the server ignored a Range request "
                                        "while reading archive data")
            if res.status_code != 206:
                raise LinkError(f"server returned HTTP {res.status_code} while "
                                f"reading archive data")
            self.size = self._size_from_content_range(res, self.size)

            def gen():
                left = want
                for piece in res.iter_content(CHUNK):
                    if not piece:
                        continue
                    if len(piece) > left:
                        piece = piece[:left]
                    left -= len(piece)
                    if piece:
                        yield piece
                    if left <= 0:
                        break
                if left > 0:
                    raise LinkError("connection closed before the archive entry "
                                    "finished downloading")

            yield gen()
        finally:
            try:
                res.close()
            except Exception:
                pass

    # -- file object interface (for zipfile) ------------------------------
    def read(self, n: int = -1) -> bytes:
        if n is None or n < 0:
            n = max(0, self.size - self._pos)
        if n == 0:
            return b""
        data = self.read_at(self._pos, n)
        self._pos += len(data)
        return data

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._pos = offset
        elif whence == 1:
            self._pos += offset
        elif whence == 2:
            self._pos = self.size + offset
        else:
            raise ValueError("bad whence")
        self._pos = max(0, min(self._pos, max(0, self.size)))
        return self._pos

    def tell(self) -> int:
        return self._pos

    def seekable(self) -> bool:
        return True

    def readable(self) -> bool:
        return True

    def close(self) -> None:
        self._closed = True
        try:
            self.session.close()
        except Exception:
            pass

    @property
    def closed(self) -> bool:
        return self._closed


# ---------------------------------------------------------------------------
# Compression backends
# ---------------------------------------------------------------------------
class _Decompressor:
    eof = False

    def decompress(self, data: bytes) -> bytes:
        raise NotImplementedError

    def flush(self) -> bytes:
        return b""


class _Stored(_Decompressor):
    def decompress(self, data: bytes) -> bytes:
        return data


class _Zlib(_Decompressor):
    def __init__(self):
        self._d = zlib.decompressobj(-15)

    def decompress(self, data: bytes) -> bytes:
        return self._d.decompress(data)

    def flush(self) -> bytes:
        return self._d.flush()


class _Deflate64(_Decompressor):
    def __init__(self):
        self._d = _inflate64.Inflater()

    def decompress(self, data: bytes) -> bytes:
        out = self._d.inflate(data)
        self.eof = bool(getattr(self._d, "eof", False))
        return out


class _Bzip2(_Decompressor):
    def __init__(self):
        self._d = bz2.BZ2Decompressor()

    def decompress(self, data: bytes) -> bytes:
        out = self._d.decompress(data)
        self.eof = self._d.eof
        return out


class _LzmaZip(_Decompressor):
    """LZMA-in-ZIP framing: version(2) + props_size(2) + props + raw stream."""

    def __init__(self):
        self._d = None
        self._buf = b""

    def decompress(self, data: bytes) -> bytes:
        if self._d is None:
            self._buf += data
            if len(self._buf) < 4:
                return b""
            psize = struct.unpack_from("<H", self._buf, 2)[0]
            if len(self._buf) < 4 + psize:
                return b""
            props = self._buf[4:4 + psize]
            data = self._buf[4 + psize:]
            self._buf = b""
            filters = [lzma._decode_filter_properties(lzma.FILTER_LZMA1, props)]
            self._d = lzma.LZMADecompressor(lzma.FORMAT_RAW, filters=filters)
        out = self._d.decompress(data)
        self.eof = self._d.eof
        return out


class _LzmaXz(_Decompressor):
    def __init__(self):
        self._d = lzma.LZMADecompressor(lzma.FORMAT_XZ)

    def decompress(self, data: bytes) -> bytes:
        out = self._d.decompress(data)
        self.eof = self._d.eof
        return out


class _Zstd(_Decompressor):
    def __init__(self):
        self._d = _zstandard.ZstdDecompressor().decompressobj()

    def decompress(self, data: bytes) -> bytes:
        return self._d.decompress(data)

    def flush(self) -> bytes:
        try:
            return self._d.flush()
        except Exception:
            return b""


class _Ppmd(_Decompressor):
    """PPMd8-in-ZIP framing: 2-byte property word, then the stream."""

    def __init__(self):
        self._d = None
        self._buf = b""

    def decompress(self, data: bytes) -> bytes:
        if self._d is None:
            self._buf += data
            if len(self._buf) < 2:
                return b""
            prop = struct.unpack_from("<H", self._buf, 0)[0]
            order = (prop & 0x000F) + 1
            sasize = ((prop & 0x0FF0) >> 4) + 1
            restore = (prop & 0xF000) >> 12
            self._d = _pyppmd.Ppmd8Decoder(order, sasize << 20,
                                           restore_method=restore)
            data = self._buf[2:]
            self._buf = b""
        out = self._d.decode(data)
        self.eof = bool(getattr(self._d, "eof", False))
        return out


def make_decompressor(method: int) -> _Decompressor:
    if method == M_STORED:
        return _Stored()
    if method == M_DEFLATED:
        return _Zlib()
    if method == M_DEFLATED64:
        if _inflate64 is None:
            raise UnsupportedFormat(method, "install 'inflate64'")
        return _Deflate64()
    if method == M_BZIP2:
        return _Bzip2()
    if method == M_LZMA:
        return _LzmaZip()
    if method in (M_ZSTD, M_ZSTD_LEGACY):
        if _zstandard is None:
            raise UnsupportedFormat(method, "install 'zstandard'")
        return _Zstd()
    if method == M_XZ:
        return _LzmaXz()
    if method == M_PPMD:
        if _pyppmd is None:
            raise UnsupportedFormat(method, "install 'pyppmd'")
        return _Ppmd()
    if method == M_IMPLODED:
        try:
            import dclimplode  # type: ignore
        except Exception:
            raise UnsupportedFormat(
                method, "obsolete PKZIP Implode archive; re-compress it as "
                        "Deflate/Zstandard") from None
        return _DclImplode(dclimplode)
    raise UnsupportedFormat(method)


class _DclImplode(_Decompressor):
    def __init__(self, mod):
        self._d = mod.decompressobj()

    def decompress(self, data: bytes) -> bytes:
        return self._d.decompress(data)


# ---------------------------------------------------------------------------
# Encryption
# ---------------------------------------------------------------------------
def _zipcrypto_table():
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0xEDB88320 if c & 1 else c >> 1
        table.append(c)
    return table


_ZC_TABLE = _zipcrypto_table()


class ZipCryptoDecryptor:
    """Traditional PKWARE encryption (12-byte header + stream cipher)."""

    def __init__(self, password: bytes, header: bytes, check_byte: int):
        self.k = [0x12345678, 0x23456789, 0x34567890]
        for b in password:
            self._update(b)
        plain = self._decrypt(header)
        if plain and plain[-1] != (check_byte & 0xFF):
            raise BadPassword("wrong password (ZipCrypto check byte mismatch)")

    def _update(self, byte: int) -> None:
        k = self.k
        k[0] = (k[0] >> 8) ^ _ZC_TABLE[(k[0] ^ byte) & 0xFF]
        k[1] = (k[1] + (k[0] & 0xFF)) & 0xFFFFFFFF
        k[1] = (k[1] * 134775813 + 1) & 0xFFFFFFFF
        k[2] = (k[2] >> 8) ^ _ZC_TABLE[(k[2] ^ (k[1] >> 24)) & 0xFF]

    def _decrypt(self, data: bytes) -> bytes:
        k = self.k
        out = bytearray(len(data))
        for i, c in enumerate(data):
            t = (k[2] | 2) & 0xFFFF
            p = c ^ (((t * (t ^ 1)) >> 8) & 0xFF)
            self._update(p)
            out[i] = p
        return bytes(out)


class _AesInfo:
    def __init__(self, salt_len: int, key_len: int, actual_method: int,
                 vendor_version: int):
        self.salt_len = salt_len
        self.key_len = key_len
        self.actual_method = actual_method
        self.vendor_version = vendor_version


def parse_aes_extra(extra: bytes) -> Optional[_AesInfo]:
    pos = 0
    while pos + 4 <= len(extra):
        tag, size = struct.unpack_from("<HH", extra, pos)
        body = extra[pos + 4:pos + 4 + size]
        if tag == 0x9901 and len(body) >= 7:
            vendor_version, vendor_id, strength, method = struct.unpack_from(
                "<H2sBH", body, 0)
            if vendor_id == b"AE":
                key_len = {1: 16, 2: 24, 3: 32}.get(strength)
                salt_len = {1: 8, 2: 12, 3: 16}.get(strength)
                if key_len and salt_len:
                    return _AesInfo(salt_len, key_len, method, vendor_version)
        pos += 4 + size
    return None


class AesDecryptor:
    """
    Streaming WinZip AES decryption.

    ``compress_size`` covers salt + ciphertext + 10-byte authentication code.
    The caller feeds exactly that many encrypted bytes; this class strips the
    salt/auth code and yields plaintext, raising BadPassword when the HMAC does
    not match.
    """

    def __init__(self, password: bytes, info: _AesInfo):
        self.password = password
        self.info = info
        self._salt = b""
        self._cipher = None
        self._hmac = None
        self._tail = b""
        self._finished = False

    def _init_keys(self, salt: bytes) -> None:
        dk = _PBKDF2(self.password, salt, dkLen=2 * self.info.key_len + 2,
                     count=1000, hmac_hash_module=_SHA1)
        enc = dk[:self.info.key_len]
        mac = dk[self.info.key_len:self.info.key_len * 2]
        # WinZip AES uses a 128-bit little-endian counter block starting at 1.
        ctr = _Counter.new(128, initial_value=1, little_endian=True)
        self._cipher = _AES.new(enc, _AES.MODE_CTR, counter=ctr)
        self._hmac = _HMAC.new(mac, digestmod=_SHA1)

    def update(self, data: bytes) -> bytes:
        if self._finished:
            return b""
        if self._cipher is None:
            need = self.info.salt_len - len(self._salt)
            if len(data) < need:
                self._salt += data
                return b""
            self._salt += data[:need]
            data = data[need:]
            self._init_keys(self._salt)

        # Hold back the final 10-byte authentication code.
        self._tail += data
        if len(self._tail) > 10:
            body, self._tail = self._tail[:-10], self._tail[-10:]
            self._hmac.update(body)
            return self._cipher.decrypt(body)
        return b""

    def finish(self) -> bytes:
        self._finished = True
        if self._cipher is None:
            raise BadPassword("encrypted entry is too short")
        auth = self._hmac.digest()[:10]
        if self._tail != auth:
            raise BadPassword("wrong password or corrupted AES-encrypted entry")
        return b""


# ---------------------------------------------------------------------------
# Archive
# ---------------------------------------------------------------------------
@dataclass
class Entry:
    info: zipfile.ZipInfo
    name: str                      # decoded, unsafe raw name
    rel_path: Optional[str]        # sanitized relative path (None = unsafe)
    is_dir: bool
    is_symlink: bool
    encrypted: bool
    aes: Optional[_AesInfo]
    method: int                    # actual compression method
    password_error: Optional[str] = None

    @property
    def size(self) -> int:
        return int(self.info.file_size)


@dataclass
class ArchiveStats:
    entries: int = 0
    directories: int = 0
    skipped_unsafe: int = 0
    skipped_unsupported: int = 0
    encrypted: int = 0
    total_bytes: int = 0
    unsupported_methods: set = field(default_factory=set)


class RemoteArchive:
    """A ZIP archive streamed from an HTTP(S) URL."""

    def __init__(self, url: str, password: Optional[str] = None,
                 headers: Optional[dict] = None, session=None,
                 timeout=(15, 90)):
        self.url = url
        self.password = password.encode("utf-8") if isinstance(password, str) \
            else (password or None)
        self.http = HttpRangeFile(url, session=session, headers=headers,
                                  timeout=timeout)
        self.zf: Optional[zipfile.ZipFile] = None
        self.name = display_name(url)
        self.size = 0
        self.entries: list[Entry] = []
        self.stats = ArchiveStats()

    # -- lifecycle --------------------------------------------------------
    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *exc):
        self.close()

    def open(self) -> None:
        self.http.probe()
        self.size = self.http.size
        suggested = self.http.suggested_name
        if suggested:
            if not suggested.lower().endswith(".zip"):
                suggested += ".zip"
            self.name = suggested

        try:
            self.zf = zipfile.ZipFile(self.http)
        except zipfile.BadZipFile as e:
            msg = str(e)
            if "multiple disks" in msg or "span" in msg:
                raise BadArchive(
                    "this is a split/multi-volume ZIP (part .z01, .z02 …). "
                    "Join the parts locally first — a split archive cannot be "
                    "read as one remote stream.") from e
            if "not a zip file" in msg.lower():
                raise BadArchive(
                    "this file is not a ZIP archive. Remote extraction only "
                    "works with .zip files (converted from RAR/7z first).") from e
            raise BadArchive(f"could not read the ZIP directory: {e}") from e
        except Exception as e:
            raise BadArchive(f"could not read the ZIP directory: {e}") from e

        self._load_entries()

    def close(self) -> None:
        if self.zf is not None:
            try:
                self.zf.close()
            except Exception:
                pass
            self.zf = None
        self.http.close()

    # -- directory --------------------------------------------------------
    def _load_entries(self) -> None:
        assert self.zf is not None
        self.entries = []
        stats = self.stats
        for info in self.zf.infolist():
            stats.entries += 1
            raw_name = entry_display_name(info)
            name = raw_name[:-1] if raw_name.endswith("/") else raw_name
            is_dir = info.is_dir() or raw_name.endswith("/")
            mode = (info.external_attr >> 16) & 0xF000
            is_symlink = mode == 0xA000
            rel = safe_relative_path(name) if not is_dir else safe_relative_path(name)

            encrypted = bool(info.flag_bits & 0x1)
            aes = parse_aes_extra(info.extra or b"")
            method = int(info.compress_type)
            if aes is not None:
                encrypted = True
                method = aes.actual_method

            if is_dir:
                stats.directories += 1
            else:
                stats.total_bytes += max(0, int(info.file_size))
            if encrypted:
                stats.encrypted += 1
            if rel is None:
                stats.skipped_unsafe += 1

            self.entries.append(Entry(info=info, name=name, rel_path=rel,
                                      is_dir=is_dir, is_symlink=is_symlink,
                                      encrypted=encrypted, aes=aes,
                                      method=method))

    def password_hint(self) -> Optional[str]:
        if self.stats.encrypted and not self.password:
            return ("this ZIP is encrypted — enter the archive password in the "
                    "Password field and start again")
        return None

    # -- entry reading ----------------------------------------------------
    def _read_local(self, entry: Entry) -> tuple[bytes, bytes, int, int]:
        info = entry.info
        off = int(info.header_offset)
        hdr = self.http.read_at(off, 30)
        if len(hdr) < 30:
            raise BadArchive(f"truncated local header for {entry.name}")
        sig, _ver, flag, method, _t, _d, _crc, csize, _usize, nlen, elen = \
            struct.unpack("<IHHHHHIIIHH", hdr)
        if sig != 0x04034B50:
            raise BadArchive(f"bad local header signature for {entry.name}")
        name = self.http.read_at(off + 30, nlen)
        extra = self.http.read_at(off + 30 + nlen, elen)
        data_off = off + 30 + nlen + elen
        return name, extra, data_off, method

    def _crypto_stream(self, entry: Entry, chunks: Iterator[bytes],
                       check_byte: int) -> Iterator[bytes]:
        """Wrap a raw compressed-byte stream with the right decryptor."""
        if entry.aes is not None:
            if _AES is None:
                raise ZipStreamError("AES-encrypted ZIP needs 'pycryptodome'")
            if not self.password:
                raise PasswordRequired(
                    f"{entry.name} is AES-encrypted; provide the password")
            dec = AesDecryptor(self.password, entry.aes)
            for chunk in chunks:
                out = dec.update(chunk)
                if out:
                    yield out
            tail = dec.finish()
            if tail:
                yield tail
            return

        if entry.encrypted:
            if not self.password:
                raise PasswordRequired(
                    f"{entry.name} is encrypted; provide the password")
            buffered = b""
            it = iter(chunks)
            while len(buffered) < 12:
                try:
                    buffered += next(it)
                except StopIteration:
                    raise BadPassword("encrypted entry is truncated") from None
            header, buffered = buffered[:12], buffered[12:]
            dec = ZipCryptoDecryptor(self.password, header, check_byte)
            if buffered:
                yield dec._decrypt(buffered)
            for chunk in it:
                yield dec._decrypt(chunk)
            return

        yield from chunks

    def open_entry(self, entry: Entry) -> contextlib.AbstractContextManager:
        """
        Return a context manager yielding decompressed chunks for ``entry``.

        Usage::

            with archive.open_entry(entry) as chunks:
                for data in chunks: ...
        """
        raw_name, raw_extra, data_off, local_method = self._read_local(entry)
        method = entry.method

        # AES stores the real method in the extra field; a normal local header
        # carries it directly.  Keep the central-directory value when they
        # disagree only for encryption markers.
        aes_local = parse_aes_extra(raw_extra)
        if aes_local is not None:
            method = aes_local.actual_method

        # Data-descriptor entries can leave the local CRC field zero.  For
        # ZipCrypto the check byte then comes from the DOS mod time.
        if entry.info.flag_bits & 0x08:
            check_byte = (entry.info._raw_time >> 8) & 0xFF
        else:
            check_byte = (entry.info.CRC >> 24) & 0xFF

        @contextlib.contextmanager
        def _cm():
            decomp = make_decompressor(method)
            length = int(entry.info.compress_size)
            with self.http.stream_at(data_off, length) as raw_chunks:
                plain = self._crypto_stream(entry, raw_chunks, check_byte)
                def gen():
                    out_total = 0
                    for chunk in plain:
                        try:
                            out = decomp.decompress(chunk)
                        except Exception as e:
                            raise CorruptEntry(
                                f"{entry.name}: decompression failed ({e})") from e
                        if out:
                            out_total += len(out)
                            if out_total > entry.info.file_size:
                                raise CorruptEntry(
                                    f"{entry.name}: decompressed data is larger "
                                    f"than the size declared in the ZIP directory")
                            yield out
                    try:
                        tail = decomp.flush()
                    except Exception as e:
                        raise CorruptEntry(
                            f"{entry.name}: decompression failed ({e})") from e
                    if tail:
                        out_total += len(tail)
                        if out_total > entry.info.file_size:
                            raise CorruptEntry(
                                f"{entry.name}: decompressed data is larger than "
                                f"the size declared in the ZIP directory")
                        yield tail
                    if out_total != entry.info.file_size:
                        raise CorruptEntry(
                            f"{entry.name}: extracted {out_total} bytes but the "
                            f"ZIP directory says {entry.info.file_size}")
                yield gen()
        return _cm()


# ---------------------------------------------------------------------------
# Extraction with resume
# ---------------------------------------------------------------------------
class StopRequested(Exception):
    pass


def extract_entry(archive: RemoteArchive, entry: Entry, dest_path: str,
                  stop_event=None,
                  on_progress: Optional[Callable[[int], None]] = None,
                  on_resume: Optional[Callable[[int], None]] = None,
                  log: Optional[Callable[[str], None]] = None) -> None:
    """
    Extract one entry to ``dest_path`` using a CRC-checked ``.part`` file.

    The archive itself (and a second copy of the output) is never stored.
    Interrupted entries resume from the last checkpoint by re-decompressing the
    entry prefix from the start — no extra disk space is needed for that.
    """
    log = log or (lambda m: None)
    if entry.is_dir:
        os.makedirs(_win_long(dest_path), exist_ok=True)
        return
    if entry.is_symlink:
        log(f"Skipped {entry.name}: symbolic links are not extracted on Windows")
        return
    if entry.rel_path is None:
        log(f"Skipped unsafe path: {entry.name}")
        return

    dest_path = _win_long(dest_path)
    parent = os.path.dirname(dest_path)
    if parent:
        os.makedirs(parent, exist_ok=True)

    part = dest_path + ".part"
    side = part + ".ck"

    if entry.size == 0:
        with open(dest_path, "wb"):
            pass
        for p in (part, side):
            with contextlib.suppress(OSError):
                os.remove(p)
        return

    # ------------------------------------------------------------------
    # Work out how much of a previous attempt can be trusted.
    # ------------------------------------------------------------------
    psize = os.path.getsize(part) if os.path.exists(part) else 0
    ck = load_json(side) if psize else {}
    have, crc = 0, 0

    if ck and isinstance(ck.get("off"), int) and 0 <= ck["off"] <= min(psize, entry.size):
        cand = int(ck["off"])
        saved_crc = int(ck.get("crc", 0)) & 0xFFFFFFFF
        actual = crc32_file(part, cand)
        if actual == saved_crc:
            have, crc = cand, actual
        else:
            log(f"Saved partial of {entry.name} is corrupt — restarting it")
    elif psize:
        cand = min(psize, entry.size)
        if cand > REWIND:
            cand = max(0, cand - REWIND)
            log(f"Re-verifying {human_bytes(cand)} of a saved partial: {entry.name}")
        crc = crc32_file(part, cand)
        have = cand

    if psize and have < psize:
        with open(part, "r+b") as f:
            f.truncate(have)
        psize = have
    elif have == 0 and psize:
        with open(part, "wb"):
            pass
        psize = 0

    if on_resume:
        on_resume(have)

    if have >= entry.size:
        if not entry.encrypted and (crc & 0xFFFFFFFF) != (entry.info.CRC & 0xFFFFFFFF):
            log(f"CRC mismatch for complete {entry.name} — re-downloading")
            with contextlib.suppress(OSError):
                os.remove(part)
                os.remove(side)
            have, crc = 0, 0
        else:
            os.replace(part, dest_path)
            with contextlib.suppress(OSError):
                os.remove(side)
            return

    # ------------------------------------------------------------------
    # Stream, decrypt, decompress and append.
    # ------------------------------------------------------------------
    written = have
    last_sync = 0
    interrupted = False

    mode = "ab" if have else "wb"
    with archive.open_entry(entry) as chunks, open(part, mode) as dst:
        try:
            if entry.method == M_STORED and not entry.encrypted and have:
                # Stored entries can skip the already-downloaded prefix without
                # re-downloading it.
                skip = have
                for chunk in chunks:
                    if skip:
                        if len(chunk) <= skip:
                            skip -= len(chunk)
                            continue
                        chunk = chunk[skip:]
                        skip = 0
                    dst.write(chunk)
                    crc = zlib.crc32(chunk, crc)
                    written += len(chunk)
                    last_sync += len(chunk)
                    if on_progress:
                        on_progress(len(chunk))
                    if stop_event is not None and stop_event.is_set():
                        raise StopRequested
            else:
                for chunk in chunks:
                    if written < have:
                        need = have - written
                        if len(chunk) <= need:
                            written += len(chunk)
                            continue
                        chunk = chunk[need:]
                        written = have
                    dst.write(chunk)
                    crc = zlib.crc32(chunk, crc)
                    written += len(chunk)
                    last_sync += len(chunk)
                    if on_progress:
                        on_progress(len(chunk))
                    if stop_event is not None and stop_event.is_set():
                        raise StopRequested
                    if last_sync >= SYNC_EVERY:
                        dst.flush()
                        os.fsync(dst.fileno())
                        save_json(side, {"off": written, "crc": crc & 0xFFFFFFFF})
                        last_sync = 0
        except StopRequested:
            interrupted = True
            dst.flush()
            os.fsync(dst.fileno())
            save_json(side, {"off": written, "crc": crc & 0xFFFFFFFF})
            raise
        except BaseException:
            dst.flush()
            with contextlib.suppress(Exception):
                os.fsync(dst.fileno())
            save_json(side, {"off": written, "crc": crc & 0xFFFFFFFF})
            raise

    if interrupted:
        raise StopRequested

    if written != entry.size:
        raise CorruptEntry(
            f"{entry.name}: extracted {written} bytes but the ZIP directory says "
            f"{entry.size}")

    if not entry.encrypted and (crc & 0xFFFFFFFF) != (entry.info.CRC & 0xFFFFFFFF):
        with contextlib.suppress(OSError):
            os.remove(part)
            os.remove(side)
        raise CorruptEntry(
            f"{entry.name}: CRC mismatch — the downloaded data is corrupt")

    os.replace(part, dest_path)
    with contextlib.suppress(OSError):
        os.remove(side)

    # Preserve the archive timestamp where possible.
    try:
        ts = time.mktime((*entry.info.date_time, 0, 0, -1))
        os.utime(dest_path, (ts, ts))
    except Exception:
        pass
