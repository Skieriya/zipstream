"""
rarstream_core — stream a remote RAR archive without storing it.

RAR has no central directory and its data uses a proprietary codec, so unlike
ZIP it cannot be decoded by Python alone.  The strategy here:

* ``rarfile`` parses the header chain through HTTP Range reads, which gives the
  entry names, sizes and the solid/encrypted/multi-volume flags without
  downloading the payload.
* the archive is then streamed once from the server into the official ``UnRAR``
  command-line tool over stdin.  UnRAR writes the extracted files directly into
  the destination, so the RAR itself is never written to disk.

``UnRAR`` is freeware (shipped with WinRAR, and available as ``unrar`` on
Linux/macOS).  Set ``ZIPSTREAM_UNRAR`` to its path when it is not in PATH or a
default install location.
"""

from __future__ import annotations

import contextlib
import os
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass
from typing import Callable, Optional
from urllib.parse import urlparse

import requests

try:
    import rarfile
except Exception:  # pragma: no cover - rarfile is a hard requirement for RAR
    rarfile = None

from zipstream_core import (
    CHUNK,
    HttpRangeFile,
    LinkError,
    PasswordRequired,
    StopRequested,
    ZipStreamError,
    safe_relative_path,
)

UNRAR_ENV = "ZIPSTREAM_UNRAR"


class RarError(ZipStreamError):
    """Base class for RAR streaming failures."""


class RarToolMissing(RarError):
    pass


class RarUnsupported(RarError):
    pass


def find_unrar() -> Optional[str]:
    """Locate an UnRAR executable, returning ``None`` when there is none."""
    for env in (UNRAR_ENV, "UNRAR_TOOL"):
        path = os.environ.get(env)
        if path and os.path.isfile(path):
            return path
    found = shutil.which("unrar") or shutil.which("UnRAR")
    if found:
        return found
    for base in (os.environ.get("ProgramFiles"),
                 os.environ.get("ProgramW6432"),
                 os.environ.get("ProgramFiles(x86)")):
        if not base:
            continue
        candidate = os.path.join(base, "WinRAR", "UnRAR.exe")
        if os.path.isfile(candidate):
            return candidate
    for candidate in ("/usr/bin/unrar", "/usr/local/bin/unrar",
                      "/opt/homebrew/bin/unrar"):
        if os.path.isfile(candidate):
            return candidate
    return None


@dataclass
class RarEntry:
    name: str
    rel_path: Optional[str]
    size: int
    is_dir: bool
    is_link: bool
    encrypted: bool


def _default_name(url: str) -> str:
    name = os.path.basename(urlparse(url).path) or "archive.rar"
    if not name.lower().endswith(".rar"):
        name += ".rar"
    return name


class RemoteRar:
    """A RAR archive whose headers are read over HTTP Range requests."""

    def __init__(self, url: str, headers: Optional[dict] = None,
                 session=None, timeout=(15, 90)):
        self.url = url
        self.timeout = timeout
        self.http = HttpRangeFile(url, session=session, headers=headers,
                                  timeout=timeout)
        self.rf = None
        self.name = _default_name(url)
        self.size = 0
        self.solid = False
        self.entries: list[RarEntry] = []

    def __enter__(self):
        self.open()
        return self

    def __exit__(self, *exc):
        self.close()

    def open(self) -> None:
        if rarfile is None:
            raise RarUnsupported(
                "RAR support needs the 'rarfile' package (pip install rarfile)")
        self.http.probe()
        self.size = self.http.size
        suggested = self.http.suggested_name
        if suggested:
            self.name = suggested if suggested.lower().endswith(".rar") \
                else suggested + ".rar"

        try:
            self.rf = rarfile.RarFile(self.http)
        except rarfile.PasswordRequired:
            raise PasswordRequired(
                "this RAR has an encrypted file list; password-protected "
                "archives are not supported") from None
        except rarfile.NeedFirstVolume:
            raise RarUnsupported(
                "this is a later part of a multi-volume RAR; start from the "
                ".rar volume and keep the parts together") from None
        except Exception as e:
            raise RarUnsupported(
                f"could not read the RAR headers: {e}") from e

        try:
            if self.rf.needs_password():
                raise PasswordRequired(
                    "this RAR is password-protected; encrypted RAR archives "
                    "are not supported")
            if len(self.rf.volumelist()) > 1:
                raise RarUnsupported(
                    "this is a multi-volume RAR; a split archive cannot be "
                    "streamed as one link")
            self.solid = bool(self.rf.is_solid())
            self._load_entries()
        except ZipStreamError:
            raise
        except Exception as e:
            raise RarUnsupported(f"could not read the RAR headers: {e}") from e

    def close(self) -> None:
        if self.rf is not None:
            with contextlib.suppress(Exception):
                self.rf.close()
            self.rf = None
        self.http.close()

    def _load_entries(self) -> None:
        assert self.rf is not None
        self.entries = []
        for info in self.rf.infolist():
            name = info.filename
            is_dir = info.is_dir()
            is_link = False
            with contextlib.suppress(Exception):
                is_link = bool(info.is_symlink() or
                               getattr(info, "file_redir", None) is not None)
            rel = safe_relative_path(name)
            self.entries.append(RarEntry(
                name=name,
                rel_path=rel,
                size=int(info.file_size),
                is_dir=is_dir,
                is_link=is_link,
                encrypted=bool(info.needs_password()),
            ))

    # -- extraction -------------------------------------------------------
    def extract_all(self, dest_dir: str, stop_event=None,
                    on_progress: Optional[Callable[[int], None]] = None,
                    log: Optional[Callable[[str], None]] = None) -> None:
        """
        Stream the archive once into UnRAR, which writes the files directly
        into ``dest_dir``.  No copy of the archive is created.
        """
        log = log or (lambda m: None)
        on_progress = on_progress or (lambda n: None)
        unrar = find_unrar()
        if not unrar:
            raise RarToolMissing(
                "UnRAR was not found. Install WinRAR (or unrar) and make sure "
                "UnRAR.exe is on PATH, or set the ZIPSTREAM_UNRAR environment "
                "variable to its full path.")

        dest_dir = os.path.abspath(dest_dir)
        os.makedirs(dest_dir, exist_ok=True)

        safe = [e for e in self.entries if e.rel_path]
        if len(safe) != len(self.entries):
            log(f"Skipped {len(self.entries) - len(safe)} entry/entries with "
                f"unsafe paths inside the RAR.")
        links = [e for e in safe if e.is_link]
        if links:
            log(f"Skipped {len(links)} symbolic/hard link entry/entries.")
        files = [e for e in safe if not e.is_dir and not e.is_link]

        # Create directories and drop truncated leftovers from an interrupted
        # run, so `-o-` can safely leave complete files untouched.
        remaining = []
        for entry in safe:
            path = os.path.join(dest_dir, *entry.rel_path.split("/"))
            if entry.is_dir:
                os.makedirs(path, exist_ok=True)
                continue
            if entry.is_link:
                continue
            if os.path.exists(path):
                size = os.path.getsize(path)
                if size == entry.size:
                    continue
                log(f"Replacing incomplete {entry.rel_path} "
                    f"({size} of {entry.size} bytes)")
                with contextlib.suppress(OSError):
                    os.remove(path)
            remaining.append(entry)

        if not remaining:
            log("All archive entries are already extracted.")
            on_progress(self.size)
            return

        # UnRAR matches the stored path separator, while rarfile normalises
        # names to '/'.  Feed UnRAR the native form.
        names = [e.name.replace("/", os.sep) for e in remaining]
        extra, list_path = _name_arguments(names)
        cmd = [unrar, "x", "-si", "-inul", "-o-", "-p-", "stream.rar", *extra]

        kwargs = {}
        if os.name == "nt":
            kwargs["creationflags"] = getattr(subprocess, "CREATE_NO_WINDOW", 0)

        try:
            proc = subprocess.Popen(
                cmd, cwd=dest_dir, stdin=subprocess.PIPE,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, **kwargs)
        except OSError as e:
            if list_path:
                with contextlib.suppress(OSError):
                    os.remove(list_path)
            raise RarToolMissing(f"could not start UnRAR ({unrar}): {e}") from e

        errors: list[str] = []

        def _drain():
            try:
                for line in iter(proc.stderr.readline, b""):
                    if len(errors) < 100:
                        text = line.decode("utf-8", "replace").strip()
                        if text:
                            errors.append(text)
            except Exception:
                pass

        threading.Thread(target=_drain, daemon=True).start()

        stopped = False
        try:
            res = requests.get(self.url, headers=dict(self.http.headers),
                               stream=True, timeout=self.timeout,
                               allow_redirects=True)
            try:
                if res.status_code not in (200, 206):
                    raise LinkError(
                        f"server returned HTTP {res.status_code} while "
                        f"streaming the RAR")
                for chunk in res.iter_content(CHUNK):
                    if not chunk:
                        continue
                    if stop_event is not None and stop_event.is_set():
                        stopped = True
                        break
                    try:
                        proc.stdin.write(chunk)
                    except (BrokenPipeError, OSError):
                        # UnRAR exited early; its status/output explains why.
                        break
                    on_progress(len(chunk))
            finally:
                res.close()
        except BaseException:
            with contextlib.suppress(Exception):
                proc.kill()
            proc.wait()
            if list_path:
                with contextlib.suppress(OSError):
                    os.remove(list_path)
            raise
        finally:
            with contextlib.suppress(Exception):
                proc.stdin.close()

        if stopped:
            with contextlib.suppress(Exception):
                proc.kill()
            proc.wait()
            if list_path:
                with contextlib.suppress(OSError):
                    os.remove(list_path)
            raise StopRequested

        rc = proc.wait()
        if list_path:
            with contextlib.suppress(OSError):
                os.remove(list_path)

        missing = []
        for entry in remaining:
            path = os.path.join(dest_dir, *entry.rel_path.split("/"))
            if not os.path.exists(path):
                missing.append(f"{entry.rel_path} (missing)")
            elif os.path.getsize(path) != entry.size:
                missing.append(f"{entry.rel_path} ({os.path.getsize(path)} of "
                               f"{entry.size} bytes)")

        if missing:
            detail = "; ".join(errors[-3:]) if errors else f"UnRAR exit {rc}"
            raise RarError(f"RAR extraction incomplete: {detail} — "
                           f"{', '.join(missing[:4])}")
        if rc not in (0, 1):
            detail = "; ".join(errors[-3:]) if errors else "no details"
            raise RarError(f"UnRAR failed (exit {rc}): {detail}")


def _name_arguments(names: list[str]):
    """Return UnRAR filter arguments, spilling to @listfile if too long."""
    if not names:
        return [], None
    if sum(len(n) + 1 for n in names) <= 30000:
        return list(names), None
    fd, path = tempfile.mkstemp(prefix="zipstream_", suffix=".lst")
    with os.fdopen(fd, "w", encoding="utf-8", errors="replace") as f:
        for name in names:
            f.write(name.replace("\n", " ") + "\n")
    return ["@" + path], path
