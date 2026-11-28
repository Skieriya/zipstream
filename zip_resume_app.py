"""
ZipStream GUI — Resumable remote archive extractor.

ZIP entries are decoded by the streaming engine in zipstream_core, which reads
only the byte ranges it needs and writes nothing except the extracted file
(plus the in-flight ``.part`` that becomes that file).  Supported methods:
stored, deflate, deflate64, bzip2, LZMA, XZ, Zstandard and PPMd.

RAR archives are listed through Range reads and then streamed once into
UnRAR (see rarstream_core), so the RAR itself is never stored either.

TAR archives (plain, gzip, bzip2, xz, zstandard) and single compressed files
are streamed through tarstream_core; a plain .tar is even read entry by entry
with Range requests.
"""

import os, time, json, queue, threading, re, math, sys
from urllib.parse import unquote, urlparse

from PySide6.QtCore import QRectF, Qt, QTimer
from PySide6.QtGui import (QColor, QFont, QPainter, QPainterPath, QPalette,
                           QPen, QTextCursor)
from PySide6.QtWidgets import (QApplication, QFileDialog, QFrame, QHBoxLayout,
                               QLabel, QLineEdit, QPlainTextEdit, QPushButton,
                               QSizePolicy, QTextEdit, QVBoxLayout, QWidget)

import zipstream_core as core
import rarstream_core as rarstream
import tarstream_core as tarstream

# ------------------------------------------------------------------
# 2.  Remaining helpers (naming, JSON, progress bar, etc.)
# ------------------------------------------------------------------
URL_RE = re.compile(r"^https?://\S+$")
APPDIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "ZipResume")
CFG = os.path.join(APPDIR, "config.json")
STATE_FILE = ".zipstream_state.json"
INDEX_FILE = ".zipresume_index.json"


def load_json(p):
    try:
        with open(p, "r", encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return {}


def save_json(p, d):
    try:
        os.makedirs(os.path.dirname(p), exist_ok=True)
    except Exception:
        pass
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(d, f)
        f.flush()
        os.fsync(f.fileno())
    os.replace(tmp, p)


_INVALID = re.compile(r'[<>:"/\\|?*\x00-\x1f]')


def sanitize_folder_name(name: str) -> str:
    if not name:
        return "download"
    base = name
    for ext in (".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".zip",
                ".rar", ".tar", ".tgz", ".tbz2", ".tbz", ".txz", ".tzst",
                ".gz", ".bz2", ".xz", ".zst"):
        if base.lower().endswith(ext):
            base = base[:-len(ext)]
            break
    base = _INVALID.sub("_", base).strip(". ")
    base = base[:120]
    return base or "download"


def parse_content_disposition(cd: str):
    if not cd:
        return None
    m = re.search(r"filename\*\s*=\s*([^']*)''([^;]+)", cd, re.I)
    if m:
        try:
            return unquote(m.group(2).strip().strip('"'))
        except Exception:
            return m.group(2).strip().strip('"')
    m = re.search(r'filename\s*=\s*"([^"]+)"', cd, re.I)
    if m:
        return m.group(1).strip()
    m = re.search(r"filename\s*=\s*([^;]+)", cd, re.I)
    if m:
        return m.group(1).strip().strip('"')
    return None


def sniff_head(url: str) -> bytes:
    """Read the first bytes of the remote file to identify the format."""
    probe = core.HttpRangeFile(url)
    try:
        probe.probe()
        return probe.read_at(0, 1024)
    finally:
        probe.close()


# ------------------------------------------------------------------
# 3.  Worker — every entry uses the streaming (resumable) path
# ------------------------------------------------------------------
class Worker(threading.Thread):
    def __init__(self, app, out_root, urls, folder_name=""):
        super().__init__(daemon=True)
        self.app = app
        self.out_root = os.path.abspath(out_root)
        self.urls = urls
        # A name typed in the UI overrides the archive-derived folder name.
        custom = (folder_name or "").strip()
        self.custom_name = sanitize_folder_name(custom) if custom else ""
        self.stop_flag = threading.Event()
        self.done_bytes = 0
        self.total_bytes = 0
        self._last_rep = 0.0
        self._current_label = ""

    def log(self, m):
        self.app.q.put(("log", m))

    def status(self, m):
        self.app.q.put(("status", m))

    def report(self, name, force=False):
        now = time.time()
        if not force and now - self._last_rep < 0.25:
            return
        self._last_rep = now
        self.app.q.put(("progress", (self.done_bytes, self.total_bytes, name)))

    def _on_chunk(self, nbytes):
        self.done_bytes += nbytes
        self.report(self._current_label)

    def _on_resume(self, have):
        if have:
            self.done_bytes += have
            self.log(f"Resuming from {human(have)} of an earlier attempt.")

    def folder_for_url(self, url, suggested_name):
        os.makedirs(self.out_root, exist_ok=True)
        index_path = os.path.join(self.out_root, INDEX_FILE)
        index = load_json(index_path)
        base = self.custom_name or sanitize_folder_name(suggested_name)
        prev = index.get(url)
        # Keep the folder this URL already owns when it matches the requested
        # name, so a rerun resumes instead of duplicating the extraction.
        reusable = bool(prev) and (prev == base or prev.startswith(base + " ("))
        if prev and (not self.custom_name or reusable):
            folder_name = prev
        else:
            existing = set(index.values())
            candidate = base
            n = 2
            while ((candidate in existing and candidate != prev)
                   or (os.path.exists(os.path.join(self.out_root, candidate))
                       and candidate != prev)):
                candidate = f"{base} ({n})"
                n += 1
            index[url] = candidate
            save_json(index_path, index)
            folder_name = candidate
        folder = os.path.join(self.out_root, folder_name)
        os.makedirs(folder, exist_ok=True)
        return folder

    def run(self):
        try:
            self.loop()
        finally:
            self.app.q.put(("finished", None))

    def loop(self):
        for url in self.urls:
            if self.stop_flag.is_set():
                return
            try:
                head = sniff_head(url)
                if head.startswith(b"Rar!\x1a\x07"):
                    self.process_rar(url)
                elif head[:2] == b"PK":
                    self.process_zip(url)
                elif head[:2] == b"MZ":
                    # self-extracting archive: try ZIP, then RAR
                    try:
                        self.process_zip(url)
                    except core.BadArchive:
                        self.process_rar(url)
                elif tarstream.looks_like_archive(head):
                    self.process_tar(url)
                else:
                    self.log(f"Skipped {url}: the file is not a ZIP, RAR or "
                             f"TAR archive")
            except core.BadArchive as e:
                self.log(f"Skipped {url}: {e}")
            except core.PasswordRequired as e:
                self.log(f"Skipped {url}: {e}")
            except core.LinkError as e:
                self.log(f"Link problem for {url}: {e}")
            except rarstream.RarToolMissing as e:
                self.log(f"Skipped {url}: {e}")
            except rarstream.RarUnsupported as e:
                self.log(f"Skipped {url}: {e}")
            except Exception as e:
                self.log(f"Error on {url}: {e} — skipping")
        if not self.stop_flag.is_set():
            self.status("Done")
            self.log("All links complete.")

    def begin_archive(self, url, name, size):
        """Create/locate the destination folder and validate saved state."""
        folder = self.folder_for_url(url, name)
        self.log(f"Extracting to: {os.path.basename(folder)}  "
                 f"({name}, {size / 1e6:.1f} MB)")
        self.app.q.put(("current_folder", folder))

        sp = os.path.join(folder, STATE_FILE)
        state = load_json(sp)
        if state.get("zip_url") not in (None, url):
            self.log("State belonged to a different link — resetting.")
            state = {"zip_url": url}
            save_json(sp, state)
        if state.get("zip_size") and state["zip_size"] != size:
            self.log("Link now points to a DIFFERENT file (size mismatch) — skipping.")
            return None
        if not state.get("zip_size"):
            state["zip_size"] = size
            state["zip_url"] = url
            save_json(sp, state)
        return folder

    def process_zip(self, url):
        with core.RemoteArchive(url) as arc:
            folder = self.begin_archive(url, arc.name, arc.size)
            if folder:
                self.fetch_all(arc, folder)

    def process_rar(self, url):
        with rarstream.RemoteRar(url) as rar:
            folder = self.begin_archive(url, rar.name, rar.size)
            if folder:
                self.fetch_rar(rar, folder)

    def process_tar(self, url):
        with tarstream.RemoteTar(url) as tar:
            folder = self.begin_archive(url, tar.name, tar.size)
            if folder:
                self.fetch_tar(tar, folder)

    def fetch_tar(self, tar, folder):
        self.total_bytes = max(1, tar.size)
        self.done_bytes = 0
        kind = tarstream.COMPRESSION_NAMES.get(tar.compression, "plain")
        self.log(f"TAR: {tar.name} — {kind} archive, "
                 f"{tar.size / 1e6:.1f} MB on the server")
        self._current_label = f"TAR stream ({tar.name})"
        self.report(f"Streaming {tar.name}", True)
        try:
            tar.extract_all(folder, stop_event=self.stop_flag,
                            on_progress=self._on_chunk, log=self.log)
        except core.StopRequested:
            self.log("Stopped — finished files are kept; rerun the link to "
                     "continue.")
            return
        self.done_bytes = self.total_bytes
        self.report(f"Done: {tar.name}", True)

    def fetch_rar(self, rar, folder):
        count = sum(1 for e in rar.entries if not e.is_dir and not e.is_link)
        self.total_bytes = max(1, rar.size)
        self.done_bytes = 0
        kind = "solid" if rar.solid else "normal"
        self.log(f"RAR: {count} file(s), {kind} archive — streaming the "
                 f"archive into UnRAR (no local copy)")
        self._current_label = f"RAR stream ({rar.name})"
        self.report(f"Streaming {rar.name}", True)
        try:
            rar.extract_all(folder, stop_event=self.stop_flag,
                            on_progress=self._on_chunk, log=self.log)
        except core.StopRequested:
            self.log("Stopped — unfinished RAR files are re-extracted on the "
                     "next run (the archive is streamed again).")
            return
        self.done_bytes = self.total_bytes
        self.report(f"Done: {rar.name}", True)

    def fetch_all(self, arc, folder):
        entries = [e for e in arc.entries if not e.is_dir]
        total = len(entries)
        self.total_bytes = sum(max(0, e.size) for e in entries)
        self.done_bytes = 0
        if arc.stats.unsupported_methods:
            names = ", ".join(core.METHOD_NAMES.get(m, str(m))
                              for m in sorted(arc.stats.unsupported_methods))
            self.log(f"Note: this archive uses {names}; affected entries are skipped.")
        out_abs = os.path.abspath(folder)

        for n, entry in enumerate(entries, 1):
            if self.stop_flag.is_set():
                return
            label = entry.rel_path or entry.name
            if entry.rel_path is None:
                self.log(f"[{n}/{total}] skipped unsafe path: {entry.name}")
                continue
            dest = os.path.abspath(os.path.join(folder, *entry.rel_path.split("/")))
            if not dest.startswith(out_abs + os.sep):
                self.log(f"[{n}/{total}] skipped unsafe path: {entry.name}")
                continue
            if entry.is_symlink:
                self.log(f"[{n}/{total}] skipped symlink: {entry.name}")
                continue
            if os.path.exists(dest) and os.path.getsize(dest) == entry.size:
                self.done_bytes += entry.size
                self.report(f"[{n}/{total}] already done: {label}", True)
                continue

            self._current_label = f"[{n}/{total}] {label}"
            self.report(f"{self._current_label} ({entry.size / 1e6:.1f} MB)", True)
            try:
                core.extract_entry(arc, entry, dest,
                                   stop_event=self.stop_flag,
                                   on_progress=self._on_chunk,
                                   on_resume=self._on_resume,
                                   log=self.log)
            except core.StopRequested:
                return
            except core.UnsupportedFormat as e:
                self.log(f"skipped {label}: {e}")
            except Exception as e:
                self.log(f"skipped {label}: {e}")


# ------------------------------------------------------------------
# 5.  UI — PySide6 / Qt
# ------------------------------------------------------------------
# Palette built from French puce #4E1609, auburn #A52A2A,
# Hunyadi yellow #EBA32C and Police blue #374F6B.
THEMES = {
    "dark": dict(
        BG="#120706", CARD="#182333", CARD2="#20303f",
        CARD_HOVER="#293b4c", BORDER="#2b3b4d", TEXT="#f7eedd",
        MUTED="#b6c1cd", DIM="#7e8b99", ACCENT="#eba32c",
        ACCENT_H="#f6b74d", ACCENT_SOFT="#f8cd77", ON_ACCENT="#1d1206",
        BAD="#d3705f",
    ),
    "light": dict(
        BG="#f4ecdc", CARD="#fffaf0", CARD2="#efe4d1",
        CARD_HOVER="#e6d8c0", BORDER="#d9c9ad", TEXT="#42170d",
        MUTED="#41586f", DIM="#7d6a55", ACCENT="#a52a2a",
        ACCENT_H="#8f2323", ACCENT_SOFT="#c85959", ON_ACCENT="#ffffff",
        BAD="#a52a2a",
    ),
}
BG = CARD = CARD2 = CARD_HOVER = BORDER = ""
TEXT = MUTED = DIM = ""
ACCENT = ACCENT_H = ACCENT_SOFT = ON_ACCENT = BAD = ""


def set_theme(dark=True):
    globals().update(THEMES["dark" if dark else "light"])


set_theme(True)

FONT, MONO = "Segoe UI", "Consolas"


def mix(c1, c2, t):
    """Blend two #rrggbb colours — hover, breathing and sheen use this."""
    t = max(0.0, min(1.0, t))
    a = [int(c1[i:i + 2], 16) for i in (1, 3, 5)]
    b = [int(c2[i:i + 2], 16) for i in (1, 3, 5)]
    return "#%02x%02x%02x" % tuple(int(round(x + (y - x) * t))
                                   for x, y in zip(a, b))


def human(n):
    n = float(n)
    for u in ("B", "KB", "MB", "GB", "TB"):
        if n < 1024 or u == "TB":
            return f"{n:.0f} {u}" if u == "B" else f"{n:.2f} {u}"
        n /= 1024


def hms(s):
    s = int(s)
    return (f"{s // 3600}h {s % 3600 // 60:02d}m" if s >= 3600
            else f"{s // 60}m {s % 60:02d}s")


def qc(name):
    return QColor(globals()[name])


def rounded(rect, radius):
    path = QPainterPath()
    path.addRoundedRect(rect, radius, radius)
    return path


class Card(QFrame):
    """Rounded panel painted by hand; the progress card can breathe its border."""

    def __init__(self, parent=None, radius=14):
        super().__init__(parent)
        self.radius = radius
        self.glow = 0.0

    def paintEvent(self, _event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        rect = QRectF(self.rect()).adjusted(0.5, 0.5, -0.5, -0.5)
        path = rounded(rect, self.radius)
        p.fillPath(path, qc("CARD"))
        pen = QPen(qc("BORDER"))
        if self.glow > 0:
            pen = QPen(QColor(mix(BORDER, ACCENT, self.glow)))
        pen.setWidthF(1.0)
        p.strokePath(path, pen)


class ProgressBar(QWidget):
    """Rounded accent track: eases to every value, sheens while running and
    sweeps back and forth before the first byte arrives."""

    def __init__(self, parent=None, height=14):
        super().__init__(parent)
        self.h = height
        self.setFixedHeight(height)
        self.setMinimumWidth(80)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.target = self.shown = 0.0
        self._pulse = False
        self._run = False
        self._phase = 0.0
        self._sheen = 0.0

    def set(self, v):
        self.target = min(max(v, 0.0), 1.0)

    def pulse(self, on):
        on = bool(on)
        if on != self._pulse:
            self._pulse = on
            if not on:
                self._phase = 0.0
            self.update()

    def active(self, on):
        self._run = bool(on)

    def reset(self):
        self.target = self.shown = 0.0
        self._sheen = 0.0
        self.update()

    def step(self):
        """One animation frame; driven by the window's single timer."""
        if not self.isVisible():
            return
        moved = False
        if abs(self.target - self.shown) > 0.0004:
            self.shown += (self.target - self.shown) * 0.10
            if abs(self.target - self.shown) < 0.0008:
                self.shown = self.target
            moved = True
        if self._pulse:
            self._phase = (self._phase + 0.012) % 1.0
            moved = True
        elif self._run and self.shown > 0.002:
            self._sheen = (self._sheen + 0.007) % 1.0
            moved = True
        if moved:
            self.update()

    def paintEvent(self, _event):
        w = self.width()
        if w <= 2:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        h, r = self.h, self.h / 2.0
        track = rounded(QRectF(0, 0, w, h), r)
        p.fillPath(track, qc("CARD2"))
        if self._pulse:
            span = w * 0.24
            x = -span + (w + span) * self._phase
            a, b = max(x, 0.0), min(x + span, w)
            if b - a >= 1:
                p.save()
                p.setClipPath(track)
                p.fillRect(QRectF(a, 0, b - a, h), qc("ACCENT"))
                if b - a > h:
                    p.fillRect(QRectF(max(a, b - h * 1.4), 0,
                                      min(h * 1.4, b - a), h),
                               QColor(mix(ACCENT, ACCENT_SOFT, 0.80)))
                p.restore()
            return
        end = w * self.shown
        if end < 1:
            return
        if end <= h:
            p.setPen(Qt.NoPen)
            p.setBrush(qc("ACCENT"))
            p.drawEllipse(QRectF(0, 0, h, h))
            return
        p.fillPath(rounded(QRectF(0, 0, end, h), r), qc("ACCENT"))
        if end - 2 * r > h * 1.5:
            span = end - 2 * r
            sw = min(h * 2.2, span)
            a = r + (span - sw) * self._sheen
            p.save()
            p.setClipPath(rounded(QRectF(0, 0, end, h), r))
            p.fillRect(QRectF(a, 2, sw, h - 4),
                       QColor(mix(ACCENT, ACCENT_SOFT, 0.35)))
            p.restore()
        # bright leading edge keeps the motion readable at a glance
        p.setPen(Qt.NoPen)
        p.setBrush(QColor(mix(ACCENT, ACCENT_SOFT, 0.75)))
        p.drawEllipse(QRectF(end - h, 0, h, h))


class ActionButton(QWidget):
    """The primary control: label, fill, hover and idle breathing all move."""

    def __init__(self, command, parent=None, height=56):
        super().__init__(parent)
        self.h = height
        self.command = command
        self.setFixedHeight(height)
        self.setMinimumWidth(160)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.mode, self.label = "off", "Start"
        self.target = self.shown = 0.0
        self._hover = 0.0
        self._over = False
        self._breath = 0.0
        self._flash = 0.0
        self.setCursor(Qt.ArrowCursor)

    def set(self, mode, label=None, progress=None):
        label = self.label if label is None else label
        if progress is not None:
            self.target = min(max(progress, 0.0), 1.0)
        if (mode, label) == (self.mode, self.label):
            return
        self.mode, self.label = mode, label
        self.setCursor(Qt.PointingHandCursor
                       if mode in ("idle", "done") else Qt.ArrowCursor)
        self.update()

    def enterEvent(self, _event):
        self._over = True

    def leaveEvent(self, _event):
        self._over = False

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton and self.mode in ("idle", "done"):
            self._flash = 1.0
            self.update()
            self.command()
        super().mousePressEvent(event)

    def step(self):
        if not self.isVisible():
            return
        moved = False
        goal = 1.0 if (self._over and self.mode in ("idle", "done")) else 0.0
        if abs(goal - self._hover) > 0.02:
            self._hover += (goal - self._hover) * 0.18
            moved = True
        elif self._hover != goal:
            self._hover = goal
            moved = True
        if abs(self.target - self.shown) > 0.0004:
            self.shown += (self.target - self.shown) * 0.14
            if abs(self.target - self.shown) < 0.0008:
                self.shown = self.target
            moved = True
        if self._flash > 0:
            self._flash = 0.0 if self._flash < 0.06 else self._flash - 0.06
            moved = True
        if self.mode == "idle":
            self._breath = (self._breath + 0.03) % (math.pi * 2)
            moved = True
        if moved:
            self.update()

    def paintEvent(self, _event):
        w, h = self.width(), self.height()
        if w <= 2:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing, True)
        live = self.mode in ("idle", "done")
        if self.mode == "idle":
            base = mix(ACCENT, ACCENT_SOFT,
                       0.10 + 0.10 * math.sin(self._breath))
            fill = mix(base, ACCENT_H, self._hover)
        elif self.mode == "done":
            fill = mix(ACCENT, ACCENT_H, self._hover)
        else:
            fill = CARD2
        if self._flash > 0:
            fill = mix(fill, "#ffffff", 0.24 * self._flash)
        path = rounded(QRectF(1, 1, w - 2, h - 2), 12)
        p.fillPath(path, QColor(fill))
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(QColor(fill) if live else qc("BORDER"), 1.0))
        p.strokePath(path, p.pen())
        fw = w * self.shown
        if self.mode == "busy" and fw >= 26:
            p.fillPath(rounded(QRectF(1, 1, min(fw, w) - 2, h - 2), 12),
                       qc("ACCENT"))
        p.setPen(QColor(DIM if self.mode == "off" else ON_ACCENT))
        p.setFont(QFont(FONT, 11, QFont.Bold))
        p.drawText(QRectF(0, 0, w, h), Qt.AlignCenter, self.label)


class App(QWidget):
    def __init__(self):
        super().__init__()
        self.setObjectName("root")
        self.setWindowTitle("ZipResume")
        self.resize(940, 900)
        self.setMinimumSize(820, 760)
        self.q = queue.Queue()
        self.cfg = load_json(CFG)
        self.worker = None
        self.ema, self.lt, self.lb = 0.0, None, 0
        self._cache, self._pending, self._ui_t = {}, None, 0.0
        self._phase, self._phase_text, self._frac = "idle", "", 0.0
        self._pct_s = self._pct_t = 0.0
        self._glow, self._glow_step = 0.0, -1
        self.hint_color = BAD
        self.limit_bps = self._parse_limit(self.cfg.get("limit", "Unlimited"))
        self.dark = self.cfg.get("dark", True) is not False
        set_theme(self.dark)
        self._build()
        self._apply_theme()
        self._center()
        self.refresh_ready()
        # One shared 60 fps heartbeat drives every animation in the window.
        self._timer = QTimer(self)
        self._timer.timeout.connect(self._frame)
        self._timer.start(16)
        self._glow_timer = QTimer(self)
        self._glow_timer.timeout.connect(self._glow_tick)
        self._glow_timer.start(70)
        self._pump_timer = QTimer(self)
        self._pump_timer.timeout.connect(self.pump)
        self._pump_timer.start(250)
        # NOTE: auto-resume on startup removed — the app will NOT start
        # downloading by itself when opened. Clear any stale "active" flag.
        if self.cfg.get("job_active"):
            self.save_cfg(job_active=False)

    # -- construction ------------------------------------------------
    @staticmethod
    def _label(text, name):
        lab = QLabel(text)
        lab.setObjectName(name)
        return lab

    @staticmethod
    def _line():
        sep = QFrame()
        sep.setObjectName("line")
        sep.setFixedHeight(1)
        return sep

    def _tile(self, layout, title):
        frame = QFrame()
        frame.setObjectName("tile")
        col = QVBoxLayout(frame)
        col.setContentsMargins(12, 8, 12, 8)
        col.setSpacing(2)
        col.addWidget(self._label(title, "tileTitle"))
        value = self._label("—", "tileValue")
        col.addWidget(value)
        layout.addWidget(frame, 1)
        return value

    def _build(self):
        root = QVBoxLayout(self)
        root.setContentsMargins(20, 20, 20, 12)
        root.setSpacing(0)

        # -- header ------------------------------------------------------
        header = QHBoxLayout()
        header.setContentsMargins(0, 0, 0, 16)
        brand = QVBoxLayout()
        brand.setSpacing(2)
        brand.addWidget(self._label("ZipResume", "title"))
        brand.addWidget(self._label(
            "Stream, decompress and resume — no archive copy on disk",
            "subtitle"))
        header.addLayout(brand)
        header.addStretch(1)
        self.theme_btn = QPushButton("Switch to light")
        self.theme_btn.setObjectName("ghost")
        self.theme_btn.setFixedSize(134, 32)
        self.theme_btn.setCursor(Qt.PointingHandCursor)
        self.theme_btn.clicked.connect(self.toggle_theme)
        header.addWidget(self.theme_btn, 0, Qt.AlignTop)
        root.addLayout(header)

        # -- links card --------------------------------------------------
        c1 = Card()
        v1 = QVBoxLayout(c1)
        v1.setContentsMargins(16, 16, 16, 16)
        v1.setSpacing(8)
        row = QHBoxLayout()
        row.addWidget(self._label("Archive links", "section"))
        row.addStretch(1)
        row.addWidget(self._label("One per line or comma-separated", "hint"))
        v1.addLayout(row)

        links = QHBoxLayout()
        links.setSpacing(8)
        self.url_text = QTextEdit()
        self.url_text.setObjectName("urls")
        self.url_text.setFixedHeight(84)
        self.url_text.setAcceptRichText(False)
        self.url_text.textChanged.connect(self.on_url_edit)
        links.addWidget(self.url_text, 1)
        paste = QPushButton("Paste")
        paste.setObjectName("ghost")
        paste.setFixedSize(96, 34)
        paste.setCursor(Qt.PointingHandCursor)
        paste.clicked.connect(self.use_clip)
        links.addWidget(paste, 0, Qt.AlignTop)
        v1.addLayout(links)
        v1.addWidget(self._label(
            "ZIP · RAR · TAR · TAR.GZ · TAR.BZ2 · TAR.XZ · "
            "TAR.ZST · GZ · BZ2 · XZ · ZST", "hint"))
        v1.addSpacing(6)
        v1.addWidget(self._line())
        v1.addSpacing(6)

        row2 = QHBoxLayout()
        row2.addWidget(self._label("Save to", "section"))
        row2.addStretch(1)
        row2.addWidget(self._label("Each archive gets its own subfolder",
                                    "hint"))
        v1.addLayout(row2)

        outrow = QHBoxLayout()
        outrow.setSpacing(8)
        self.out_edit = QLineEdit(self.cfg.get("out", ""))
        self.out_edit.setObjectName("entry")
        self.out_edit.setFixedHeight(38)
        self.out_edit.textChanged.connect(self.refresh_ready)
        outrow.addWidget(self.out_edit, 1)
        browse = QPushButton("Browse")
        browse.setObjectName("ghost")
        browse.setFixedSize(96, 38)
        browse.setCursor(Qt.PointingHandCursor)
        browse.clicked.connect(self.browse)
        outrow.addWidget(browse)
        v1.addLayout(outrow)

        namerow = QHBoxLayout()
        namerow.setSpacing(12)
        namerow.addWidget(self._label("Folder name", "hint"))
        self.name_edit = QLineEdit(self.cfg.get("folder_name", ""))
        self.name_edit.setObjectName("entry")
        self.name_edit.setFixedHeight(34)
        self.name_edit.setPlaceholderText("Optional — use the archive name")
        self.name_edit.textChanged.connect(lambda *_: self.save_cfg())
        namerow.addWidget(self.name_edit, 1)
        v1.addLayout(namerow)

        self.hint = self._label(" ", "hint")
        v1.addWidget(self.hint)
        root.addWidget(c1)
        root.addSpacing(12)

        # -- progress card -----------------------------------------------
        c2 = Card()
        self.prog_card = c2
        v2 = QVBoxLayout(c2)
        v2.setContentsMargins(16, 16, 16, 16)
        v2.setSpacing(10)
        head = QHBoxLayout()
        self.pct = self._label("0.0%", "display")
        self.pct.setFixedWidth(190)
        head.addWidget(self.pct, 0, Qt.AlignLeft | Qt.AlignBottom)
        info = QVBoxLayout()
        info.setSpacing(4)
        self.file_lbl = self._label("Paste a link to begin", "meta")
        self.file_lbl.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        self.cur_folder = self._label("Folder —", "hint")
        self.cur_folder.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        info.addWidget(self.file_lbl)
        info.addWidget(self.cur_folder)
        head.addLayout(info, 1)
        v2.addLayout(head)

        self.bar = ProgressBar(height=14)
        v2.addWidget(self.bar)

        tiles = QHBoxLayout()
        tiles.setSpacing(8)
        self.t_done = self._tile(tiles, "TRANSFERRED")
        self.t_speed = self._tile(tiles, "SPEED")
        self.t_eta = self._tile(tiles, "TIME LEFT")
        v2.addLayout(tiles)
        root.addWidget(c2)
        root.addSpacing(16)

        # -- actions -----------------------------------------------------
        actions = QHBoxLayout()
        actions.setSpacing(10)
        self.start_btn = ActionButton(self.start)
        actions.addWidget(self.start_btn, 1)
        self.stop_btn = QPushButton("Stop")
        self.stop_btn.setObjectName("ghost")
        self.stop_btn.setFixedSize(112, 56)
        self.stop_btn.setCursor(Qt.PointingHandCursor)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop)
        actions.addWidget(self.stop_btn)
        root.addLayout(actions)
        root.addSpacing(16)

        root.addWidget(self._label("ACTIVITY", "tileTitle"))
        root.addSpacing(6)
        self.logbox = QPlainTextEdit()
        self.logbox.setObjectName("log")
        self.logbox.setReadOnly(True)
        self.logbox.setMaximumBlockCount(400)
        root.addWidget(self.logbox, 1)
        root.addSpacing(8)
        foot = self._label("Only download files you have the right to download.",
                           "hint")
        foot.setAlignment(Qt.AlignCenter)
        root.addWidget(foot)

        saved = self.cfg.get("urls", "")
        if saved:
            self.url_text.blockSignals(True)
            self.url_text.setPlainText(saved)
            self.url_text.blockSignals(False)

    def _qss(self):
        return f"""
QWidget#root {{ background: {BG}; }}
QLabel {{ background: transparent; font-family: "{FONT}"; font-size: 12px; }}
QLabel#title {{ font-size: 22px; font-weight: 700; color: {TEXT}; }}
QLabel#subtitle {{ font-size: 11px; color: {DIM}; }}
QLabel#section {{ font-size: 12px; font-weight: 600; color: {TEXT}; }}
QLabel#hint {{ font-size: 10px; color: {DIM}; }}
QLabel#meta {{ font-size: 11px; color: {MUTED}; }}
QLabel#display {{ font-family: "{MONO}"; font-size: 32px; font-weight: 700; }}
QLabel#tileTitle {{ font-size: 9px; font-weight: 700; color: {DIM}; }}
QLabel#tileValue {{ font-family: "{MONO}"; font-size: 12px; font-weight: 700;
                    color: {TEXT}; }}
QFrame#tile {{ background: {CARD2}; border-radius: 8px; }}
QFrame#line {{ background: {BORDER}; border: none; }}
QPushButton#ghost {{ background: {CARD2}; color: {MUTED}; border: 1px solid
                    {BORDER}; border-radius: 8px; font-size: 11px;
                    font-weight: 600; }}
QPushButton#ghost:hover {{ background: {CARD_HOVER}; color: {TEXT}; }}
QPushButton#ghost:pressed {{ background: {BORDER}; }}
QPushButton#ghost:disabled {{ color: {DIM}; background: {CARD2}; }}
QTextEdit#urls, QLineEdit#entry {{ background: {CARD2}; color: {TEXT};
    border: none; border-radius: 8px; padding: 8px 10px;
    font-family: "{MONO}"; font-size: 11px;
    selection-background-color: {ACCENT}; selection-color: {ON_ACCENT}; }}
QLineEdit#entry {{ font-family: "{FONT}"; font-size: 12px; padding: 6px 10px; }}
QTextEdit#urls:focus, QLineEdit#entry:focus {{ border: 1px solid {ACCENT}; }}
QPlainTextEdit#log {{ background: {CARD}; color: {MUTED}; border: 1px solid
    {BORDER}; border-radius: 12px; padding: 8px; font-family: "{MONO}";
    font-size: 11px; selection-background-color: {ACCENT};
    selection-color: {ON_ACCENT}; }}
QScrollBar:vertical {{ background: transparent; width: 10px; margin: 4px; }}
QScrollBar::handle:vertical {{ background: {BORDER}; border-radius: 4px;
    min-height: 24px; }}
QScrollBar::handle:vertical:hover {{ background: {DIM}; }}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{ height: 0; }}
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    background: transparent; }}
"""

    def _apply_theme(self):
        self.setStyleSheet(self._qss())
        self.theme_btn.setText("Switch to light" if self.dark
                               else "Switch to dark")
        self._cache.pop("pctcol", None)
        self._hint_color()
        self.refresh_ready()
        self.bar.update()
        self.start_btn.update()
        self.prog_card.update()

    def _center(self):
        # Never let the window shrink below what the layout actually needs:
        # doing so used to squeeze the link card and clip the footer.
        need = self.layout().minimumSize()
        self.setMinimumSize(max(820, need.width()),
                            max(760, need.height() + 14))
        scr = QApplication.primaryScreen().availableGeometry()
        w = min(self.width(), scr.width() - 80)
        h = min(self.height(), scr.height() - 80)
        self.resize(w, h)
        self.move(scr.x() + (scr.width() - w) // 2,
                  scr.y() + max(0, (scr.height() - h) // 2 - 24))

    @staticmethod
    def _parse_limit(v):
        try:
            return float(v.split()[0]) * 1024 * 1024
        except Exception:
            return 0

    # -- status ------------------------------------------------------
    def _hint_color(self):
        # Inline style so the error/notice colour beats the window stylesheet
        # (Qt shows low-contrast black hints otherwise).
        self.hint.setStyleSheet(
            f"color: {self.hint_color}; font-size: 10px;")

    def set_status(self, mode, text=""):
        """The bottom button is the only status surface: mode plus wording."""
        self._phase, self._phase_text = mode, text
        self.refresh_ready()

    def show_hint(self, text=" ", color=BAD):
        if self._cache.get("hint") != (text, color):
            self._cache["hint"] = (text, color)
            self.hint.setText(text or " ")
            self.hint_color = color
            self._hint_color()

    def toggle_theme(self):
        self.save_cfg()
        self.dark = not self.dark
        set_theme(self.dark)
        self._apply_theme()
        self.save_cfg()
        self.add_log(f"{'Dark' if self.dark else 'Light'} theme on.")

    # -- animation ---------------------------------------------------
    def set_pct(self, v, snap=False):
        v = min(max(v, 0.0), 1.0)
        self._pct_t = v
        if snap:
            self._pct_s = v
            self.pct.setText(f"{v * 100:.1f}%")

    def _frame(self):
        """One frame for the whole window, driven by a single Qt timer."""
        self.bar.step()
        self.start_btn.step()
        if abs(self._pct_t - self._pct_s) > 0.0006:
            self._pct_s += (self._pct_t - self._pct_s) * 0.14
            if abs(self._pct_t - self._pct_s) < 0.0008:
                self._pct_s = self._pct_t
            self.pct.setText(f"{self._pct_s * 100:.1f}%")

    def _glow_tick(self):
        """The progress card breathes while a job runs, then settles."""
        running = self.worker is not None and self.worker.is_alive()
        if running and self.isVisible():
            self._glow += 0.05
            step = int((0.5 + 0.5 * math.sin(self._glow)) * 5)
            if step != self._glow_step:
                self._glow_step = step
                self.prog_card.glow = 0.08 + 0.07 * step
                self.prog_card.update()
        elif self._glow_step != -1:
            self._glow_step = -1
            self.prog_card.glow = 0.0
            self.prog_card.update()

    # -- actions -----------------------------------------------------
    def on_url_edit(self, *_):
        self.save_cfg()
        self.refresh_ready()

    def refresh_ready(self):
        """One clear action: the button itself says what will happen next."""
        running = self.worker is not None and self.worker.is_alive()
        ready = bool(self.parse_urls()) and bool(self.out_edit.text().strip())
        self.stop_btn.setEnabled(running)
        col = mix(TEXT, ACCENT, 0.5) if running else TEXT
        if self._cache.get("pctcol") != col:
            self._cache["pctcol"] = col
            pal = self.pct.palette()
            pal.setColor(QPalette.WindowText, QColor(col))
            self.pct.setPalette(pal)
        if running:
            text = ("Waiting for a link" if self._phase == "waiting"
                    else self._phase_text or "Downloading")
            label = f"{text}  ·  {self._frac * 100:.0f}%"
            self.start_btn.set("busy", label, progress=self._frac)
        elif self._phase == "done":
            self.start_btn.set("done", "Complete — start again")
        elif self._phase == "waiting":
            self.start_btn.set("off", "Waiting for a link")
        elif ready:
            self.start_btn.set("idle", "Start / Resume")
        else:
            self.start_btn.set("off", "Start / Resume")

    def _txt(self, w, text):
        if self._cache.get(id(w)) != text:
            self._cache[id(w)] = text
            w.setText(text)

    def save_cfg(self, **extra):
        self.cfg.update(out=self.out_edit.text(),
                        urls=self.url_text.toPlainText().strip(),
                        folder_name=self.name_edit.text().strip(),
                        dark=self.dark,
                        limit=self.cfg.get("limit", "Unlimited"), **extra)
        try:
            save_json(CFG, self.cfg)
        except Exception:
            pass

    def browse(self):
        d = QFileDialog.getExistingDirectory(self, "Choose a folder to save to")
        if d:
            self.out_edit.setText(d)
            self.save_cfg()

    def read_clip(self):
        return QApplication.clipboard().text().strip()

    def use_clip(self):
        c = self.read_clip()
        if URL_RE.match(c):
            cur = self.url_text.toPlainText().strip()
            if cur:
                self.url_text.moveCursor(QTextCursor.End)
                self.url_text.insertPlainText("\n" + c)
            else:
                self.url_text.setPlainText(c)
            self.save_cfg()
            self.add_log("Link pasted from clipboard.")
        else:
            self.show_hint("The clipboard doesn't contain an http(s) link.")

    def parse_urls(self):
        text = self.url_text.toPlainText().strip()
        if not text:
            return []
        seen, result = set(), []
        for p in re.split(r"[,\n\r]+", text):
            p = p.strip()
            if p and URL_RE.match(p) and p not in seen:
                seen.add(p)
                result.append(p)
        return result

    def start(self):
        if self.worker and self.worker.is_alive():
            return
        urls = self.parse_urls()
        if not urls:
            self.show_hint("Paste at least one archive link first.")
            return
        if not self.out_edit.text().strip():
            self.show_hint("Choose a folder to save to.")
            return
        self.show_hint()
        os.makedirs(self.out_edit.text(), exist_ok=True)
        self.save_cfg(job_active=True)
        self.ema, self.lt, self._frac = 0.0, None, 0.0
        self.bar.reset()
        self.bar.pulse(True)
        self.bar.active(True)
        self.set_pct(0.0, snap=True)
        self.worker = Worker(self, self.out_edit.text(), urls,
                             self.name_edit.text())
        self.worker.start()
        self.set_status("busy", "Connecting")

    def stop(self):
        if self.worker:
            self.worker.stop_flag.set()
        self._pending = None
        self.save_cfg(job_active=False)
        self.bar.pulse(False)
        self.bar.active(False)
        self.set_status("idle")

    def closeEvent(self, event):
        self._timer.stop()
        if self.worker:
            self.worker.stop_flag.set()
            self.worker.join(timeout=3)
        self.save_cfg()
        super().closeEvent(event)

    def add_log(self, m):
        line = time.strftime("%H:%M:%S  ") + m
        self.logbox.appendPlainText(line)
        self.logbox.verticalScrollBar().setValue(
            self.logbox.verticalScrollBar().maximum())

    def handle_progress(self, done, total, name):
        now = time.time()
        quiet = "skipping" in name or name.startswith("Verifying")
        if quiet or self.lt is None:
            self.lt, self.lb = now, done
        elif now - self.lt >= 1.0:
            inst = (done - self.lb) / (now - self.lt)
            self.ema = inst if self.ema == 0 else 0.7 * self.ema + 0.3 * inst
            self.lt, self.lb = now, done
        frac = done / total if total else 0
        self.bar.set(frac)
        self.set_pct(frac)
        self._txt(self.file_lbl, name)
        self._txt(self.t_done, f"{human(done)} / {human(total)}")
        self._txt(self.t_speed, f"{human(self.ema)}/s" if self.ema else "-")
        self._txt(self.t_eta, hms((total - done) / self.ema)
                  if self.ema > 1e5 else "-")
        self._frac = frac
        self._phase_text = ("Verifying" if name.startswith("Verifying")
                            else "Checking files" if quiet else "Downloading")
        self.bar.pulse(False)
        self.set_status("busy")

    def pump(self):
        last = None
        try:
            while True:
                kind, v = self.q.get_nowait()
                if kind == "log":
                    self.add_log(v)
                elif kind == "status":
                    if v.startswith("Waiting"):
                        self.set_status("waiting")
                        self._txt(self.file_lbl, "Paste a link and click Start")
                    elif v == "Done":
                        last, self._pending = None, None
                        self._frac = 1.0
                        self.bar.pulse(False)
                        self.bar.active(False)
                        self.bar.set(1.0)
                        self.set_pct(1.0)
                        self.set_status("done")
                    else:
                        self.set_status("busy", v)
                elif kind == "current_folder":
                    folder_name = os.path.basename(v)
                    self._txt(self.cur_folder, f"Folder: {folder_name}")
                elif kind == "progress":
                    last = v
                elif kind == "finished":
                    last, self._pending = None, None
                    self.bar.active(False)
                    self.refresh_ready()
        except queue.Empty:
            pass
        if last:
            self._pending = last
        if self._pending and time.time() - self._ui_t >= 0.12:
            self.handle_progress(*self._pending)
            self._pending, self._ui_t = None, time.time()


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("ZipResume")
    app.setFont(QFont(FONT, 9))
    win = App()
    win.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
