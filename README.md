# ZipResume

**Stream a remote archive, extract it on the fly, and never keep a copy of the archive on disk.**

You paste a direct download link, pick a folder, and ZipResume pulls the files out of the archive as it downloads them — reading only the bytes it actually needs. If the transfer stops or you close the app, run the same link again and it picks up where it left off.

---

## 1. Download and run (the short version)

1. Open the [**Releases**](https://github.com/Skieriya/zipstream/releases) page and download `ZipResume.exe`.
2. Put it anywhere you like — Desktop, a USB stick, a folder. There is nothing to install.
3. Double-click it.

That's it. No Python, no setup wizard, no `_internal` folder. One file, ~58 MB.

> Windows SmartScreen may show "Windows protected your PC" the first time because the exe is not code-signed. Click **More info → Run anyway**. Some antivirus tools also flag unsigned PyInstaller exes; that is a false positive.

---

## 2. What it does

- **Streams instead of downloading.** It asks the server for specific byte ranges (`Range: bytes=…`) rather than the whole file, so the archive itself is never written to disk. Only the extracted files land on your drive.
- **Extracts while it reads.** ZIP entries are decoded on the fly; TAR streams are decompressed as they arrive; RAR is piped through WinRAR's UnRAR.
- **Resumes.** Stop halfway, close the app, lose Wi-Fi — start the same link again and finished files are skipped and partial files are continued.
- **Multiple links at once.** Queue as many archives as you want; each one gets its own folder.

---

## 3. Quick start

1. Paste a direct archive link into **Archive links** (one per line, or comma-separated). The **Paste** button grabs your clipboard.
2. Click **Browse** next to **Save to** and choose where the extracted folders should go.
3. (Optional) Type a **Folder name** if you don't want the archive's own name used.
4. Press **Start / Resume**.
5. Watch the percentage, transfer speed, time left, and the **Activity** log. Press **Stop** any time — nothing gets corrupted.

The app will never start downloading on its own when it opens; it only runs when you press the button.

---

## 4. Supported formats

| Format | Notes |
|---|---|
| **ZIP** | stored, deflate, deflate64, bzip2, LZMA, XZ, Zstandard, PPMd, ZIP64, stream-descriptor archives, SFX with a stub |
| **TAR** | plain `.tar` is indexed with Range reads only (no full download) |
| **TAR.GZ / TGZ** | compressed TAR is streamed sequentially and decompressed as it arrives |
| **TAR.BZ2 / TAR.XZ / TAR.ZST** | same as above |
| **Single compressed files** | `.gz`, `.bz2`, `.xz`, `.zst` |
| **RAR / RAR5** | headers read over Range; extraction piped to `UnRAR.exe` (needs WinRAR installed) |
| **7z** | ❌ not supported |

Format is detected from the first bytes of the file, not the extension, so a mislabelled link still works.

---

## 5. The window, control by control

- **Archive links** — the text box for one or more direct `http(s)://` URLs. Lines and comma-separated lists both work.
- **Paste** — replaces the box contents with whatever is on your clipboard.
- **Save to** — the root folder. Each archive is extracted into its own subfolder there, named after the archive (or after the **Folder name** field if you fill it in).
- **Folder name** — optional override applied to every archive in the current run. Illegal filename characters are replaced automatically. A name you type wins over the archive name, but an existing folder for that link keeps the name it already had, so a rerun resumes instead of duplicating.
- **Start / Resume** — starts the job. The button's own fill bar is the progress indicator; it breathes while working and reads "Start / Resume" when idle.
- **Stop** — requests a clean stop. Finished files are kept, the current file keeps its `.part` so the next run continues it.
- **Switch to light / dark** — theme toggle, remembered between launches.
- **ACTIVITY** — a log of every archive, entry, skip and error (last 400 lines).

Settings (last save folder, folder name, links, theme) are stored in `%APPDATA%\ZipResume\config.json`.

---

## 6. How it actually works (the details)

### The core idea: HTTP Range requests
A normal download is `GET /file.zip` and the whole thing lands on disk. ZipResume instead probes the file with `Range: bytes=0-0` to learn its size and whether the server supports ranges, then reads only the slices it needs:

- the ZIP **central directory** at the end of the file (a few KB),
- then, per entry, only that entry's compressed bytes.

A ZIP is therefore never copied anywhere — the archive is used as a random-access data source sitting on the remote server.

### ZIP
`zipstream_core.py` parses the end-of-central-directory record and the central directory, builds a table of entries (`name → offset, size, method`), and exposes the file as a seekable object. Each entry is decoded with a streaming decompressor (`zlib`, `bz2`, `lzma`, `zstandard`, `pyppmd`, `inflate64` for deflate64) and written straight to its destination.

### TAR
A **plain** `.tar` is random-access: every 512-byte header is fetched with a Range request, so extraction also never reads the whole archive.
A **compressed** TAR (`gz`, `bz2`, `xz`, `zst`) cannot be seeked — the decompressor is sequential. Those are streamed from byte 0, decompressed as they arrive, and the TAR headers are parsed out of the stream.

### RAR
`rarfile` reads the RAR header chain through the same Range-backed file object. Extraction then makes one sequential pass of the archive and pipes those bytes into `UnRAR.exe` (`-inul -p- -y`, output directed at the target folder). The RAR is never saved, and the pass is restartable because RAR entries are read in order.

### Resume mechanics
Everything needed to resume lives next to the extracted files:

| File | Where | Purpose |
|---|---|---|
| `<name>.part` | next to the file being written | the in-flight partial file; renamed to its real name when complete |
| `.zipstream_state.json` | inside each destination folder | per-folder record of the job (archive, entries) |
| `.zipresume_index.json` | in the save root | cached central-directory listings, so a rerun doesn't rescan the archive |
| `%APPDATA%\ZipResume\config.json` | user profile | UI settings |

On a rerun, any destination file whose size already matches the entry's expected size is skipped instantly. A `.part` file is resumed from its existing length. Those dot-files are hidden bookkeeping — delete them if you want a job to start completely fresh.

### Safety and skipping
- Paths that would escape the destination folder (`../`, absolute paths) are refused — classic zip-slip protection.
- Symlink entries are skipped, and so are entries whose compression method isn't supported; both are logged rather than aborting the job.
- Only one archive is processed at a time, entry by entry; an optional download rate limit can be set via the `limit` key in the config file (the UI has no control for it).

---

## 7. Build it yourself

```bash
python -m pip install -r requirements.txt
python zip_resume_app.py                       # run from source

python -m PyInstaller --noconfirm ZipResume.spec   # build dist/ZipResume.exe
```

`ZipResume.spec` is configured for a **single-file** windowed build: no console, no installer, no side-by-side folder — just `dist/ZipResume.exe`. Python 3.13 and PySide6 6.x are what it was developed and tested against.

To run from source you'll also need the runtime pieces: PySide6 (GUI), `requests`, `inflate64`, `zstandard`, `pyppmd`, `chardet`, `rarfile` — all listed in `requirements.txt`. RAR extraction additionally needs WinRAR/UnRAR installed on the machine.

---

## 8. Project layout

| File | What it is |
|---|---|
| `zip_resume_app.py` | PySide6 GUI, worker thread, job/resume orchestration, format sniffing |
| `zipstream_core.py` | ZIP reader/extractor, `HttpRangeFile` (the Range-backed seekable file), errors |
| `tarstream_core.py` | TAR / TAR.GZ / TAR.BZ2 / TAR.XZ / TAR.ZST and single-stream compressed files |
| `rarstream_core.py` | RAR header reading via Range + streaming extraction through UnRAR |
| `tests/` | test suites, a local Range-capable HTTP server, archive fixture generator |
| `ZipResume.spec` | PyInstaller single-file build recipe |

The three `*_core.py` modules have no GUI imports and can be used headlessly.

---

## 9. Tests

No pytest needed — each file runs on its own:

```bash
python tests/test_core.py      # ZIP / Range engine
python tests/test_tar.py       # TAR family
python tests/test_rar.py       # RAR (skips cleanly if WinRAR is absent)
python tests/test_baseline.py  # end-to-end baseline
```

`tests/range_server.py` serves `tests/archives/` as a local HTTP server with Range support, and `tests/make_archives.py` regenerates those fixture archives (deflate, deflate64, bzip2, lzma, ppmd, zstd, zip64, encrypted, SFX-prefixed, …) using Python's `zipfile` plus WinRAR where needed.

---

## 10. Known limits and troubleshooting

- **`server does not support byte ranges`** — the link isn't a direct file, or the host refuses `Range`. Download pages, Google Drive/Dropbox preview pages and similar will not work; you need the direct file URL.
- **`HTTP 403` / `410`** — the link has expired or is IP/session-locked. Grab a fresh one.
- **`UnRAR was not found`** — install WinRAR (or `unrar`) and make sure `UnRAR.exe` is on `PATH` or in the standard Program Files location.
- **Encrypted archives** — not supported; there is no password prompt by design.
- **7z / ISO / other formats** — not supported.
- **First launch feels slow** — a one-file exe unpacks its own runtime to a temp folder at startup (a second or two). Later launches on the same boot are faster.
- **Speed** — extraction is sequential per archive and limited by the server's range-serving speed; there is no parallel-entry downloading.

---

Only download files you have the right to download.
