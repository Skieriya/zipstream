"""Baseline test: drive the app's Worker against the archive matrix."""
import contextlib
import os
import queue
import sys
import tempfile
import time
import zipfile
import zlib

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from range_server import Server
import zip_resume_app as appmod


class DummyApp:
    def __init__(self):
        self.q = queue.Queue()


def expected_map(zip_path):
    out = {}
    with zipfile.ZipFile(zip_path) as z:
        for i in z.infolist():
            if not i.is_dir():
                out[i.filename] = (i.file_size, z.read(i) if not (i.flag_bits & 0x1) else None)
    return out


def run_one(url, label):
    out = tempfile.mkdtemp(prefix="zr_")
    app = DummyApp()
    w = appmod.Worker(app, out, [url])
    w.start()
    w.join(120)
    logs = []
    while not app.q.empty():
        kind, v = app.q.get()
        if kind == "log":
            logs.append(v)
    return out, logs


def check(name, zip_path, server):
    out, logs = run_one(server.url(name), name)
    total = 0
    bad = []
    for root, _, files in os.walk(out):
        for f in files:
            p = os.path.join(root, f)
            total += 1
            if f.endswith((".part", ".ck")) or f.startswith(".zip"):
                bad.append(f"leftover:{f}")
    print(f"\n=== {name}: {total} extracted, logs:")
    for m in logs:
        print("   ", m)
    if bad:
        print("   PROBLEMS:", bad)


def main():
    here = os.path.dirname(os.path.abspath(__file__))
    arch = os.path.join(here, "archives")
    names = sorted(n for n in os.listdir(arch) if n.endswith(".zip"))
    out = open(os.path.join(here, "baseline_report.txt"), "w", encoding="utf-8")
    with Server(arch) as s, contextlib.redirect_stdout(out):
        for n in names:
            print(f"\n===== {n} =====")
            try:
                check(n, os.path.join(arch, n), s)
            except Exception as e:
                print("   EXCEPTION:", type(e).__name__, e)
    out.close()


if __name__ == "__main__":
    main()
