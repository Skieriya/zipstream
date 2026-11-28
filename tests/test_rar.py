"""RAR streaming tests: remote listing, piped extraction, resume, app worker.

Skipped when WinRAR (Rar.exe to build fixtures, UnRAR.exe to extract) is not
installed.
"""
import os
import queue
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from range_server import Server
import rarstream_core as rarstream

RAR = rarstream.find_unrar()
RAR = os.path.join(os.path.dirname(RAR), "Rar.exe") if RAR else None


def find_rar_builder():
    for base in (os.environ.get("ProgramFiles"),
                 os.environ.get("ProgramW6432"),
                 os.environ.get("ProgramFiles(x86)")):
        if not base:
            continue
        path = os.path.join(base, "WinRAR", "Rar.exe")
        if os.path.isfile(path):
            return path
    return shutil.which("rar")


def build_fixture(root, archive, solid=False):
    src = os.path.join(root, "src")
    os.makedirs(os.path.join(src, "x", "y"), exist_ok=True)
    files = {
        "x/y/one.bin": os.urandom(200_000) + b"A" * 400_000,
        "x/two.txt": b"solid rar line\n" * 50_000,
        "three.dat": os.urandom(300_000),
        "empty.txt": b"",
    }
    for rel, data in files.items():
        path = os.path.join(src, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    args = [RAR, "a", "-m5", "-idq"]
    if solid:
        args.append("-s")
    subprocess_run = __import__("subprocess").run
    subprocess_run(args + [archive, *files.keys()], cwd=src, check=True)
    return files


def read_tree(root):
    out = {}
    for base, _, names in os.walk(root):
        for name in names:
            path = os.path.join(base, name)
            rel = os.path.relpath(path, root).replace("\\", "/")
            with open(path, "rb") as f:
                out[rel] = f.read()
    return out


def check(name, ok, detail=""):
    print(("PASS  " if ok else "FAIL  ") + name + (f"  ({detail})" if detail else ""))
    return ok


def main():
    if not RAR or not rarstream.find_unrar():
        print("SKIP  RAR tests: WinRAR (Rar.exe/UnRAR.exe) is not installed")
        return 0

    import zip_resume_app as app

    passed = 0
    total = 0
    for solid in (False, True):
        root = tempfile.mkdtemp(prefix="zrar_")
        try:
            archive = os.path.join(root, "solid.rar" if solid else "plain.rar")
            files = build_fixture(root, archive, solid=solid)
            with Server(root) as srv:
                url = srv.url(os.path.basename(archive))
                total += 1
                try:
                    with rarstream.RemoteRar(url) as rar:
                        names = {e.rel_path for e in rar.entries if not e.is_dir}
                        ok = names == set(files)
                        dest = os.path.join(root, "out")
                        rar.extract_all(dest, log=lambda m: None)
                        got = read_tree(dest)
                        ok = ok and got == files
                        # no archive copy in the destination, no extra bytes
                        ok = ok and not any(n.lower().endswith(".rar")
                                            for n in got)
                    passed += check(f"rarstream extract {'solid' if solid else 'plain'}",
                                    ok)
                except Exception as e:
                    check(f"rarstream extract {solid}", False, repr(e))

                # resume: truncated file gets replaced, complete files kept
                total += 1
                try:
                    dest = os.path.join(root, "out_resume")
                    os.makedirs(dest)
                    rel = "x/two.txt"
                    victim = os.path.join(dest, *rel.split("/"))
                    os.makedirs(os.path.dirname(victim), exist_ok=True)
                    with open(victim, "wb") as f:
                        f.write(b"truncated")
                    with rarstream.RemoteRar(url) as rar:
                        rar.extract_all(dest, log=lambda m: None)
                    passed += check(f"rarstream resume {'solid' if solid else 'plain'}",
                                    read_tree(dest) == files)
                except Exception as e:
                    check(f"rarstream resume {solid}", False, repr(e))

                # app worker end-to-end
                total += 1
                try:
                    out_root = os.path.join(root, "app_out")

                    class Stub:
                        def __init__(self):
                            self.q = queue.Queue()

                    stub = Stub()
                    w = app.Worker(stub, out_root, [url])
                    w.start()
                    w.join(120)
                    logs = []
                    while not stub.q.empty():
                        kind, value = stub.q.get()
                        if kind == "log":
                            logs.append(value)
                    folders = [d for d in os.listdir(out_root)
                               if os.path.isdir(os.path.join(out_root, d))]
                    got = read_tree(os.path.join(out_root, folders[0])) if folders else {}
                    got.pop(".zipstream_state.json", None)
                    passed += check(f"app worker {'solid' if solid else 'plain'} rar",
                                    got == files and any("RAR" in m for m in logs),
                                    "; ".join(logs[-2:]))
                except Exception as e:
                    check(f"app worker {solid} rar", False, repr(e))
        finally:
            shutil.rmtree(root, ignore_errors=True)

    print(f"\npassed {passed}/{total}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
