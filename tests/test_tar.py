"""TAR streaming tests: plain .tar, .tar.gz/.bz2/.xz/.zst and single files."""
import gzip
import io
import os
import queue
import shutil
import sys
import tarfile
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from range_server import Server
import tarstream_core as tarstream

try:
    import zstandard
except Exception:
    zstandard = None

FILES = {
    "x/y/one.bin": os.urandom(180_000),
    "x/two.txt": b"tar streaming line\n" * 20_000,
    "three.dat": os.urandom(250_000),
    "empty.txt": b"",
}


def write_src(root):
    src = os.path.join(root, "src")
    for rel, data in FILES.items():
        path = os.path.join(src, *rel.split("/"))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
    return src


def build_tar(root, src, suffix):
    path = os.path.join(root, "bundle.tar" + suffix)
    if suffix == ".zst":
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w") as tf:
            for rel in FILES:
                tf.add(os.path.join(src, *rel.split("/")), arcname=rel)
        with open(path, "wb") as f:
            f.write(zstandard.ZstdCompressor().compress(buf.getvalue()))
        return path
    mode = { "": "w", ".gz": "w:gz", ".bz2": "w:bz2", ".xz": "w:xz" }[suffix]
    with tarfile.open(path, mode) as tf:
        for rel in FILES:
            tf.add(os.path.join(src, *rel.split("/")), arcname=rel)
    return path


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
    root = tempfile.mkdtemp(prefix="ztar_")
    passed = total = 0
    try:
        src = write_src(root)
        suffixes = ["", ".gz", ".bz2", ".xz"] + ([".zst"] if zstandard else [])
        with Server(root) as srv:
            for suffix in suffixes:
                archive = build_tar(root, src, suffix)
                url = srv.url(os.path.basename(archive))

                # listing (plain tar is indexed with Range reads only)
                if suffix == "":
                    total += 1
                    try:
                        with tarstream.RemoteTar(url) as tar:
                            names = {e.rel_path for e in tar.entries
                                     if e.kind == "file"}
                        passed += check("list plain .tar", names == set(FILES),
                                        str(sorted(names)))
                    except Exception as e:
                        check("list plain .tar", False, repr(e))

                # extraction
                total += 1
                dest = os.path.join(root, "out" + (suffix or "_plain"))
                try:
                    with tarstream.RemoteTar(url) as tar:
                        tar.extract_all(dest, log=lambda m: None)
                        got = read_tree(dest)
                    ok = got == FILES
                    ok = ok and not any(n.lower().endswith(".tar") or
                                        n.lower().endswith(".part")
                                        for n in got)
                    passed += check(f"extract tar{suffix}", ok,
                                    f"{len(got)} file(s)")
                except Exception as e:
                    check(f"extract tar{suffix}", False, repr(e))

            # resume for plain tar: truncated file replaced, complete kept
            total += 1
            try:
                archive = build_tar(root, src, "")
                url = srv.url(os.path.basename(archive))
                dest = os.path.join(root, "out_resume")
                victim = os.path.join(dest, "x", "two.txt")
                os.makedirs(os.path.dirname(victim), exist_ok=True)
                with open(victim, "wb") as f:
                    f.write(b"truncated")
                keep = os.path.join(dest, "three.dat")
                with open(keep, "wb") as f:
                    f.write(FILES["three.dat"])
                with tarstream.RemoteTar(url) as tar:
                    tar.extract_all(dest, log=lambda m: None)
                passed += check("resume plain tar", read_tree(dest) == FILES)
            except Exception as e:
                check("resume plain tar", False, repr(e))

            # single compressed file (not a tar)
            total += 1
            try:
                payload = b"single file payload\n" * 5_000
                path = os.path.join(root, "notes.txt.gz")
                with open(path, "wb") as f:
                    f.write(gzip.compress(payload))
                dest = os.path.join(root, "out_single")
                with tarstream.RemoteTar(srv.url("notes.txt.gz")) as tar:
                    tar.extract_all(dest, log=lambda m: None)
                got = read_tree(dest)
                passed += check("single .gz", got == {"notes.txt": payload},
                                str(list(got)))
            except Exception as e:
                check("single .gz", False, repr(e))

            # app worker end-to-end
            import zip_resume_app as app

            for suffix in ("", ".gz"):
                total += 1
                try:
                    archive = build_tar(root, src, suffix)
                    url = srv.url(os.path.basename(archive))
                    out_root = os.path.join(root, "app_out" + (suffix or "_plain"))

                    class Stub:
                        def __init__(self):
                            self.q = queue.Queue()

                    stub = Stub()
                    worker = app.Worker(stub, out_root, [url])
                    worker.start()
                    worker.join(120)
                    logs = []
                    while not stub.q.empty():
                        kind, value = stub.q.get()
                        if kind == "log":
                            logs.append(value)
                    folders = [d for d in os.listdir(out_root)
                               if os.path.isdir(os.path.join(out_root, d))]
                    got = read_tree(os.path.join(out_root, folders[0])) if folders else {}
                    got.pop(".zipstream_state.json", None)
                    passed += check(f"app worker tar{suffix}",
                                    got == FILES and any("TAR" in m for m in logs),
                                    "; ".join(logs[-2:]))
                except Exception as e:
                    check(f"app worker tar{suffix}", False, repr(e))
    finally:
        shutil.rmtree(root, ignore_errors=True)

    print(f"\npassed {passed}/{total}")
    return 0 if passed == total else 1


if __name__ == "__main__":
    sys.exit(main())
