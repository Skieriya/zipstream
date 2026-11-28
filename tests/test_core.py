"""Core format tests: extract every archive from the matrix and verify bytes."""
import contextlib
import hashlib
import os
import shutil
import sys
import tempfile
import traceback
import zipfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from range_server import Server
import zipstream_core as core

HERE = os.path.dirname(os.path.abspath(__file__))
ARCH = os.path.join(HERE, "archives")
REPORT = os.path.join(HERE, "core_report.txt")


def expected(zip_path, password=None):
    """Map safe relative path -> bytes using the stdlib (or pyzipper for AES)."""
    if os.path.basename(zip_path) == "legacy_gbk_names.zip":
        return {"文件/报告.txt": b"legacy content\n" * 100}
    out = {}
    if password:
        import pyzipper
        z = pyzipper.AESZipFile(zip_path)
        z.setpassword(password.encode())
    else:
        z = zipfile.ZipFile(zip_path)
    with z:
        for info in z.infolist():
            if info.is_dir():
                continue
            name = info.filename.rstrip("/")
            rel = core.safe_relative_path(name)
            if rel is None:
                continue
            out[rel] = z.read(info)
    return out


def run_archive(name, password=None, expect_error=None):
    path = os.path.join(ARCH, name)
    outdir = tempfile.mkdtemp(prefix="zsc_")
    logs = []
    result = {"name": name, "ok": False, "detail": ""}
    try:
        with Server(ARCH) as srv:
            url = srv.url(name)
            with core.RemoteArchive(url, password=password) as arc:
                result["entries"] = len(arc.entries)
                result["archive_name"] = arc.name
                result["size"] = arc.size
                for entry in arc.entries:
                    if entry.is_dir:
                        continue
                    if entry.rel_path is None:
                        logs.append(f"unsafe: {entry.name}")
                        continue
                    dest = os.path.join(outdir, *entry.rel_path.split("/"))
                    core.extract_entry(arc, entry, dest, log=logs.append)
        if expect_error:
            result["detail"] = f"expected {expect_error.__name__} but extraction succeeded"
        else:
            exp = expected(path, password)
            got = {}
            for root, _, files in os.walk(outdir):
                for f in files:
                    p = os.path.join(root, f)
                    rel = os.path.relpath(p, outdir).replace("\\", "/")
                    with open(p, "rb") as fh:
                        got[rel] = fh.read()
            if exp == got:
                result["ok"] = True
            else:
                missing = sorted(set(exp) - set(got))
                extra = sorted(set(got) - set(exp))
                diff = [k for k in exp if k in got and exp[k] != got[k]]
                result["detail"] = (f"missing={missing} extra={extra} "
                                    f"content_diff={diff} "
                                    f"expected_keys={sorted(exp)} got_keys={sorted(got)}")
    except Exception as e:
        if expect_error and isinstance(e, expect_error):
            result["ok"] = True
            result["detail"] = f"{type(e).__name__}: {e}"
        else:
            result["detail"] = f"{type(e).__name__}: {e}\n{traceback.format_exc()}"
    finally:
        shutil.rmtree(outdir, ignore_errors=True)
    result["logs"] = logs
    return result


def main():
    names = sorted(n for n in os.listdir(ARCH) if n.endswith(".zip"))
    results = []
    for name in names:
        if name == "encrypted_aes256.zip":
            continue
        results.append(run_archive(name))
    results.append(run_archive("encrypted_aes256.zip", password="secret123"))
    results.append(run_archive("encrypted_aes256.zip", expect_error=core.PasswordRequired))
    results.append(run_archive("encrypted_aes256.zip", password="wrongpass",
                               expect_error=core.BadPassword))

    with open(REPORT, "w", encoding="utf-8") as f:
        for r in results:
            f.write(f"{'PASS' if r['ok'] else 'FAIL'}  {r['name']}\n")
            if not r["ok"] or r["logs"]:
                f.write(f"      {r['detail']}\n")
                for m in r["logs"]:
                    f.write(f"      log: {m}\n")
        f.write("\n")
        f.write(f"passed {sum(1 for r in results if r['ok'])}/{len(results)}\n")
    print(f"passed {sum(1 for r in results if r['ok'])}/{len(results)}")


if __name__ == "__main__":
    main()
