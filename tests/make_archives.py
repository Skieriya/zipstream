"""Generate a matrix of ZIP archives that exercise every supported container
and compression format.  Run:  python tests/make_archives.py
"""
import os
import sys
import struct
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "archives")
os.makedirs(OUT, exist_ok=True)

PAYLOAD = (b"ZipStream format test payload.\n" * 4000) + bytes(range(256)) * 64
SMALL = b"hello-zipstream\n"


def data_for(n):
    return (PAYLOAD[: max(1, n)] if n else b"")


def make_zip(name, method, compresslevel=None, payload=PAYLOAD, extra_entries=0,
             force_zip64=False, stream=False):
    path = os.path.join(OUT, name)

    class Unseekable:
        """Minimal write-only sink so zipfile emits data descriptors."""
        def __init__(self, fh):
            self.fh = fh
            self.tell = fh.tell
            self.write = fh.write

        def flush(self):
            self.fh.flush()

    with open(path, "wb") as raw:
        target = Unseekable(raw) if stream else raw
        with zipfile.ZipFile(target, "w", compression=method,
                             compresslevel=compresslevel,
                             allowZip64=True) as z:
            kwargs = {"force_zip64": True} if force_zip64 else {}
            with z.open(zipfile.ZipInfo("folder/payload.bin"), "w", **kwargs) as f:
                f.write(payload)
            with z.open(zipfile.ZipInfo("folder/empty.txt"), "w") as f:
                f.write(b"")
            for i in range(extra_entries):
                with z.open(zipfile.ZipInfo(f"folder/extra_{i}.txt"), "w") as f:
                    f.write(f"extra {i}\n".encode() * 50)
            with z.open(zipfile.ZipInfo("root.txt"), "w") as f:
                f.write(SMALL)
    # zipfile may refuse compresslevel for some methods; fall back gracefully
    return path


def make_with_zipfile39(name, method, compresslevel=None):
    import zipfile39 as z39
    path = os.path.join(OUT, name)
    with z39.ZipFile(path, "w", compression=method, compresslevel=compresslevel,
                     allowZip64=True) as z:
        with z.open(z39.ZipInfo("folder/payload.bin"), "w") as f:
            f.write(PAYLOAD)
        with z.open(z39.ZipInfo("folder/empty.txt"), "w") as f:
            f.write(b"")
        with z.open(z39.ZipInfo("root.txt"), "w") as f:
            f.write(SMALL)
    return path


def prepend_sfx(src, dst, prefix=b"MZ" + b"\x90" * 4094):
    with open(src, "rb") as f:
        body = f.read()
    with open(dst, "wb") as f:
        f.write(prefix + body)
    return dst


def make_nonutf8_name():
    """A legacy CP437/GBK-named archive, emulating old Windows tools."""
    path = os.path.join(OUT, "legacy_gbk_names.zip")
    # zipfile writes UTF-8 names for non-ASCII, so build the container by hand.
    import zlib as _z
    name_gbk = "文件/报告.txt".encode("gbk")
    content = b"legacy content\n" * 100
    comp = _z.compressobj(6, _z.DEFLATED, -15)
    cdata = comp.compress(content) + comp.flush()
    crc = _z.crc32(content) & 0xFFFFFFFF
    with open(path, "wb") as f:
        # local header
        f.write(struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0,
                            crc, len(cdata), len(content), len(name_gbk), 0))
        f.write(name_gbk)
        f.write(cdata)
        cd_off = f.tell()
        f.write(struct.pack("<IHHHHHHIIIHHHHHII", 0x02014B50, 20, 20, 0, 8,
                            0, 0, crc, len(cdata), len(content), len(name_gbk),
                            0, 0, 0, 0, 0, 0))
        f.write(name_gbk)
        cd_size = f.tell() - cd_off
        f.write(struct.pack("<IHHHHIIH", 0x06054B50, 0, 0, 1, 1,
                            cd_size, cd_off, 0))
    return path


def make_aes_zipcrypto():
    import pyzipper
    aes = os.path.join(OUT, "encrypted_aes256.zip")
    with pyzipper.AESZipFile(aes, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.WZ_AES) as z:
        z.setpassword(b"secret123")
        z.writestr("secret/one.txt", PAYLOAD[:5000])
        z.writestr("secret/two.txt", SMALL)

    zc = os.path.join(OUT, "encrypted_zipcrypto.zip")
    with pyzipper.AESZipFile(zc, "w", compression=pyzipper.ZIP_DEFLATED,
                             encryption=pyzipper.ZIP_CRYPTO) as z:
        z.setpassword(b"secret123")
        z.writestr("secret/one.txt", PAYLOAD[:5000])
        z.writestr("secret/two.txt", SMALL)
    return aes, zc


def main():
    for f in os.listdir(OUT):
        try:
            os.remove(os.path.join(OUT, f))
        except OSError:
            pass

    make_zip("stored.zip", zipfile.ZIP_STORED)
    make_zip("deflate.zip", zipfile.ZIP_DEFLATED)
    make_zip("deflate9.zip", zipfile.ZIP_DEFLATED, compresslevel=9)
    make_zip("bzip2.zip", zipfile.ZIP_BZIP2)
    make_zip("lzma.zip", zipfile.ZIP_LZMA)
    make_zip("zip64_forced.zip", zipfile.ZIP_DEFLATED, force_zip64=True)
    make_zip("stream_descriptor.zip", zipfile.ZIP_DEFLATED, stream=True)
    make_zip("many_entries.zip", zipfile.ZIP_DEFLATED, extra_entries=60)

    extra = [
        ("zstd.zip", 93, None),
        ("xz.zip", 95, None),
        ("ppmd.zip", 98, None),
        ("deflate64.zip", 9, None),
    ]
    for name, method, level in extra:
        try:
            make_with_zipfile39(name, method, level)
            print("made", name)
        except Exception as e:
            print("FAILED to make", name, ":", type(e).__name__, e)

    prepend_sfx(os.path.join(OUT, "deflate.zip"), os.path.join(OUT, "sfx_prefixed.zip"))
    try:
        make_nonutf8_name()
        print("made legacy_gbk_names.zip")
    except Exception as e:
        print("FAILED legacy:", e)
    try:
        make_aes_zipcrypto()
        print("made encrypted archives")
    except Exception as e:
        print("FAILED encrypted:", type(e).__name__, e)

    for f in sorted(os.listdir(OUT)):
        print(f"{os.path.getsize(os.path.join(OUT, f)):>10}  {f}")


if __name__ == "__main__":
    main()
