#!/usr/bin/env python3
"""Download and verify the pinned cross toolchains listed in corpus/toolchains.toml.

    python3 corpus/fetch-toolchains.py [NAME ...]     download + verify tarballs
    python3 corpus/fetch-toolchains.py --apt [NAME ...]
                                                     print the apt-get command for the
                                                     pinned Ubuntu packages
    python3 corpus/fetch-toolchains.py --pin NAME ... fetch the publisher's checksum file
                                                     (<name>.sha256 next to the tarball)
                                                     and write it into toolchains.toml

Tarballs land in corpus/toolchains/<name>/ (ignored by git). A tarball whose SHA-256 does
not match the pinned value is deleted and the script fails; entries without a pinned
checksum are skipped with an error. Standard library only.
"""
import argparse
import hashlib
import re
import shutil
import sys
import tarfile
import urllib.request
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import matrix  # noqa: E402

TOOLCHAINS = matrix.CORPUS / "toolchains"
HEX64 = re.compile(r"^[0-9a-f]{64}$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def download(url, dest):
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
        shutil.copyfileobj(r, f)
    tmp.rename(dest)


def safe_extract(archive, dest):
    """Extract with the 'data' filter: no absolute paths, no escaping links, no devices.

    Symbolic links with an absolute target (older Bootlin sysroots point the musl loader
    at /lib/libc.so) are skipped and listed instead of failing the whole extraction: they
    point outside the toolchain and cross-compiling does not use them."""
    skipped = []

    def data_or_skip(member, path):
        try:
            return tarfile.data_filter(member, path)
        except tarfile.AbsoluteLinkError:
            skipped.append(f"{member.name} -> {member.linkname}")
            return None

    with tarfile.open(archive) as tf:
        tf.extractall(dest, filter=data_or_skip)
    for s in skipped:
        print(f"  skipped absolute symlink {s}")


def fetch(tc):
    name = tc["name"]
    if not HEX64.match(tc.get("sha256", "")):
        print(f"error: {name}: no pinned sha256; run --pin {name} first", file=sys.stderr)
        return False
    dest_dir = TOOLCHAINS / name
    stamp = dest_dir / ".sha256"
    if stamp.exists() and stamp.read_text().strip() == tc["sha256"]:
        print(f"{name}: already present")
        return True
    TOOLCHAINS.mkdir(parents=True, exist_ok=True)
    archive = TOOLCHAINS / (name + ".tar" + Path(tc["url"]).suffix)
    print(f"{name}: downloading {tc['url']}")
    download(tc["url"], archive)
    got = sha256_file(archive)
    if got != tc["sha256"]:
        archive.unlink()
        print(f"error: {name}: sha256 mismatch: expected {tc['sha256']}, got {got}",
              file=sys.stderr)
        return False
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    safe_extract(archive, dest_dir)
    archive.unlink()
    stamp.write_text(tc["sha256"] + "\n")
    print(f"{name}: ok ({got})")
    return True


def checksum_url(url):
    """Bootlin publishes <name>.sha256 next to <name>.tar.xz / <name>.tar.bz2."""
    base = url.rsplit("/", 1)[1]
    stem = re.sub(r"\.tar\.(xz|bz2|gz)$", "", base)
    if stem == base:
        sys.exit(f"unexpected tarball name: {base}")
    return url[: -len(base)] + stem + ".sha256", base


def pin(tc, text):
    """Return toolchains.toml text with this entry's sha256 filled from the publisher's
    checksum file, which must name the tarball of `url`."""
    sum_url, tarball = checksum_url(tc["url"])
    with urllib.request.urlopen(sum_url, timeout=60) as r:
        line = r.read().decode("ascii", "replace").split()
    if len(line) < 2 or not HEX64.match(line[0].lower()) or line[1].lstrip("*") != tarball:
        sys.exit(f"{tc['name']}: unexpected checksum file content: {line[:2]}")
    digest = line[0].lower()
    block = re.compile(
        r'(name = "' + re.escape(tc["name"]) + r'"\n(?:(?!\[\[toolchain\]\]).*\n)*?'
        r'sha256 = ")[0-9a-f]*(")')
    new, n = block.subn(lambda m: m.group(1) + digest + m.group(2), text, count=1)
    if n != 1:
        sys.exit(f"{tc['name']}: could not find its sha256 line in toolchains.toml")
    print(f"{tc['name']}: sha256 {digest} (review the diff; set verified after a build)")
    return new


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("names", nargs="*", help="toolchain names (default: all)")
    mode = ap.add_mutually_exclusive_group()
    mode.add_argument("--pin", action="store_true")
    mode.add_argument("--apt", action="store_true")
    args = ap.parse_args()

    tcs = matrix.load_toolchains()
    known = {t["name"] for t in tcs}
    unknown = [n for n in args.names if n not in known]
    if unknown:
        sys.exit(f"unknown toolchain(s): {', '.join(unknown)}")
    selected = [t for t in tcs if not args.names or t["name"] in args.names]

    if args.apt:
        pkgs = sorted({f"{p}={v}" for t in selected if t["kind"] == "apt"
                       for p, v in t["packages"].items()})
        print("apt-get install -y --no-install-recommends " + " ".join(pkgs))
        return
    tarballs = [t for t in selected if t["kind"] == "tarball"]
    if args.pin:
        path = matrix.CORPUS / "toolchains.toml"
        text = path.read_text(encoding="utf-8")
        for tc in tarballs:
            text = pin(tc, text)
        path.write_text(text, encoding="utf-8")
        return
    ok = all([fetch(tc) for tc in tarballs])
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
