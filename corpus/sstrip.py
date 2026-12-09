#!/usr/bin/env python3
"""Minimal sstrip: remove the section header table and everything after the last segment.

    python3 corpus/sstrip.py FILE...

Same effect as ELFkickers' sstrip on the parts that matter for Rollover: the file keeps
its program headers and loadable contents (so it still runs and its dynamic symbols are
reachable through PT_DYNAMIC), but has no section headers, so tools that rely on them
(and goblin's symbol-version parsing) see nothing. build.py uses it when `sstrip` is not
installed. Standard library only.
"""
import struct
import sys


def sstrip(path):
    with open(path, "rb") as f:
        data = bytearray(f.read())
    if data[:4] != b"\x7fELF" or data[4] not in (1, 2) or data[5] not in (1, 2):
        raise ValueError(f"{path}: not an ELF file")
    is64 = data[4] == 2
    e = "<" if data[5] == 1 else ">"
    if is64:
        (phoff,) = struct.unpack_from(e + "Q", data, 32)
        phentsize, phnum = struct.unpack_from(e + "HH", data, 54)
        sh_fields = (40, "Q", 58)  # e_shoff, its format, offset of e_shentsize
    else:
        (phoff,) = struct.unpack_from(e + "I", data, 28)
        phentsize, phnum = struct.unpack_from(e + "HH", data, 42)
        sh_fields = (32, "I", 46)
    end = phoff + phentsize * phnum
    for i in range(phnum):
        base = phoff + i * phentsize
        if is64:
            (offset,) = struct.unpack_from(e + "Q", data, base + 8)
            (filesz,) = struct.unpack_from(e + "Q", data, base + 32)
        else:
            (offset,) = struct.unpack_from(e + "I", data, base + 4)
            (filesz,) = struct.unpack_from(e + "I", data, base + 16)
        end = max(end, offset + filesz)
    if end > len(data):
        raise ValueError(f"{path}: segment extends past end of file")
    shoff_at, shoff_fmt, shentsize_at = sh_fields
    struct.pack_into(e + shoff_fmt, data, shoff_at, 0)                 # e_shoff
    struct.pack_into(e + "HHH", data, shentsize_at, 0, 0, 0)          # shentsize, shnum, shstrndx
    with open(path, "wb") as f:
        f.write(data[:end])


def main():
    for path in sys.argv[1:]:
        sstrip(path)


if __name__ == "__main__":
    main()
