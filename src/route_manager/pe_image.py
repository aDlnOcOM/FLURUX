"""Bounded PE inspection without loading third-party code."""

import os
import re
import struct
import sys
from pathlib import Path


def check_x64(path: Path, *, allow_managed: bool = False) -> None:
    """Validate AMD64 images or explicitly permitted IL-only AnyCPU assemblies."""
    invalid = f"Повреждён или несовместим файл x64 · {path.name}"
    with path.open("rb") as stream:
        size = os.fstat(stream.fileno()).st_size

        def read(offset: int, count: int) -> bytes:
            if offset < 0 or offset + count > size:
                raise ValueError(invalid)
            stream.seek(offset)
            result = stream.read(count)
            if len(result) != count:
                raise ValueError(invalid)
            return result

        dos = read(0, 64)
        start = int.from_bytes(dos[60:], "little")
        if dos[:2] != b"MZ" or start < 64:
            raise ValueError(invalid)
        magic, machine, sections, length, flags = struct.unpack("<4sHH12xHH", read(start, 24))
        if magic != b"PE\0\0" or not flags & 2 or not 1 <= sections <= 96:
            raise ValueError(invalid)
        optional = read(start + 24, length)
        directory = {0x20B: 112, 0x10B: 96}.get(int.from_bytes(optional[:2], "little"), 0)
        if not directory or length < directory:
            raise ValueError(invalid)
        count = int.from_bytes(optional[directory - 4 : directory], "little")
        header = int.from_bytes(optional[60:64], "little")
        base = start + 24 + length
        if count * 8 + directory > length or not base + sections * 40 <= header <= size:
            raise ValueError(invalid)
        clr, clr_size = (
            struct.unpack_from("<II", optional, directory + 112) if count > 14 else (0, 0)
        )
        managed = False
        for index in range(sections):
            section = read(base + index * 40, 40)
            rva, span, offset = struct.unpack_from("<III", section, 12)
            if span and (offset < header or offset + span > size):
                raise ValueError(invalid)
            if clr and rva <= clr and clr + clr_size <= rva + span:
                if managed or clr_size < 72:
                    raise ValueError(invalid)
                data = read(offset + clr - rva, 72)
                cb, attributes = struct.unpack_from("<I12xI", data)
                if not 72 <= cb <= clr_size or not attributes & 1 or attributes & 0x20002:
                    raise ValueError(invalid)
                managed = True
        if (clr or clr_size) and not managed:
            raise ValueError(invalid)
        if managed and (not allow_managed or path.suffix.lower() not in (".dll", ".exe")):
            raise ValueError(invalid)
        if (machine, directory) != (0x8664, 112) and not (
            managed and (machine, directory) == (0x14C, 96)
        ):
            raise ValueError(invalid)
        if path.suffix.lower() == ".pyd":
            version = re.search(r"\.cp(\d+)[a-z]*-", path.name.lower())
            if version and version[1] != f"{sys.version_info.major}{sys.version_info.minor}":
                raise ValueError(invalid)
