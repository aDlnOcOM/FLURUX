"""Read only the fixed, versioned archives shipped with Full-STANDALONE."""

import hashlib
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TOR = "tor-expert.tar.gz"


def enabled() -> bool:
    """Recognize a full installation even when its payload has been damaged."""
    return (ROOT / "src/route_manager/standalone.txt").is_file() or (
        ROOT / "Offline/SOURCES.md"
    ).is_file()


def archive(name: str, size: int, digest: str) -> Path | None:
    """Require a regular local file with the expected length and SHA-256 in full mode."""
    if not enabled():
        return None
    directory = ROOT / "Offline"
    path = directory / name
    try:
        if (
            Path(name).name != name
            or directory.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise ValueError
        meta = path.lstat()
        if (
            meta.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
            or not stat.S_ISREG(meta.st_mode)
            or meta.st_size != size
        ):
            raise ValueError
        with path.open("rb") as source:
            if hashlib.file_digest(source, "sha256").hexdigest() != digest:
                raise ValueError
    except (OSError, ValueError) as error:
        raise ValueError(
            "Локальный комплект повреждён. Выберите «Восстановить» в установщике Full-STANDALONE."
        ) from error
    return path
