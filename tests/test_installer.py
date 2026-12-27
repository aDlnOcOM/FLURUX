"""Check the desktop MSI layout without installing the product on the test machine."""

import hashlib
import importlib.util
import re
import struct
import tempfile
import tomllib
import unittest
from pathlib import Path
from urllib.parse import unquote, urlsplit

try:
    import msilib

    HAS_MSI = bool(msilib.AMD64)
except ImportError:
    HAS_MSI = False

ROOT = Path(__file__).resolve().parents[1]


@unittest.skipUnless(HAS_MSI, "The installer is built with Windows CPython 3.12 x64")
class InstallerTests(unittest.TestCase):
    def test_shortcuts_repair_and_privileged_component_locations(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp)
            guard = folder / "guard.bin"
            guard.write_bytes(b"installer layout fixture")
            package = folder / "test.msi"
            spec = importlib.util.spec_from_file_location(
                "flurux_build_msi", ROOT / "security/build_msi.py"
            )
            assert spec and spec.loader
            builder = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(builder)
            inventory = folder / "inventory.bin"
            builder.build(
                guard,
                package,
                desktop={Path("FLURUX.exe"): guard},
                validator=guard,
                inventory=inventory,
            )

            def rows(sql: str, columns: int) -> set[tuple[str, ...]]:
                db = msilib.OpenDatabase(str(package), msilib.MSIDBOPEN_READONLY)
                view = db.OpenView(sql)
                view.Execute(None)
                result = set()
                while record := view.Fetch():
                    result.add(tuple(record.GetString(i + 1) for i in range(columns)))
                view.Close()
                return result

            with inventory.open("rb") as stream:
                (count,) = struct.unpack("<I", stream.read(4))
                self.assertEqual(count, len(rows("SELECT File FROM File", 1)))
                entries: dict[str, tuple[int, bytes]] = {}
                for _ in range(count):
                    size, digest, chars = struct.unpack("<Q32sH", stream.read(42))
                    name = stream.read(chars).decode("utf-8")
                    self.assertNotIn(name, entries)
                    entries[name] = size, digest
                self.assertFalse(stream.read())
            for file in ("adapter.js", "worker.js", "popup.js", "popup.html", "video.js"):
                self.assertIn("src/route_manager/extension/" + file, entries)
            for name in ("tor-ru.txt", "tor-ru.json"):
                networks = f"src/route_manager/assets/{name}"
                snapshot = (ROOT / networks).read_bytes()
                self.assertEqual(
                    entries[networks], (len(snapshot), hashlib.sha256(snapshot).digest())
                )
            for manual in ("browser-profiles", "setup-guide", "stability"):
                item = f"docs/{manual}.ru.md"
                content = (ROOT / item).read_bytes()
                self.assertEqual(entries[item], (len(content), hashlib.sha256(content).digest()))
            guard_digest = hashlib.sha256(guard.read_bytes()).digest()
            for name in ("FLURUX.exe", "Security/FluruxGuard.exe"):
                self.assertEqual(entries[name], (guard.stat().st_size, guard_digest))
            self.assertIn("FLURUX-files.bin", entries)
            self.assertIn("src/route_manager/readiness.py", entries)
            pins = "src/route_manager/release_pins.py"
            expected = (ROOT / pins).read_text(encoding="utf-8")
            configured = expected.split('GUARD_HASH = "', 1)[1].split('"', 1)[0]
            encoded = (
                expected.replace(configured, guard_digest.hex()).replace("\n", "\r\n").encode()
            )
            self.assertEqual(entries[pins], (len(encoded), hashlib.sha256(encoded).digest()))

            self.assertEqual(
                rows("SELECT Directory_,Target,WkDir FROM Shortcut", 3),
                {
                    ("ProgramMenuFolder", "[#FLURUX.exe]", "INSTALLDIR"),
                    ("DesktopFolder", "[#FLURUX.exe]", "INSTALLDIR"),
                },
            )
            self.assertEqual(
                rows("SELECT PropertyKey,PropVariantValue FROM MsiShortcutProperty", 2),
                {("System.AppUserModel.ID", "FLURUX.Desktop")},
            )
            self.assertEqual(
                rows("SELECT Directory_Parent FROM Directory WHERE Directory='security_dir'", 1),
                {("flurux_system",)},
            )
            self.assertEqual(
                rows("SELECT Source,Target FROM CustomAction WHERE Action='RecordFolder'", 2),
                {("ARPINSTALLLOCATION", "[INSTALLDIR]")},
            )
            self.assertEqual(rows("SELECT Property FROM AppSearch", 1), {("INSTALLDIR",)})
            self.assertEqual(
                rows("SELECT DefaultDir FROM Directory WHERE Directory='INSTALLDIR'", 1),
                {("FLURUX",)},
            )
            self.assertEqual(rows("SELECT Name FROM Shortcut", 1), {("FLURUX",)})
            self.assertEqual(
                rows("SELECT Value FROM Property WHERE Property='SecureCustomProperties'", 1),
                {("INSTALLDIR;FLURUXRECOVER",)},
            )
            self.assertEqual(
                rows("SELECT ComponentId FROM Component WHERE KeyPath='FLURUX.exe'", 1),
                {("{33120448-451B-5A7A-8A5E-E610FEAC65FD}",)},
            )
            self.assertEqual(
                rows("SELECT Value FROM Property WHERE Property='ProductCode'", 1),
                {("{670D8AC3-5471-5723-97EF-D5CF18A9614E}",)},
            )
            self.assertEqual(
                rows("SELECT LockObject FROM MsiLockPermissionsEx", 1), {("INSTALLDIR",)}
            )
            self.assertEqual(
                rows("SELECT Value FROM Property WHERE Property='ALLUSERS'", 1), {("1",)}
            )
            with (ROOT / "pyproject.toml").open("rb") as project:
                version = tomllib.load(project)["project"]["version"]
            release = f"releases/v{version}.md"
            body = (ROOT / release).read_bytes()
            self.assertEqual(entries[release], (len(body), hashlib.sha256(body).digest()))
            readme = (ROOT / "README.md").read_text(encoding="utf-8")
            for link in re.findall(r"\]\(([^)\s]+)\)", readme):
                url = urlsplit(link)
                if not url.scheme and not url.netloc and url.path:
                    self.assertIn(unquote(url.path), entries)
            self.assertEqual(
                rows("SELECT Value FROM Property WHERE Property='ProductVersion'", 1),
                {(version,)},
            )
            self.assertEqual(
                {
                    (name,)
                    for (name,) in rows("SELECT FileName FROM RemoveFile", 1)
                    if not name.lower().endswith((".pyc", ".pyo"))
                },
                {("V070.MD|v0.7.0.md",), ("V080.MD|v0.8.0.md",), ("V081.MD|v0.8.1.md",)},
            )
