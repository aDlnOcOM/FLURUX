import sys
from pathlib import Path


def main() -> None:
    """Launch the Windows GUI."""
    if sys.version_info < (3, 12):  # noqa: UP036 - manual launch with an older interpreter
        from tkinter import messagebox

        messagebox.showerror("FLURUX", "Для запуска нужен Python 3.12 или новее.")
        return

    root = Path(__file__).resolve().parent
    import ctypes

    admin = bool(ctypes.windll.shell32.IsUserAnAdmin())
    if admin:
        import winreg

        access = winreg.KEY_READ | winreg.KEY_WOW64_64KEY
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion", 0, access
        ) as key:
            program = Path(winreg.QueryValueEx(key, "ProgramFilesDir")[0])
        installed = program / "FLURUX"
        location = ctypes.create_unicode_buffer(32768)
        size = ctypes.c_ulong(len(location))
        rc = ctypes.windll.msi.MsiGetProductInfoExW(
            "{670D8AC3-5471-5723-97EF-D5CF18A9614E}",
            None,
            4,
            "InstallLocation",
            location,
            ctypes.byref(size),
        )
        if rc == 0 and location.value and Path(location.value).is_absolute():
            installed = Path(location.value)
        interpreter = Path(sys.executable).resolve()
        if (
            not sys.flags.isolated
            or root != installed
            or not (
                interpreter.is_relative_to(program)
                or interpreter == installed / "runtime" / "pythonw.exe"
            )
        ):
            if len(sys.argv) == 3 and sys.argv[1] == "--flowseal":
                raise SystemExit(5)
            from tkinter import messagebox

            messagebox.showerror(
                "FLURUX",
                "Для системного VPN запустите установленный FLURUX от имени администратора.",
            )
            return
    sys.path.insert(0, str(root / "src"))

    if len(sys.argv) == 3 and sys.argv[1] == "--tor-tun":
        if not admin or not sys.flags.isolated:
            raise SystemExit(5)
        from route_manager.tor_tun import run_helper

        raise SystemExit(run_helper(sys.argv[2]))

    if sys.argv[1:] == ["--dns-watch"]:
        if not admin or not sys.flags.isolated or sys.stdin is None or sys.stdout is None:
            raise SystemExit(5)
        from route_manager.dns_session import watch_dns

        raise SystemExit(watch_dns(sys.stdin.buffer, sys.stdout.buffer))

    if len(sys.argv) == 3 and sys.argv[1] == "--flowseal":
        if not admin or not sys.flags.isolated:
            raise SystemExit(5)
        from route_manager.flowseal_install import maintenance_result

        raise SystemExit(maintenance_result(sys.argv[2]))

    try:
        from route_manager.startup import capture

        with capture(admin):
            from route_manager.desktop_instance import launch

            tab = sys.argv[2] if len(sys.argv) == 3 and sys.argv[1] == "--tab" else ""
            hosted = sys.argv[1:] == ["--workspace"]
            if hosted and (admin or not sys.flags.isolated or sys.stdin is None or sys.stdout is None):
                raise SystemExit(5)
            launch(root / "data", Path(__file__).resolve(), admin=admin, tab=tab, hosted=hosted)
    except Exception:
        if Path(sys.executable).name.lower() == "pythonw.exe":
            ctypes.windll.user32.MessageBoxW(
                None,
                "Работа FLURUX прервана. Откройте установщик и нажмите «Диагностика».",
                "FLURUX",
                0x10,
            )
        raise


if __name__ == "__main__":
    main()
