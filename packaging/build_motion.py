"""Build the optional 3D route renderer with the existing Windows compiler."""

import subprocess
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent


def build(output: Path) -> None:
    """Compile a self-contained renderer without a separate VC runtime installation."""
    output = output.resolve()
    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=output.parent) as tmp:
        subprocess.run(
            [
                "cl.exe",
                "/nologo",
                "/utf-8",
                "/std:c++17",
                "/O2",
                "/W4",
                "/EHsc",
                "/MT",
                "/LD",
                "/guard:cf",
                str(HERE / "route_motion.cpp"),
                "/Fe" + str(output),
                "/link",
                "/Brepro",
                "/DYNAMICBASE",
                "/HIGHENTROPYVA",
                "/NXCOMPAT",
                "/DEPENDENTLOADFLAG:0x800",
                "/IMPLIB:" + str(Path(tmp) / "motion.lib"),
            ],
            cwd=tmp,
            check=True,
        )


if __name__ == "__main__":
    build(
        Path(sys.argv[1])
        if len(sys.argv) > 1
        else HERE.parent / "src/route_manager/assets/RouteMotion.dll"
    )
