"""Build the desktop app as one file with PyInstaller (run it on the platform you are building for).

    python -m pip install pyinstaller
    python scripts/build_desktop.py [--out DIR]

Windows gives dist/osint-guide.exe; macOS gives dist/osint-guide.app (zip it with `ditto -c -k --keepParent`).
The apps are unsigned: Windows SmartScreen and macOS Gatekeeper will warn. Check the SHA-256 in the release notes first.
"""
import argparse
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default=str(ROOT / "dist"))
    a = ap.parse_args()
    work = tempfile.mkdtemp(prefix="osint-guide-build-")
    entry = Path(work) / "gui_entry.py"
    entry.write_text("import sys\nfrom osintguide.desktop.app import main\nsys.exit(main())\n", encoding="utf-8")
    cmd = [
        sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--windowed",
        "--name", "osint-guide", "--distpath", a.out, "--workpath", str(Path(work) / "build"), "--specpath", work,
        "--paths", str(ROOT), "--collect-submodules", "osintguide", "--collect-submodules", "dns",
    ]
    if sys.platform != "darwin":
        cmd.append("--onefile")
    cmd.append(str(entry))
    return subprocess.call(cmd)


if __name__ == "__main__":
    sys.exit(main())
