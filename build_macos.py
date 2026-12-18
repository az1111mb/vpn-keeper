"""Build a reproducible macOS zipapp from two explicitly selected files."""

import sys
import zipfile
from pathlib import Path


def build(dest: Path) -> None:
    src = Path(__file__).resolve().parent
    with dest.open("xb") as stream:
        stream.write(b"#!/usr/bin/python3 -I\n")
        with zipfile.ZipFile(stream, "w") as archive:
            for name, file in (
                ("__main__.py", "macos.py"),
                ("vpn_keeper.py", "vpn_keeper.py"),
            ):
                archive.writestr(zipfile.ZipInfo(name), (src / file).read_bytes())
    dest.chmod(0o755)


if __name__ == "__main__":
    build(Path(sys.argv[1]))
