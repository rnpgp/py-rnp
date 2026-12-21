"""Retag a wheel for a platform and mark it as non-pure.

Usage: retag_wheel.py <wheel> <dest_dir> <platform_tag>
"""

import re
import sys
import zipfile
from pathlib import Path


def main() -> int:
    if len(sys.argv) != 4:
        print(__doc__)
        return 2

    wheel = Path(sys.argv[1])
    dest_dir = Path(sys.argv[2])
    platform_tag = sys.argv[3]

    parts = wheel.name[: -len(".whl")].split("-")
    if len(parts) != 5:
        print(f"error: unexpected wheel name {wheel.name}", file=sys.stderr)
        return 1

    tag = f"{parts[2]}-{parts[3]}-{platform_tag}"
    out_name = f"{parts[0]}-{parts[1]}-{tag}.whl"
    dest_dir.mkdir(parents=True, exist_ok=True)
    out_path = dest_dir / out_name

    with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(
        out_path, "w", zipfile.ZIP_DEFLATED
    ) as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename.endswith(".dist-info/WHEEL"):
                data = re.sub(rb"Tag: [^\r\n]*", f"Tag: {tag}".encode(), data)
                data = re.sub(
                    rb"Root-Is-Purelib: [^\r\n]*",
                    b"Root-Is-Purelib: false",
                    data,
                )
            dst.writestr(info, data)

    print(f"retagged wheel: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
