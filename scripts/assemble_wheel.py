"""Assemble a platform wheel: add bundled libraries and set the platform tag.

This is the generic counterpart of the platform repair tools (auditwheel,
delocate, repair_wheel_windows.py): it takes the pure-Python wheel built by
poetry, adds the bundled native libraries at fixed paths inside the package,
rewrites the wheel tag to py3-none-<platform_tag>, and keeps the dist-info
RECORD hashes consistent for everything it touches.

Usage: assemble_wheel.py <wheel> <dest_dir> <platform_tag> [DEST=SRC ...]

  DEST  path of the file inside the wheel (e.g. rnp/librnp.so)
  SRC   path of the local file to copy there

Records already present under DEST are replaced; new DEST entries are
appended to the RECORD with their sha256 and size.
"""

import re
import sys
import zipfile
from pathlib import Path

from retag_wheel import _update_record


def main() -> int:
    if len(sys.argv) < 4:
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

    adds = {}
    for spec in sys.argv[4:]:
        dest, src = spec.split("=", 1)
        adds[dest] = Path(src).read_bytes()

    with zipfile.ZipFile(wheel) as src:
        names = src.namelist()
        wheel_entry = next(n for n in names if n.endswith(".dist-info/WHEEL"))
        record_entry = next(n for n in names if n.endswith(".dist-info/RECORD"))
        wheel_data = src.read(wheel_entry)
        wheel_data = re.sub(rb"Tag: [^\r\n]*", f"Tag: {tag}".encode(), wheel_data)
        wheel_data = re.sub(
            rb"Root-Is-Purelib: [^\r\n]*",
            b"Root-Is-Purelib: false",
            wheel_data,
        )
        updates = dict(adds)
        updates[wheel_entry] = wheel_data
        record_data = _update_record(src.read(record_entry), updates)

        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                if info.filename in adds:
                    data = adds[info.filename]
                elif info.filename == wheel_entry:
                    data = wheel_data
                elif info.filename == record_entry:
                    data = record_data
                else:
                    data = src.read(info.filename)
                dst.writestr(info, data)
            existing = set(names)
            for dest, data in adds.items():
                if dest in existing:
                    continue
                info = zipfile.ZipInfo(dest)
                # Shared libraries are conventionally executable in wheels.
                info.external_attr = 0o755 << 16
                dst.writestr(info, data)

    print(f"assembled wheel: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
