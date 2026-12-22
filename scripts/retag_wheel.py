"""Retag a wheel for a platform and mark it as non-pure.

Usage: retag_wheel.py <wheel> <dest_dir> <platform_tag>
"""

import base64
import csv
import hashlib
import io
import re
import sys
import zipfile
from pathlib import Path


def _sha256(data: bytes) -> str:
    digest = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
    return "sha256=" + digest.decode()


def _update_record(record: bytes, updates: dict[str, bytes]) -> bytes:
    rows = list(csv.reader(io.StringIO(record.decode())))
    present = set()
    for row in rows:
        if row and row[0] in updates:
            data = updates[row[0]]
            row[:] = [row[0], _sha256(data), str(len(data))]
            present.add(row[0])
    for path, data in updates.items():
        if path not in present:
            rows.append([path, _sha256(data), str(len(data))])
    out = io.StringIO()
    csv.writer(out, lineterminator="\n").writerows(rows)
    return out.getvalue().encode()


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
        record_data = _update_record(src.read(record_entry), {wheel_entry: wheel_data})

        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                if info.filename == wheel_entry:
                    data = wheel_data
                elif info.filename == record_entry:
                    data = record_data
                else:
                    data = src.read(info.filename)
                dst.writestr(info, data)

    print(f"retagged wheel: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
