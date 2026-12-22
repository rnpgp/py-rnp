"""Bundle librnp DLLs into a wheel and retag it for win_amd64.

cibuildwheel's default Windows repair tool (delvewheel) only rewrites DLL
dependencies reachable from compiled extensions; py-rnp loads librnp via
ctypes, so the DLLs would go unnoticed. This script copies the librnp
runtime (and its dependency DLLs from the collected librnp artifact) into
the wheel's rnp package directory and rewrites the platform tag from
py3-none-any to py3-none-win_amd64.

ctypes.CDLL on Windows loads the DLL with LOAD_WITH_ALTERED_SEARCH_PATH,
which resolves the dependency DLLs from the directory of rnp.dll itself.

Usage: repair_wheel_windows.py <wheel> <dest_dir> [platform_tag]
Environment: RNP_DLL_DIR - directory containing the librnp artifact zip
             (as produced by the release.yml 'librnp' job).
             platform_tag defaults to win_amd64; win32 and win_arm64 are
             produced by the corresponding release matrix legs.
"""

import base64
import csv
import hashlib
import io
import os
import re
import sys
import zipfile
from pathlib import Path

PACKAGE_DIR = "rnp"


def _collect_dlls(dll_dir: Path) -> list[Path]:
    """Find candidate DLLs: loose .dll files, or inside the artifact zip(s)."""
    dlls = sorted(p for p in dll_dir.rglob("*.dll") if p.is_file())
    if dlls:
        return dlls
    extracted = dll_dir / "_extracted"
    for zip_path in sorted(dll_dir.glob("*.zip")):
        with zipfile.ZipFile(zip_path) as archive:
            archive.extractall(extracted)
    return sorted(p for p in extracted.rglob("*.dll") if p.is_file())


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
    if len(sys.argv) not in (3, 4):
        print(__doc__)
        return 2
    wheel = Path(sys.argv[1])
    dest_dir = Path(sys.argv[2])
    platform_tag = sys.argv[3] if len(sys.argv) == 4 else "win_amd64"
    dll_dir = Path(os.environ["RNP_DLL_DIR"])

    all_dlls = _collect_dlls(dll_dir)
    if not all_dlls:
        print(f"error: no DLLs found under {dll_dir}", file=sys.stderr)
        return 1
    dlls_by_name = {dll.name: dll for dll in all_dlls}

    parts = wheel.name[: -len(".whl")].split("-")
    if len(parts) != 5:
        print(f"error: unexpected wheel name {wheel.name}", file=sys.stderr)
        return 1
    wheel_tag = f"{parts[2]}-{parts[3]}-{platform_tag}"
    out_name = f"{parts[0]}-{parts[1]}-{wheel_tag}.whl"
    dest_dir.mkdir(parents=True, exist_ok=True)
    out_path = dest_dir / out_name

    wheel_tag_line = f"Tag: {wheel_tag}".encode()
    with zipfile.ZipFile(wheel) as src:
        names = src.namelist()
        wheel_entry = next(n for n in names if n.endswith(".dist-info/WHEEL"))
        record_entry = next(n for n in names if n.endswith(".dist-info/RECORD"))
        wheel_data = src.read(wheel_entry)
        wheel_data = re.sub(rb"Tag: [^\r\n]*", wheel_tag_line, wheel_data)
        wheel_data = re.sub(
            rb"Root-Is-Purelib: [^\r\n]*",
            b"Root-Is-Purelib: false",
            wheel_data,
        )
        updates = {wheel_entry: wheel_data}
        for dll_filename, dll in sorted(dlls_by_name.items()):
            updates[f"{PACKAGE_DIR}/{dll_filename}"] = dll.read_bytes()
        record_data = _update_record(src.read(record_entry), updates)

        with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED) as dst:
            for info in src.infolist():
                if info.filename == wheel_entry:
                    data = wheel_data
                elif info.filename == record_entry:
                    data = record_data
                else:
                    data = src.read(info.filename)
                dst.writestr(info, data)
            for dll_filename, dll in sorted(dlls_by_name.items()):
                dst.write(dll, f"{PACKAGE_DIR}/{dll_filename}")

    print(f"repaired wheel: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
