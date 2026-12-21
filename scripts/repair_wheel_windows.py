"""Bundle librnp DLLs into a wheel and retag it for win_amd64.

cibuildwheel's default Windows repair tool (delvewheel) only rewrites DLL
dependencies reachable from compiled extensions; py-rnp loads librnp via
ctypes, so the DLLs would go unnoticed. This script copies the librnp
runtime (and its dependency DLLs from the collected librnp artifact) into
the wheel's rnp package directory and rewrites the platform tag from
py3-none-any to py3-none-win_amd64.

ctypes.CDLL on Windows loads the DLL with LOAD_WITH_ALTERED_SEARCH_PATH,
which resolves the dependency DLLs from the directory of rnp.dll itself.

Usage: repair_wheel_windows.py <wheel> <dest_dir>
Environment: RNP_DLL_DIR - directory containing the librnp artifact zip
             (as produced by the wheels.yml 'librnp' job).
"""

import os
import re
import sys
import zipfile
from pathlib import Path

PLATFORM_TAG = "py3-none-win_amd64"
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


def main() -> int:
    if len(sys.argv) != 3:
        print(__doc__)
        return 2
    wheel = Path(sys.argv[1])
    dest_dir = Path(sys.argv[2])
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
    out_name = "-".join(parts[:2] + PLATFORM_TAG.split("-")) + ".whl"
    dest_dir.mkdir(parents=True, exist_ok=True)
    out_path = dest_dir / out_name

    wheel_tag = f"Tag: {PLATFORM_TAG}".encode()
    with zipfile.ZipFile(wheel) as src, zipfile.ZipFile(
        out_path, "w", zipfile.ZIP_DEFLATED
    ) as dst:
        for info in src.infolist():
            data = src.read(info.filename)
            if info.filename.endswith(".dist-info/WHEEL"):
                data = re.sub(rb"Tag: [^\r\n]*", wheel_tag, data)
                data = re.sub(
                    rb"Root-Is-Purelib: [^\r\n]*",
                    b"Root-Is-Purelib: false",
                    data,
                )
            dst.writestr(info, data)
        for dll_filename, dll in sorted(dlls_by_name.items()):
            dst.write(dll, f"{PACKAGE_DIR}/{dll_filename}")

    print(f"repaired wheel: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
