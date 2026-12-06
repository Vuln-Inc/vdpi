"""Inspect the NSIS installer as an archive; never execute it."""

import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile
import zipfile


BINARIES = ("vdpi-desktop.exe", "vdpi.exe")
WINTUN_FILES = ("wintun.dll", "WINTUN-LICENSE.txt")
UNINSTALLER = "uninstall.exe"
# Temporary UI and installer support files from the pinned Tauri/NSIS template.
NSIS_SUPPORT = {
    "$PLUGINSDIR/System.dll",
    "$PLUGINSDIR/modern-wizard.bmp",
    "$PLUGINSDIR/nsDialogs.dll",
    "$PLUGINSDIR/nsis_tauri_utils.dll",
    "$PLUGINSDIR/StartMenu.dll",
}
REQUIRED = {*BINARIES, *WINTUN_FILES, UNINSTALLER}


def validate_payload(listing):
    seen = set()
    for record in listing.strip("\r\n").replace("\r\n", "\n").split("\n\n"):
        fields = dict(line.split(" = ", 1) for line in record.splitlines())
        path = fields.get("Path", "").replace("\\", "/")
        if path not in REQUIRED | NSIS_SUPPORT:
            raise ValueError(f"unexpected NSIS member: {path!r}")
        if path in seen:
            raise ValueError(f"duplicate NSIS member: {path}")
        size = fields.get("Size")
        # 7-Zip may leave the size of the generated uninstaller blank.
        unlisted_uninstaller_size = path == UNINSTALLER and size == ""
        if not unlisted_uninstaller_size and not (size and size.isdecimal() and int(size) > 0):
            raise ValueError(f"empty or invalid NSIS member size: {path} ({size!r})")
        seen.add(path)
    if missing := REQUIRED - seen:
        raise ValueError(f"missing NSIS members: {', '.join(sorted(missing))}")
    return seen


def verify_binary(name, installer_binary, portable):
    with portable.open(name) as portable_binary:
        expected = hashlib.file_digest(portable_binary, "sha256").hexdigest()
    actual = hashlib.file_digest(installer_binary, "sha256").hexdigest()
    if actual != expected:
        raise ValueError(f"{name} SHA-256 mismatch: portable={expected}, installer={actual}")
    print(f"Verified {name} SHA-256: {actual}")


def verify_installer(seven_zip, installer, portable_zip):
    listing = subprocess.check_output(
        [seven_zip, "l", "-tNsis", "-slt", "-ba", "-sccUTF-8", "--", str(installer)],
        encoding="utf-8",
    )
    members = validate_payload(listing)
    with tempfile.TemporaryDirectory(prefix="vdpi-nsis-") as temp, zipfile.ZipFile(portable_zip) as portable:
        subprocess.run(
            [seven_zip, "x", "-tNsis", "-y", f"-o{temp}", "--", str(installer)], check=True
        )
        for name in sorted(members):
            extracted = Path(temp) / name
            if not extracted.is_file() or extracted.stat().st_size == 0:
                raise ValueError(f"missing or empty extracted NSIS member: {name}")
        for name in (*BINARIES, *WINTUN_FILES):
            with (Path(temp) / name).open("rb") as binary:
                verify_binary(name, binary, portable)
    print(f"Verified Windows NSIS payload: {installer}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("installer", type=Path)
    parser.add_argument("portable_zip", type=Path)
    parser.add_argument("--seven-zip", default="7z")
    args = parser.parse_args()
    try:
        verify_installer(args.seven_zip, args.installer, args.portable_zip)
    except (OSError, ValueError, KeyError, subprocess.CalledProcessError, zipfile.BadZipFile) as exc:
        parser.exit(1, f"ERROR: {exc}\n")


if __name__ == "__main__":
    main()
