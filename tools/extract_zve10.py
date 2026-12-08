#!/usr/bin/env python3
"""Extract the /usr partition from the known Sony ZV-E10 2.03 Windows package."""

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


BLOCK_SIZE = 4 * 1024 * 1024
EXE_SHA256 = "386970919b758b59de849cd954efd31de00e5f9e435056ce99a7c212a4aca584"
CAB_SHA256 = "5b73eb2e4b7c5b30efef027fad87c88aeabbf4cdffd051aaf63e5a8c3dfa4b7a"
DAT_SHA256 = "8f1cae050e96403ee035dd0b858417916c0c8c60d6eed777afbea159c71ace64"
CAB_OFFSET = 465444
CAB_SIZE = 375877134
DAT_NAME = "FirmwareData_ZVE10V203.dat"
USR_MEMBER = "0700_part_image/dev/nflasha15"
USR_ANCHORS = {
    "lib/CautionConfig.so": "5ad8746a229da259fe00b297e8f897d682f7ae9a13393025b3d1c95a808e68d7",
    "lib/libObj.so": "cfdc59b94fa56116e9d99154ca03a2c1aaf6039dd272679b78b0b76e21c722ac",
    "lib/viewUnified2.so": "bdf0690fbeef898bba1114c5804e88fdb437b5e31598eac32df05925504f6e1a",
}


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def require_sha256(path, expected):
    actual = sha256(path)
    if actual != expected:
        raise ValueError(f"{path.name}: expected SHA-256 {expected}, got {actual}")


def decode_cab(exe, cab):
    invert = bytes(range(255, -1, -1))
    with exe.open("rb") as source, cab.open("xb") as target:
        source.seek(CAB_OFFSET)
        remaining = CAB_SIZE
        while remaining:
            block = source.read(min(BLOCK_SIZE, remaining))
            if not block:
                raise ValueError("Truncated cabinet")
            target.write(block.translate(invert))
            remaining -= len(block)
    require_sha256(cab, CAB_SHA256)


def extract_dat(cab):
    if shutil.which("cabextract"):
        command = ["cabextract", "-q", "-F", DAT_NAME, str(cab)]
    elif shutil.which("cmake"):
        command = ["cmake", "-E", "tar", "xf", str(cab), "--", DAT_NAME]
    else:
        raise ValueError("Install cabextract or CMake with CAB support")
    subprocess.run(command, cwd=cab.parent, check=True)
    dat_file = cab.with_name(DAT_NAME)
    require_sha256(dat_file, DAT_SHA256)
    return dat_file


def extract_usr_image(dat_file, image, dat, fdat):
    decoded_file = image.with_name("firmware.fdat")
    with dat_file.open("rb") as source, decoded_file.open("xb") as target:
        method, decoded = fdat.decryptFdat(dat.readDat(source).firmwareData)
        shutil.copyfileobj(decoded, target, BLOCK_SIZE)

    # The FDAT fs field holds the updater environment. /usr is in the firmware tar.
    with decoded_file.open("rb") as source:
        firmware = fdat.readFdat(source)
        if (firmware.model, firmware.version) != (16973840, "2.03"):
            raise ValueError(f"Unexpected FDAT model or version: {firmware.model}, {firmware.version}")
        with tarfile.open(fileobj=firmware.firmware, mode="r:") as payload:
            entry = payload.getmember(USR_MEMBER)
            if not entry.isfile():
                raise ValueError(f"{USR_MEMBER}: expected regular archive member")
            with payload.extractfile(entry) as partition, image.open("xb") as target:
                shutil.copyfileobj(partition, target, BLOCK_SIZE)
    return method


def export_usr(image, destination, archive):
    count = 0
    with image.open("rb") as source:
        for entry in archive.readArchive(source):
            if not stat.S_ISREG(entry.mode):
                continue
            name = PurePosixPath(entry.path.lstrip("/"))
            if not name.parts or ".." in name.parts:
                raise ValueError(f"Unexpected archive path: {entry.path!r}")
            path = destination.joinpath(*name.parts)
            path.parent.mkdir(parents=True, exist_ok=True)
            with path.open("xb") as target:
                shutil.copyfileobj(entry.contents, target, BLOCK_SIZE)
            if path.stat().st_size != entry.size:
                raise ValueError(f"{name}: extracted file size differs from inode size")
            count += 1
    for name, expected in USR_ANCHORS.items():
        require_sha256(destination / name, expected)
    return count


def extract(exe, fwtool, output):
    require_sha256(exe, EXE_SHA256)
    if output.exists() or output.is_symlink():
        raise FileExistsError(output)
    if not (fwtool / "fwtool" / "sony" / "fdat.py").is_file():
        raise ValueError(f"{fwtool}: expected a fwtool.py source checkout")
    sys.path.insert(0, str(fwtool))
    from fwtool import archive
    from fwtool.sony import dat, fdat

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".extract-", dir=output.parent) as directory:
        workspace = Path(directory).resolve()
        cab = workspace / "installer.cab"
        image = workspace / "usr.img"
        decode_cab(exe, cab)
        dat_file = extract_dat(cab)
        method = extract_usr_image(dat_file, image, dat, fdat)
        result = workspace / "result"
        count = export_usr(image, result / "usr", archive)
        manifest = {
            "model": "ZV-E10",
            "version": "2.03",
            "installer_sha256": EXE_SHA256,
            "cab_sha256": CAB_SHA256,
            "dat_sha256": DAT_SHA256,
            "fdat_format": method,
            "usr_archive_member": USR_MEMBER,
            "usr_image_sha256": sha256(image),
            "usr_files": count,
            "usr_anchor_sha256": USR_ANCHORS,
        }
        (result / "provenance.json").write_text(json.dumps(manifest, indent=2) + "\n")
        # Claim the final directory without replacing any existing result.
        output.mkdir()
        try:
            (result / "usr").rename(output / "usr")
            (result / "provenance.json").rename(output / "provenance.json")
        except OSError:
            shutil.rmtree(output)
            raise
    print(f"Extracted {count} files to {output / 'usr'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("updater", type=Path)
    parser.add_argument("--fwtool", required=True, type=Path)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    try:
        extract(args.updater.resolve(), args.fwtool.resolve(), args.output.absolute())
    except (OSError, ValueError, ImportError, tarfile.TarError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Extraction failed: {error}\n")


if __name__ == "__main__":
    main()
