#!/usr/bin/env python3
"""byte_carver.py — PNG CRC32 & ZIP Carver (Ch. 10)."""
from __future__ import annotations

import argparse
import hashlib
import io
import struct
import zipfile
import zlib
from pathlib import Path

PNG_SIG = b"\x89PNG\r\n\x1a\n"
ZIP_SIG = b"PK\x03\x04"


def repair_png_signature(data: bytes) -> tuple[bytes, bool]:
    """Repair PNG if bytes 0-3 were zeroed; keep tail."""
    if data.startswith(PNG_SIG):
        return data, False
    zeroed = data[:4] == b"\x00\x00\x00\x00"
    if zeroed and data[4:8] == PNG_SIG[4:]:
        return PNG_SIG[:4] + data[4:], True
    raise ValueError("Unrecognized PNG header bytes")


def verify_png_chunks(data: bytes) -> dict:
    """Walk PNG chunks, check CRC32, and find IEND end."""
    if not data.startswith(PNG_SIG):
        raise ValueError("Missing valid 8-byte PNG signature")
    pos = 8
    chunks: list[dict] = []
    bad_crcs: list[str] = []
    width, height = 0, 0

    while pos + 12 <= len(data):
        length = struct.unpack(">I", data[pos : pos + 4])[0]
        ctype = data[pos + 4 : pos + 8]
        cdata = data[pos + 8 : pos + 8 + length]
        crc_end = pos + 12 + length
        stored_crc = struct.unpack(
            ">I", data[pos + 8 + length : crc_end]
        )[0]
        calc_crc = zlib.crc32(ctype + cdata) & 0xFFFFFFFF

        ok = stored_crc == calc_crc
        if not ok:
            bad_crcs.append(ctype.decode("ascii", "replace"))
        if ctype == b"IHDR" and len(cdata) >= 8:
            width, height = struct.unpack(">II", cdata[:8])

        chunks.append({
            "type": ctype.decode("ascii", "replace"),
            "length": length,
            "crc_ok": ok,
        })
        pos = crc_end
        if ctype == b"IEND":
            break

    return {
        "width": width,
        "height": height,
        "chunks": chunks,
        "bad_crcs": bad_crcs,
        "iend_end_offset": pos,
        "trailing_bytes": len(data) - pos,
    }


def is_safe_zip_member(
    dest_dir: Path, member_name: str
) -> bool:
    """Block Zip-Slip (.. traversal, absolute/drive paths)."""
    p = Path(member_name)
    if p.is_absolute() or member_name.startswith(("/", "\\")):
        return False
    if ".." in p.parts:
        return False
    base = dest_dir.resolve()
    target = (base / member_name).resolve()
    return target.is_relative_to(base)


def inspect_zip_bytes(
    raw_zip: bytes, dest_dir: Path
) -> list[dict]:
    """Inspect ZIP entries in RAM without disk writes."""
    report: list[dict] = []
    with zipfile.ZipFile(io.BytesIO(raw_zip), "r") as zf:
        for info in zf.infolist():
            safe = is_safe_zip_member(dest_dir, info.filename)
            preview = ""
            if safe and info.file_size <= 4096:
                preview = zf.read(info.filename).decode(
                    "utf-8", errors="replace"
                )
            report.append({
                "name": info.filename,
                "size": info.file_size,
                "safe": safe,
                "preview": preview,
            })
    return report


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="PNG CRC32 repair, ZIP carver & Zip-Slip."
    )
    p.add_argument("--evidence", type=Path)
    p.add_argument("--check-zip", type=Path)
    args = p.parse_args(argv)

    if args.evidence:
        raw = args.evidence.read_bytes()
        sha = hashlib.sha256(raw).hexdigest()
        fixed, repaired = repair_png_signature(raw)
        meta = verify_png_chunks(fixed)
        off = meta["iend_end_offset"]
        w, h = meta["width"], meta["height"]
        print("=== BINARY FORENSICS REPORT ===")
        print(f"SHA-256 (orig) : {sha}")
        print(f"Header repaired: {repaired}")
        print(
            f"PNG Dimensions : {w}x{h}"
            f" | Chunks: {len(meta['chunks'])}"
            f" | Bad CRCs: {len(meta['bad_crcs'])}"
        )
        print(
            f"IEND end offset: {off} (0x{off:X}) "
            f"| Trailing: {meta['trailing_bytes']} bytes"
        )
        tail = fixed[off:]
        if tail.startswith(ZIP_SIG):
            carve_dir = Path("/tmp/carved")
            items = inspect_zip_bytes(tail, carve_dir)
            print("=== CARVED ZIP CONTENTS ===")
            for it in items:
                print(
                    f"  [SAFE={it['safe']}] {it['name']} "
                    f"({it['size']}B)"
                )
                for ln in it["preview"].splitlines():
                    print(f"    | {ln}")

    if args.check_zip:
        items = inspect_zip_bytes(
            args.check_zip.read_bytes(), Path("/tmp/sandbox")
        )
        zname = args.check_zip.name
        print(f"=== ZIP-SLIP AUDIT ({zname}) ===")
        for it in items:
            tag = "ALLOW" if it["safe"] else "BLOCK_ZIPSLIP"
            print(f"  [{tag:13s}] {it['name']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
