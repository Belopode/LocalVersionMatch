"""Extract ns delivery HMAC keys directly from a Switch firmware zip or folder."""

from __future__ import annotations

import logging
import struct
import zipfile
from pathlib import Path

from .nsp import _decrypt_nca_section0, _nintendo_xts_decrypt

logger = logging.getLogger("local_version_match")

NS_TITLE_ID = 0x010000000000001F

# AArch64 instruction encodings for GenerateHmacSha256Mac(..., 0x20, ..., 0xE0, key, 0x20)
_MOV_W1_20 = 0x52800401
_MOV_W3_E0 = 0x52801C03
_MOV_W5_20 = 0x52800405

# Lower 16 bits of HOS ns result codes: 2016-0931 (0x74610, sys) and 2016-0930 (0x74410, app)
_RES_INVALID_SYS_HMAC_LO = 0x4610
_RES_INVALID_APP_HMAC_LO = 0x4410


def _lz4_decompress_block(src: bytes, expected_size: int) -> bytes:
    """Decompress a raw LZ4 block (used by Switch NSO0 segments)."""
    out = bytearray()
    i = 0
    n = len(src)
    while i < n:
        token = src[i]
        i += 1
        lit_len = token >> 4
        if lit_len == 15:
            while True:
                b = src[i]
                i += 1
                lit_len += b
                if b != 255:
                    break
        out.extend(src[i : i + lit_len])
        i += lit_len
        if i >= n:
            break
        match_off = src[i] | (src[i + 1] << 8)
        i += 2
        match_len = (token & 0x0F) + 4
        if (token & 0x0F) == 15:
            while True:
                b = src[i]
                i += 1
                match_len += b
                if b != 255:
                    break
        start = len(out) - match_off
        for j in range(match_len):
            out.append(out[start + j])

    if len(out) != expected_size:
        raise ValueError(f"NSO LZ4 size mismatch: got {len(out)}, expected {expected_size}")
    return bytes(out)


def _is_ns_program_nca(hdr_enc: bytes, header_key: bytes) -> bool:
    # Read only the 0xC00-byte encrypted header so scanning a full firmware archive stays fast
    if len(hdr_enc) < 0xC00:
        return False
    hdr = _nintendo_xts_decrypt(header_key, hdr_enc[:0xC00], 0)
    if hdr[0x200:0x204] != b"NCA3":
        return False
    title_id = struct.unpack_from("<Q", hdr, 0x210)[0]
    content_type = hdr[0x205]
    return title_id == NS_TITLE_ID and content_type == 0


def _find_ns_nca_in_zip(zip_path: Path, header_key: bytes) -> bytes | None:
    with zipfile.ZipFile(zip_path) as zf:
        for info in zf.infolist():
            if info.is_dir() or info.file_size < 0xC00:
                continue
            name = info.filename.lower()
            if name.endswith(".cnmt.nca"):
                continue
            # Support both flat .nca files and Hekate/Daybreak split .nca/00 folders
            if not (name.endswith(".nca") or name.endswith(".nca/00")):
                continue
            with zf.open(info) as fh:
                hdr_enc = fh.read(0xC00)
            if _is_ns_program_nca(hdr_enc, header_key):
                return zf.read(info)
    return None


def _find_ns_nca_in_dir(fw_dir: Path, header_key: bytes) -> bytes | None:
    for path in sorted(fw_dir.rglob("*")):
        if not path.is_file():
            continue
        name = path.name.lower()
        if name.endswith(".cnmt.nca"):
            continue
        if name.endswith(".nca") or (name == "00" and path.parent.name.lower().endswith(".nca")):
            with path.open("rb") as fh:
                hdr_enc = fh.read(0xC00)
            if _is_ns_program_nca(hdr_enc, header_key):
                return path.read_bytes()

    for zip_path in sorted(fw_dir.glob("*.zip")):
        if zipfile.is_zipfile(zip_path):
            raw = _find_ns_nca_in_zip(zip_path, header_key)
            if raw is not None:
                return raw
    return None


def _load_ns_nca(firmware_path: Path, header_key: bytes) -> bytes:
    path = firmware_path.expanduser()
    if path.is_file() and zipfile.is_zipfile(path):
        raw = _find_ns_nca_in_zip(path, header_key)
    elif path.is_dir():
        raw = _find_ns_nca_in_dir(path, header_key)
    else:
        raise FileNotFoundError(
            f"Firmware zip or folder not found: {path} "
            "(place a Switch firmware .zip or extracted NCA folder inside switch/)"
        )

    if raw is None:
        raise FileNotFoundError(
            f"Could not find ns system module NCA (0x{NS_TITLE_ID:016x}) in {path}"
        )
    return raw


def _extract_main_nso(ns_nca_raw: bytes, prod_keys: dict[str, bytes]) -> tuple[bytes, int, bytes]:
    sec0 = _decrypt_nca_section0(ns_nca_raw, prod_keys)
    pfs_idx = sec0.find(b"PFS0")
    if pfs_idx == -1:
        raise ValueError("Could not locate ExeFS PFS0 inside ns NCA")

    pfs = sec0[pfs_idx:]
    _, count, str_sz, _ = struct.unpack_from("<4sIII", pfs, 0)
    str_base = 16 + count * 24
    data_base = str_base + str_sz

    nso: bytes | None = None
    for i in range(count):
        off, sz, name_off, _ = struct.unpack_from("<QQII", pfs, 16 + i * 24)
        end = pfs.index(b"\x00", str_base + name_off)
        if pfs[str_base + name_off : end] == b"main":
            nso = pfs[data_base + off : data_base + off + sz]
            break

    if nso is None or nso[:4] != b"NSO0":
        raise ValueError("Could not locate valid main NSO0 inside ns ExeFS")

    flags = struct.unpack_from("<I", nso, 0x0C)[0]
    fo0, _mo0, ds0 = struct.unpack_from("<III", nso, 0x10)
    fo1, mo1, ds1 = struct.unpack_from("<III", nso, 0x20)
    cs0, cs1 = struct.unpack_from("<II", nso, 0x60)

    text = _lz4_decompress_block(nso[fo0 : fo0 + cs0], ds0) if (flags & 1) else nso[fo0 : fo0 + cs0]
    rodata = _lz4_decompress_block(nso[fo1 : fo1 + cs1], ds1) if (flags & 2) else nso[fo1 : fo1 + cs1]
    return text, mo1, rodata


def extract_delivery_hmac_keys(
    firmware_path: Path,
    prod_keys: dict[str, bytes],
) -> tuple[bytes, bytes]:
    """Return (system_delivery_info_hmac_key, application_delivery_info_hmac_key) from Switch firmware."""
    ns_raw = _load_ns_nca(firmware_path, prod_keys["header_key"])
    text, ro_vaddr, rodata = _extract_main_nso(ns_raw, prod_keys)

    sys_key: bytes | None = None
    app_key: bytes | None = None
    ordered_keys: list[bytes] = []

    for pc in range(0, len(text) - 4, 4):
        if struct.unpack_from("<I", text, pc)[0] != _MOV_W3_E0:
            continue

        lo = max(0, pc - 32)
        hi = min(len(text), pc + 32)
        window = [struct.unpack_from("<I", text, a)[0] for a in range(lo, hi, 4)]
        if _MOV_W1_20 not in window or _MOV_W5_20 not in window:
            continue

        # Resolve ADRP xR + ADD x4, xR, #imm12 pointing to the 32-byte key in .rodata
        pages: dict[int, int] = {}
        target: int | None = None
        for a in range(max(0, pc - 48), min(len(text), pc + 24), 4):
            w = struct.unpack_from("<I", text, a)[0]
            if (w & 0x9F000000) == 0x90000000:  # ADRP xRd, page
                rd = w & 0x1F
                imm = (((w >> 5) & 0x7FFFF) << 2) | ((w >> 29) & 3)
                if imm & (1 << 20):
                    imm -= 1 << 21
                pages[rd] = ((a & ~0xFFF) + (imm << 12)) & 0xFFFFFFFFFFFFFFFF
            elif (w & 0xFFC0001F) == 0x91000004:  # ADD x4, xRn, #imm12
                rn = (w >> 5) & 0x1F
                if rn in pages:
                    target = pages[rn] + ((w >> 10) & 0xFFF)
                    break

        if target is None or not (ro_vaddr <= target <= ro_vaddr + len(rodata) - 32):
            continue

        key = rodata[target - ro_vaddr : target - ro_vaddr + 32]
        if key not in ordered_keys:
            ordered_keys.append(key)

        # Classify via Verify*DeliveryInfo's HOS result code immediately following the HMAC check
        for a in range(pc, min(len(text), pc + 0x70), 4):
            w = struct.unpack_from("<I", text, a)[0]
            if (w & 0xFFE00000) == 0x52800000:  # MOVZ Wd, #imm16
                imm16 = (w >> 5) & 0xFFFF
                if imm16 == _RES_INVALID_SYS_HMAC_LO:
                    sys_key = key
                elif imm16 == _RES_INVALID_APP_HMAC_LO:
                    app_key = key

    if sys_key is None or app_key is None:
        if len(ordered_keys) == 2:
            sys_key, app_key = ordered_keys[0], ordered_keys[1]
        else:
            raise RuntimeError("Could not locate ns delivery HMAC keys inside firmware")

    logger.debug("Extracted ns delivery HMAC keys from %s", firmware_path)
    return sys_key, app_key
