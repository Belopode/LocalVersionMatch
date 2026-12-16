"""Update NSP indexing and NCA metadata extraction."""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import os
import struct
from pathlib import Path
from typing import BinaryIO

from Crypto.Cipher import AES
from Crypto.Util import Counter

logger = logging.getLogger("local_version_match")

_KEY_AREA_TYPES = {0: "application", 1: "ocean", 2: "system"}
CONTENT_TYPE_CONTROL = 3
CONTENT_TYPE_DELTA = 6


def load_keyfile(path: Path) -> dict[str, bytes]:
    """Load key = hex pairs from a Switch keyfile."""
    keys: dict[str, bytes] = {}
    with path.expanduser().open("r", encoding="utf-8") as fh:
        for line in fh:
            line = line.strip()
            if not line or line.startswith("#") or "=" not in line:
                continue
            name, value = line.split("=", 1)
            keys[name.strip()] = bytes.fromhex(value.strip())
    return keys


def _nintendo_xts_decrypt(key: bytes, data: bytes, start_sector: int = 0, sector_size: int = 0x200) -> bytes:
    """Decrypt NCA header sectors using Nintendo's big-endian sector-tweak AES-XTS."""
    ecb1 = AES.new(key[:16], AES.MODE_ECB)
    ecb2 = AES.new(key[16:32], AES.MODE_ECB)
    out = bytearray()
    for i in range(len(data) // sector_size):
        tweak = bytearray(ecb2.encrypt(struct.pack(">QQ", 0, start_sector + i)))
        block = data[i * sector_size : (i + 1) * sector_size]
        for j in range(0, sector_size, 16):
            blk = bytes(a ^ b for a, b in zip(block[j : j + 16], tweak))
            dec = ecb1.decrypt(blk)
            out.extend(a ^ b for a, b in zip(dec, tweak))
            # Multiply tweak by x in GF(2^128)
            carry = 0
            for k in range(16):
                nc = (tweak[k] >> 7) & 1
                tweak[k] = ((tweak[k] << 1) | carry) & 0xFF
                carry = nc
            if carry:
                tweak[0] ^= 0x87
    return bytes(out)


def _decrypt_nca_section0(nca_bytes: bytes, prod_keys: dict[str, bytes]) -> bytes:
    """Decrypt section 0 of an NCA3 (ExeFS or RomFS) using prod.keys."""
    hdr = _nintendo_xts_decrypt(prod_keys["header_key"], nca_bytes[:0xC00], 0)
    if hdr[0x200:0x204] != b"NCA3":
        raise ValueError(f"Expected NCA3 header, got {hdr[0x200:0x204]!r}")

    # Master key generation is stored in 0x206 (legacy) or 0x220 (HOS 3.0.1+)
    key_gen = max(hdr[0x206], hdr[0x220])
    key_idx = key_gen - 1 if key_gen > 0 else 0
    ka_name = _KEY_AREA_TYPES[hdr[0x207]]
    kak = prod_keys[f"key_area_key_{ka_name}_{key_idx:02x}"]

    # Slot 2 of the decrypted key area holds the section AES-CTR key
    key_area = AES.new(kak, AES.MODE_ECB).decrypt(hdr[0x300:0x340])
    ctr_key = key_area[0x20:0x30]

    s_start, s_end = struct.unpack_from("<II", hdr, 0x240)
    s_off, s_sz = s_start * 0x200, (s_end - s_start) * 0x200
    upper_ctr = hdr[0x400 + 0x140 : 0x400 + 0x148][::-1]
    init_val = int.from_bytes(upper_ctr + struct.pack(">Q", s_off >> 4), "big")
    ctr = Counter.new(128, initial_value=init_val)
    return AES.new(ctr_key, AES.MODE_CTR, counter=ctr).decrypt(nca_bytes[s_off : s_off + s_sz])


def _extract_nacp_from_romfs(romfs_section: bytes) -> bytes | None:
    """Locate control.nacp (0x4000 bytes) inside a decrypted RomFS section."""
    idx = romfs_section.find(b"control.nacp")
    if idx < 0x20:
        return None
    if struct.unpack_from("<I", romfs_section, idx - 4)[0] != len(b"control.nacp"):
        return None
    data_off, data_size = struct.unpack_from("<QQ", romfs_section, idx - 0x18)
    if data_size != 0x4000:
        return None

    for pos in range(0, len(romfs_section) - 0x50 + 1, 0x1000):
        if struct.unpack_from("<Q", romfs_section, pos)[0] == 0x50:
            file_data_off = struct.unpack_from("<Q", romfs_section, pos + 0x48)[0]
            start = pos + file_data_off + data_off
            if start + 0x4000 <= len(romfs_section):
                return romfs_section[start : start + 0x4000]
    return None


@dataclasses.dataclass(frozen=True)
class NspFileEntry:
    name: str
    offset: int
    size: int


@dataclasses.dataclass(frozen=True)
class CnmtContentEntry:
    sha256: bytes
    content_id: bytes
    size: int
    content_type: int


@dataclasses.dataclass(frozen=True)
class CnmtMeta:
    patch_title_id: int
    application_id: int
    version: int
    content_meta_type: int
    required_system_version: int
    contents: tuple[CnmtContentEntry, ...]


@dataclasses.dataclass(frozen=True)
class UpdatePackage:
    nsp_path: Path
    application_id: int
    patch_title_id: int
    version: int
    content_meta_type: int
    required_system_version: int
    display_version: str
    nacp_3028: int
    total_delivery_size: int
    meta_key: bytes
    meta_packaged_info: bytes
    contents: dict[bytes, NspFileEntry]
    tickets: dict[bytes, tuple[bytes, bytes]]

    def open_nsp(self) -> BinaryIO:
        return self.nsp_path.open("rb")


def _extract_cnmt_binary(cnmt_nca_raw: bytes, prod_keys: dict[str, bytes]) -> bytes:
    sec0 = _decrypt_nca_section0(cnmt_nca_raw, prod_keys)
    pfs_idx = sec0.find(b"PFS0")
    if pfs_idx == -1:
        raise ValueError("Could not locate inner PFS0 inside .cnmt.nca")
    pfs = sec0[pfs_idx:]
    _, count, str_sz, _ = struct.unpack_from("<4sIII", pfs, 0)
    str_base = 16 + count * 24
    data_base = str_base + str_sz
    for i in range(count):
        poff, psz, name_off, _ = struct.unpack_from("<QQII", pfs, 16 + i * 24)
        end = pfs.index(b"\x00", str_base + name_off)
        name = pfs[str_base + name_off : end].decode("utf-8")
        if name.endswith(".cnmt"):
            return pfs[data_base + poff : data_base + poff + psz]
    raise ValueError("Could not locate .cnmt inside .cnmt.nca")


def parse_cnmt_nca(cnmt_raw: bytes, prod_keys: dict[str, bytes]) -> CnmtMeta:
    """Decrypt and parse a Patch .cnmt.nca (content_meta_type 0x81)."""
    cnmt_bin = _extract_cnmt_binary(cnmt_raw, prod_keys)
    # CNMT header (0x20 bytes): title_id, version, content_meta_type, pad, ext_hdr_size, content_count
    patch_tid, version, ctype, _, ext_hdr_sz, content_cnt = struct.unpack_from("<QIBBHH", cnmt_bin, 0)
    if ctype != 0x81:
        raise ValueError(f"Expected Patch CNMT (0x81), got 0x{ctype:02x}")

    # Patch extended header (at +0x20): base application_id, required_system_version
    orig_id, req_sys_ver, _ = struct.unpack_from("<QII", cnmt_bin, 0x20)
    entries: list[CnmtContentEntry] = []
    c_off = 0x20 + ext_hdr_sz
    # Each NcmPackagedContentInfo entry is 0x38 bytes: sha256[32] + cid[16] + size[6] + type[1] + id_offset[1]
    for i in range(content_cnt):
        pci = cnmt_bin[c_off + i * 0x38 : c_off + (i + 1) * 0x38]
        sz_lo, sz_hi = struct.unpack_from("<IH", pci, 48)
        entries.append(
            CnmtContentEntry(
                sha256=pci[:32],
                content_id=pci[32:48],
                size=sz_lo | (sz_hi << 32),
                content_type=pci[54],
            )
        )

    return CnmtMeta(
        patch_title_id=patch_tid,
        application_id=orig_id,
        version=version,
        content_meta_type=ctype,
        required_system_version=req_sys_ver,
        contents=tuple(entries),
    )


def read_nca_rights_id(nca_path: Path, prod_keys: dict[str, bytes]) -> bytes | None:
    """Return the 16-byte RightsId of an NCA if titlekey-encrypted, or None for standard crypto."""
    with nca_path.open("rb") as fh:
        raw_hdr = fh.read(0x400)
    if len(raw_hdr) < 0x400:
        return None
    hdr = _nintendo_xts_decrypt(prod_keys["header_key"], raw_hdr, 0)
    if hdr[0x200:0x204] != b"NCA3":
        return None
    # Non-zero RightsId at +0x230 indicates the NCA requires a common ticket (.tik + .cert)
    rights_id = hdr[0x230:0x240]
    return rights_id if any(rights_id) else None


def read_control_nacp_metadata(ctrl_raw: bytes, prod_keys: dict[str, bytes]) -> tuple[str, int, str]:
    """Extract (display_version, nacp_3028, title_name) from a Control NCA's control.nacp."""
    try:
        nacp = _extract_nacp_from_romfs(_decrypt_nca_section0(ctrl_raw, prod_keys))
        if nacp is not None:
            disp = nacp[0x3060:0x3070].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            nacp_3028 = struct.unpack_from("<I", nacp, 0x3028)[0]
            title_name = ""
            # NACP starts with 16 language entries (0x300 bytes each; index 0 = American English)
            for i in range(16):
                entry = nacp[i * 0x300 : i * 0x300 + 0x200].split(b"\x00", 1)[0].decode("utf-8", errors="replace").strip()
                if entry:
                    title_name = entry
                    break
            return disp, nacp_3028, title_name
    except Exception as exc:
        logger.warning("Could not parse Control NACP (%s); continuing with fallback metadata", exc)
    return "0.0.0", 0, ""


def _restore_sudo_ownership(path: Path) -> None:
    """When invoked via sudo, hand ownership of generated files back to the calling user."""
    uid_str, gid_str = os.environ.get("SUDO_UID"), os.environ.get("SUDO_GID")
    if uid_str and gid_str:
        try:
            os.chown(path, int(uid_str), int(gid_str))
        except OSError:
            pass


def write_nsp(output_path: Path, files: list[tuple[str, Path]]) -> None:
    """Pack named files from disk into a standard PFS0 (.nsp) container by streaming."""
    output_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = output_path.with_suffix(output_path.suffix + ".part")

    # Build PFS0 file table and NUL-terminated string table
    strtab = bytearray()
    entries: list[tuple[int, int, int]] = []
    data_offset = 0
    for name, path in files:
        size = path.stat().st_size
        name_off = len(strtab)
        strtab.extend(name.encode("utf-8") + b"\x00")
        entries.append((data_offset, size, name_off))
        data_offset += size

    # Pad string table so the PFS0 data region starts on a 16-byte boundary
    header_len = 16 + len(entries) * 24 + len(strtab)
    strtab.extend(b"\x00" * ((-header_len) & 0xF))

    try:
        with tmp_path.open("wb") as out:
            out.write(struct.pack("<4sIII", b"PFS0", len(entries), len(strtab), 0))
            for off, size, name_off in entries:
                out.write(struct.pack("<QQII", off, size, name_off, 0))
            out.write(strtab)
            for _, path in files:
                with path.open("rb") as src:
                    while chunk := src.read(256 * 1024):
                        out.write(chunk)
        os.replace(tmp_path, output_path)
        _restore_sudo_ownership(output_path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def load_update_nsp(nsp_path: Path, prod_keys: dict[str, bytes]) -> UpdatePackage:
    """Index an official Switch Update NSP and extract CNMT/NACP delivery metadata."""
    nsp_path = nsp_path.expanduser()
    if not nsp_path.is_file():
        raise FileNotFoundError(f"NSP not found: {nsp_path}")

    with nsp_path.open("rb") as fh:
        magic, count, str_sz, _ = struct.unpack("<4sIII", fh.read(16))
        if magic != b"PFS0":
            raise ValueError(f"Not a valid PFS0/NSP archive: {nsp_path}")
        raw_entries = [struct.unpack("<QQII", fh.read(24)) for _ in range(count)]
        strtab = fh.read(str_sz)
        data_start = 16 + count * 24 + str_sz

        cnmt_entry: NspFileEntry | None = None
        contents: dict[bytes, NspFileEntry] = {}
        tik_files: dict[str, bytes] = {}
        cert_files: dict[str, bytes] = {}

        # Index PFS0 entries by byte offset so NCAs can be streamed straight from disk
        for off, sz, name_off, _ in raw_entries:
            end = strtab.index(b"\x00", name_off)
            name = strtab[name_off:end].decode("utf-8")
            entry = NspFileEntry(name=name, offset=data_start + off, size=sz)
            if name.endswith(".cnmt.nca") and len(name) == 41:
                cnmt_entry = entry
                contents[bytes.fromhex(name[:32])] = entry
            elif name.endswith(".nca") and len(name) == 36:
                contents[bytes.fromhex(name[:32])] = entry
            elif name.endswith(".tik"):
                fh.seek(entry.offset)
                tik_files[name[:-4]] = fh.read(entry.size)
            elif name.endswith(".cert"):
                fh.seek(entry.offset)
                cert_files[name[:-5]] = fh.read(entry.size)

        if cnmt_entry is None:
            raise ValueError("No .cnmt.nca found inside NSP")

        # Map each ticket's 16-byte rights_id (at +0x2A0) to its (tik, cert) pair
        tickets: dict[bytes, tuple[bytes, bytes]] = {}
        for stem, tik_data in tik_files.items():
            if len(tik_data) < 0x2B0:
                continue
            rights_id = tik_data[0x2A0:0x2B0]
            cert_data = cert_files.get(stem) or (
                next(iter(cert_files.values())) if len(cert_files) == 1 else None
            )
            if cert_data is None:
                raise ValueError(f"Missing .cert for ticket {stem}.tik")
            tickets[rights_id] = (tik_data, cert_data)

        fh.seek(cnmt_entry.offset)
        cnmt_raw = fh.read(cnmt_entry.size)
        cnmt_sha256 = hashlib.sha256(cnmt_raw).digest()
        cnmt_cid = bytes.fromhex(cnmt_entry.name[:32])
        if cnmt_sha256[:16] != cnmt_cid:
            raise ValueError("CNMT NCA SHA-256 prefix does not match its content ID")

        # Parse Patch CNMT (type 0x81) to get base AppID, version, and included NCA list
        meta = parse_cnmt_nca(cnmt_raw, prod_keys)

        control_cid: bytes | None = None
        total_size = cnmt_entry.size
        for c in meta.contents:
            if c.content_id in contents:
                if contents[c.content_id].size != c.size:
                    raise ValueError(
                        f"NCA size mismatch for {c.content_id.hex()}: CNMT={c.size}, NSP={contents[c.content_id].size}"
                    )
                total_size += c.size
                if c.content_type == CONTENT_TYPE_CONTROL:
                    control_cid = c.content_id

        display_version, nacp_3028 = "0.0.0", 0
        if control_cid is not None:
            ctrl_ent = contents[control_cid]
            fh.seek(ctrl_ent.offset)
            display_version, nacp_3028, _ = read_control_nacp_metadata(fh.read(ctrl_ent.size), prod_keys)

    # 16-byte NcmContentMetaKey and 56-byte NcmPackagedContentInfo for the .cnmt.nca
    meta_key = struct.pack("<QIBB2s", meta.patch_title_id, meta.version, meta.content_meta_type, 0, b"\x00\x00")
    meta_info = cnmt_sha256 + cnmt_cid + struct.pack(
        "<IHBB", cnmt_entry.size & 0xFFFFFFFF, (cnmt_entry.size >> 32) & 0xFFFF, 0, 0
    )

    return UpdatePackage(
        nsp_path=nsp_path,
        application_id=meta.application_id,
        patch_title_id=meta.patch_title_id,
        version=meta.version,
        content_meta_type=meta.content_meta_type,
        required_system_version=meta.required_system_version,
        display_version=display_version,
        nacp_3028=nacp_3028,
        total_delivery_size=total_size,
        meta_key=meta_key,
        meta_packaged_info=meta_info,
        contents=contents,
        tickets=tickets,
    )
