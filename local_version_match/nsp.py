"""Update NSP indexing and NCA metadata extraction."""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import struct
from pathlib import Path
from typing import BinaryIO

from Crypto.Cipher import AES
from Crypto.Util import Counter

logger = logging.getLogger("local_version_match")

_KEY_AREA_TYPES = {0: "application", 1: "ocean", 2: "system"}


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
        cnmt_bin = _extract_cnmt_binary(cnmt_raw, prod_keys)
        patch_tid, version, ctype, _, ext_hdr_sz, content_cnt = struct.unpack_from("<QIBBHH", cnmt_bin, 0)
        if ctype != 0x81:
            raise ValueError(f"Expected Patch CNMT (0x81), got 0x{ctype:02x}")

        orig_id, req_sys_ver, _ = struct.unpack_from("<QII", cnmt_bin, 0x20)

        control_cid: bytes | None = None
        total_size = cnmt_entry.size
        c_off = 0x20 + ext_hdr_sz
        for i in range(content_cnt):
            pci = cnmt_bin[c_off + i * 0x38 : c_off + (i + 1) * 0x38]
            cid = pci[32:48]
            sz_lo, sz_hi = struct.unpack_from("<IH", pci, 48)
            sz = sz_lo | (sz_hi << 32)
            if cid in contents:
                if contents[cid].size != sz:
                    raise ValueError(f"NCA size mismatch for {cid.hex()}: CNMT={sz}, NSP={contents[cid].size}")
                total_size += sz
                if pci[54] == 3:  # Control NCA
                    control_cid = cid

        display_version = "0.0.0"
        nacp_3028 = 0
        if control_cid is not None:
            ctrl_ent = contents[control_cid]
            fh.seek(ctrl_ent.offset)
            try:
                nacp = _extract_nacp_from_romfs(_decrypt_nca_section0(fh.read(ctrl_ent.size), prod_keys))
                if nacp is not None:
                    display_version = nacp[0x3060:0x3070].split(b"\x00", 1)[0].decode("utf-8", errors="replace")
                    nacp_3028 = struct.unpack_from("<I", nacp, 0x3028)[0]
            except Exception as exc:
                logger.warning("Could not parse Control NACP (%s); continuing with fallback metadata", exc)

    # 16-byte NcmContentMetaKey and 56-byte NcmPackagedContentInfo for the .cnmt.nca
    meta_key = struct.pack("<QIBB2s", patch_tid, version, ctype, 0, b"\x00\x00")
    meta_info = cnmt_sha256 + cnmt_cid + struct.pack(
        "<IHBB", cnmt_entry.size & 0xFFFFFFFF, (cnmt_entry.size >> 32) & 0xFFFF, 0, 0
    )

    return UpdatePackage(
        nsp_path=nsp_path,
        application_id=orig_id,
        patch_title_id=patch_tid,
        version=version,
        content_meta_type=ctype,
        required_system_version=req_sys_ver,
        display_version=display_version,
        nacp_3028=nacp_3028,
        total_delivery_size=total_size,
        meta_key=meta_key,
        meta_packaged_info=meta_info,
        contents=contents,
        tickets=tickets,
    )
