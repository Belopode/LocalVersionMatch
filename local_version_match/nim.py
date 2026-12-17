"""NIM Local Contents Delivery server & client (TCP 55556)."""

from __future__ import annotations

import dataclasses
import hashlib
import logging
import struct
import time
from pathlib import Path

import trio

from .nsp import (
    CONTENT_TYPE_CONTROL,
    CONTENT_TYPE_DELTA,
    UpdatePackage,
    parse_cnmt_nca,
    read_control_nacp_metadata,
    read_nca_rights_id,
)

logger = logging.getLogger("local_version_match")

NIM_DELIVERY_PORT = 55556
NIM_MAGIC_REQ = 0x7152444C  # b"LDRq"
NIM_MAGIC_RSP = 0x7352444C  # b"LDRs"

NIM_MSG_EXIT = 0
NIM_MSG_GET_META_PACKAGED_CONTENT_INFO = 1
NIM_MSG_GET_CONTENT = 2
NIM_MSG_GET_COMMON_TICKET = 3
NIM_MSG_UPDATE_PROGRESS = 4


async def recv_exact(stream: trio.abc.ReceiveStream, count: int) -> bytes:
    """Read exactly `count` bytes from a Trio stream or raise EOFError."""
    buf = bytearray()
    while len(buf) < count:
        chunk = await stream.receive_some(count - len(buf))
        if not chunk:
            raise EOFError(f"Connection closed after {len(buf)}/{count} bytes")
        buf.extend(chunk)
    return bytes(buf)


class NimDeliveryServer:
    """Streams official signed NCAs and common tickets to the console over TCP 55556."""

    def __init__(self, pkg: UpdatePackage):
        self.pkg = pkg
        self.transfer_done = trio.Event()
        self.bytes_sent_total = 0
        self.progress_total_size = 0

    async def handle_client(self, stream: trio.SocketStream) -> None:
        self.bytes_sent_total = 0
        t_start = time.monotonic()

        try:
            with self.pkg.open_nsp() as nsp_file:
                while True:
                    try:
                        hdr = await recv_exact(stream, 16)
                    except EOFError:
                        break

                    # 16-byte header: magic ("LDRq"/"LDRs"), msg_id, pad, meta_size, data_size
                    magic, msg_id, _, meta_size, data_size = struct.unpack("<IBBHq", hdr)
                    if magic != NIM_MAGIC_REQ or meta_size != 0:
                        raise ValueError(f"Invalid NIM header (magic=0x{magic:08x}, meta={meta_size})")

                    if msg_id == NIM_MSG_EXIT:
                        self.transfer_done.set()
                        break

                    if msg_id == NIM_MSG_GET_META_PACKAGED_CONTENT_INFO:
                        if data_size != 0x10:
                            raise ValueError(f"Bad GetMetaPackagedContentInfo size: {data_size}")
                        req_key = await recv_exact(stream, 0x10)
                        # Compare title_id + version + type (first 13 bytes), ignoring install_type/pad
                        if req_key[:13] != self.pkg.meta_key[:13]:
                            raise KeyError(f"Unknown ContentMetaKey: {req_key.hex()}")
                        rsp = struct.pack("<IBBHq", NIM_MAGIC_RSP, msg_id, 0, 0, len(self.pkg.meta_packaged_info))
                        await stream.send_all(rsp + self.pkg.meta_packaged_info)

                    elif msg_id == NIM_MSG_GET_CONTENT:
                        if data_size != 0x18:
                            raise ValueError(f"Bad GetContent size: {data_size}")
                        arg = await recv_exact(stream, 0x18)
                        entry = self.pkg.contents.get(arg[:16])
                        if entry is None:
                            raise KeyError(f"Unknown ContentId: {arg[:16].hex()}")

                        logger.info("Sending %s (%.2f MB)", entry.name, entry.size / (1024 * 1024))
                        await stream.send_all(struct.pack("<IBBHq", NIM_MAGIC_RSP, msg_id, 0, 0, entry.size))
                        await self._stream_nca(stream, nsp_file, entry.offset, entry.size, entry.name, t_start)

                    elif msg_id == NIM_MSG_GET_COMMON_TICKET:
                        if data_size != 0x10:
                            raise ValueError(f"Bad GetCommonTicket size: {data_size}")
                        rights_id = await recv_exact(stream, 0x10)
                        pair = self.pkg.tickets.get(rights_id)
                        if pair is None:
                            raise KeyError(f"Unknown RightsId: {rights_id.hex()}")
                        tik_data, cert_data = pair
                        payload = struct.pack("<II", len(tik_data), len(cert_data)) + tik_data + cert_data
                        rsp = struct.pack("<IBBHq", NIM_MAGIC_RSP, msg_id, 0, 0, len(payload))
                        await stream.send_all(rsp + payload)

                    elif msg_id == NIM_MSG_UPDATE_PROGRESS:
                        if data_size != 8:
                            raise ValueError(f"Bad UpdateProgress size: {data_size}")
                        (self.progress_total_size,) = struct.unpack("<q", await recv_exact(stream, 8))
                        await stream.send_all(struct.pack("<IBBHq", NIM_MAGIC_RSP, msg_id, 0, 0, 0))

                    else:
                        raise ValueError(f"Unsupported NIM message id: {msg_id}")
        finally:
            await stream.aclose()

    async def _stream_nca(
        self,
        stream: trio.SocketStream,
        nsp_file,
        offset: int,
        size: int,
        name: str,
        t_start: float,
    ) -> None:
        nsp_file.seek(offset)
        remaining = size
        sent = 0
        last_log = time.monotonic()

        while remaining > 0:
            data = await trio.to_thread.run_sync(
                nsp_file.read, min(256 * 1024, remaining), abandon_on_cancel=True
            )
            if not data:
                raise EOFError(f"Unexpected EOF reading {name}")
            await stream.send_all(data)
            remaining -= len(data)
            sent += len(data)
            self.bytes_sent_total += len(data)

            now = time.monotonic()
            if size >= 4 * 1024 * 1024 and (now - last_log >= 2.0 or remaining == 0):
                speed = (self.bytes_sent_total / (1024 * 1024)) / max(now - t_start, 0.001)
                logger.info(
                    "  %s: %.1f%% (%.1f/%.1f MB, %.2f MB/s)",
                    name,
                    (sent / size) * 100.0,
                    sent / (1024 * 1024),
                    size / (1024 * 1024),
                    speed,
                )
                last_log = now


@dataclasses.dataclass(frozen=True)
class DumpedUpdate:
    application_id: int
    patch_title_id: int
    version: int
    required_system_version: int
    display_version: str
    nacp_3028: int
    total_size: int
    files: tuple[tuple[str, Path], ...]
    title_name: str = ""


class NimDeliveryClient:
    """Downloads official signed NCAs and common tickets from a console's NIM server (TCP 55556)."""

    def __init__(self) -> None:
        self.bytes_received_total = 0

    async def _send_req(self, stream: trio.SocketStream, msg_id: int, payload: bytes = b"") -> None:
        hdr = struct.pack("<IBBHq", NIM_MAGIC_REQ, msg_id, 0, 0, len(payload))
        await stream.send_all(hdr + payload)

    async def _recv_rsp_header(self, stream: trio.SocketStream, expected_msg_id: int) -> int:
        hdr = await recv_exact(stream, 16)
        magic, msg_id, _, meta_size, data_size = struct.unpack("<IBBHq", hdr)
        if magic != NIM_MAGIC_RSP or msg_id != expected_msg_id or meta_size != 0 or data_size < 0:
            raise ValueError(
                f"Invalid NIM response (magic=0x{magic:08x}, id={msg_id}, expected={expected_msg_id}, size={data_size})"
            )
        return data_size

    async def _get_meta_packaged_info(self, stream: trio.SocketStream, meta_key: bytes) -> bytes:
        await self._send_req(stream, NIM_MSG_GET_META_PACKAGED_CONTENT_INFO, meta_key)
        data_size = await self._recv_rsp_header(stream, NIM_MSG_GET_META_PACKAGED_CONTENT_INFO)
        if data_size != 0x38:
            raise ValueError(f"Unexpected NcmPackagedContentInfo size: {data_size}")
        return await recv_exact(stream, 0x38)

    async def _update_progress(self, stream: trio.SocketStream, total_size: int) -> None:
        await self._send_req(stream, NIM_MSG_UPDATE_PROGRESS, struct.pack("<q", total_size))
        data_size = await self._recv_rsp_header(stream, NIM_MSG_UPDATE_PROGRESS)
        if data_size > 0:
            await recv_exact(stream, data_size)

    async def _get_common_ticket(self, stream: trio.SocketStream, rights_id: bytes) -> tuple[bytes, bytes]:
        await self._send_req(stream, NIM_MSG_GET_COMMON_TICKET, rights_id)
        data_size = await self._recv_rsp_header(stream, NIM_MSG_GET_COMMON_TICKET)
        if data_size < 8:
            raise ValueError(f"Short GetCommonTicket response: {data_size} bytes")
        raw = await recv_exact(stream, data_size)
        tik_len, cert_len = struct.unpack_from("<II", raw, 0)
        if 8 + tik_len + cert_len != data_size:
            raise ValueError(f"Malformed ticket payload ({tik_len}+{cert_len} != {data_size - 8})")
        return raw[8 : 8 + tik_len], raw[8 + tik_len : 8 + tik_len + cert_len]

    async def _get_content(
        self,
        stream: trio.SocketStream,
        content_id: bytes,
        dest_path: Path,
        expected_sha256: bytes,
        expected_size: int,
        t_start: float,
        *,
        exclude_from_progress: bool = False,
    ) -> int:
        # 24-byte GetContent payload: 16B ContentId + 1B exclude_from_progress flag + 7B pad.
        # Setting bit 0 skips adding streamed bytes to the console's on-screen progress counter.
        arg = content_id + bytes([1 if exclude_from_progress else 0]) + b"\x00" * 7
        await self._send_req(stream, NIM_MSG_GET_CONTENT, arg)
        data_size = await self._recv_rsp_header(stream, NIM_MSG_GET_CONTENT)
        if expected_size and data_size != expected_size:
            raise ValueError(f"Size mismatch for {dest_path.name}: server={data_size}, CNMT={expected_size}")

        logger.info("Downloading %s (%.2f MB)", dest_path.name, data_size / (1024 * 1024))
        hasher = hashlib.sha256()
        received = 0
        last_log = time.monotonic()

        with dest_path.open("wb") as out:
            while received < data_size:
                chunk = await stream.receive_some(min(256 * 1024, data_size - received))
                if not chunk:
                    raise EOFError(f"Connection closed after {received}/{data_size} bytes of {dest_path.name}")
                await trio.to_thread.run_sync(out.write, chunk)
                hasher.update(chunk)
                received += len(chunk)
                self.bytes_received_total += len(chunk)

                now = time.monotonic()
                if data_size >= 4 * 1024 * 1024 and (now - last_log >= 2.0 or received == data_size):
                    speed = (self.bytes_received_total / (1024 * 1024)) / max(now - t_start, 0.001)
                    logger.info(
                        "  %s: %.1f%% (%.1f/%.1f MB, %.2f MB/s)",
                        dest_path.name,
                        (received / data_size) * 100.0,
                        received / (1024 * 1024),
                        data_size / (1024 * 1024),
                        speed,
                    )
                    last_log = now

        if hasher.digest() != expected_sha256:
            raise ValueError(f"SHA-256 verification failed for {dest_path.name}")
        return received

    async def download_patch(
        self,
        host_ip: str,
        meta_keys: list[bytes],
        prod_keys: dict[str, bytes],
        work_dir: Path,
        *,
        port: int = NIM_DELIVERY_PORT,
    ) -> DumpedUpdate:
        """Connect to the console's NIM server and pull all signed NCAs + common tickets."""
        self.bytes_received_total = 0
        t_start = time.monotonic()
        work_dir.mkdir(parents=True, exist_ok=True)

        dumped_files: list[tuple[str, Path]] = []
        seen_cids: set[bytes] = set()
        seen_rights: set[bytes] = set()
        meta_parsed = None
        control_path: Path | None = None
        total_size = 0

        stream = await trio.open_tcp_stream(host_ip, port)
        async with stream:
            for meta_key in meta_keys:
                # 1. Fetch 56-byte NcmPackagedContentInfo for the Patch .cnmt.nca
                pci = await self._get_meta_packaged_info(stream, meta_key)
                cnmt_sha256 = pci[:32]
                cnmt_cid = pci[32:48]
                sz_lo, sz_hi = struct.unpack_from("<IH", pci, 48)
                cnmt_size = sz_lo | (sz_hi << 32)

                # 2. Download and parse .cnmt.nca (excluded from progress until total size is known)
                cnmt_name = f"{cnmt_cid.hex()}.cnmt.nca"
                cnmt_path = work_dir / cnmt_name
                if cnmt_cid not in seen_cids:
                    total_size += await self._get_content(
                        stream,
                        cnmt_cid,
                        cnmt_path,
                        cnmt_sha256,
                        cnmt_size,
                        t_start,
                        exclude_from_progress=True,
                    )
                    seen_cids.add(cnmt_cid)
                    dumped_files.append((cnmt_name, cnmt_path))

                meta = parse_cnmt_nca(cnmt_path.read_bytes(), prod_keys)
                if meta_parsed is None:
                    meta_parsed = meta

                # Skip DeltaFragment entries — full patch dumps only pull complete NCAs
                content_entries = [c for c in meta.contents if c.content_type != CONTENT_TYPE_DELTA]
                expected_total = sum(c.size for c in content_entries)
                await self._update_progress(stream, expected_total)

                # 3. Download each NCA and fetch its common ticket (.tik + .cert) if titlekey-encrypted
                for entry in content_entries:
                    if entry.content_id in seen_cids:
                        continue
                    nca_name = f"{entry.content_id.hex()}.nca"
                    nca_path = work_dir / nca_name
                    total_size += await self._get_content(
                        stream, entry.content_id, nca_path, entry.sha256, entry.size, t_start
                    )
                    seen_cids.add(entry.content_id)
                    dumped_files.append((nca_name, nca_path))

                    if entry.content_type == CONTENT_TYPE_CONTROL:
                        control_path = nca_path

                    rights_id = read_nca_rights_id(nca_path, prod_keys)
                    if rights_id is not None and rights_id not in seen_rights:
                        tik_data, cert_data = await self._get_common_ticket(stream, rights_id)
                        tik_name = f"{rights_id.hex()}.tik"
                        cert_name = f"{rights_id.hex()}.cert"
                        tik_path = work_dir / tik_name
                        cert_path = work_dir / cert_name
                        tik_path.write_bytes(tik_data)
                        cert_path.write_bytes(cert_data)
                        dumped_files.append((tik_name, tik_path))
                        dumped_files.append((cert_name, cert_path))
                        seen_rights.add(rights_id)
                        logger.info("Downloaded common ticket %s", tik_name)

            # 4. Signal completion so the console closes its NIM server cleanly
            await self._send_req(stream, NIM_MSG_EXIT)

        if meta_parsed is None:
            raise RuntimeError("Console did not provide any Patch ContentMetaKey")

        display_version, nacp_3028, title_name = "0.0.0", 0, ""
        if control_path is not None:
            display_version, nacp_3028, title_name = read_control_nacp_metadata(control_path.read_bytes(), prod_keys)

        return DumpedUpdate(
            application_id=meta_parsed.application_id,
            patch_title_id=meta_parsed.patch_title_id,
            version=meta_parsed.version,
            required_system_version=meta_parsed.required_system_version,
            display_version=display_version,
            nacp_3028=nacp_3028,
            total_size=total_size,
            files=tuple(dumped_files),
            title_name=title_name,
        )
