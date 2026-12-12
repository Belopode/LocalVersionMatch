"""NIM Local Contents Delivery server (TCP 55556)."""

from __future__ import annotations

import logging
import struct
import time

import trio

from .nsp import UpdatePackage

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
