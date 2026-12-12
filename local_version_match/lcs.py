"""qlaunch LCS control channel client (TCP 55555)."""

from __future__ import annotations

import logging
import struct

import trio

from .nim import NimDeliveryServer, recv_exact
from .nsp import UpdatePackage

logger = logging.getLogger("local_version_match")

LCS_CTRL_PORT = 55555
LCS_PROTOCOL_VERSION = 0x13  # major 1, minor 3


def lcs_header(msg_type: int, body_len: int) -> bytes:
    """Build the 8-byte big-endian LCS framing header (flags=0x10, msg_type, reserved, body_len)."""
    return struct.pack(">BBHI", 0x10, msg_type, 0, body_len)


def build_client_info_packet(
    msg_type: int,
    nickname: str,
    sys_delivery_info: bytes,
    app_delivery_info: bytes,
    pkg: UpdatePackage,
    *,
    step_index: int = 0,
) -> bytes:
    """Build msg 0x05 (initial Join) or msg 0x18 (status refresh)."""
    if msg_type not in (0x05, 0x18):
        raise ValueError(f"Unsupported client info msg_type: 0x{msg_type:02x}")
    if len(sys_delivery_info) != 0x100 or len(app_delivery_info) != 0x100:
        raise ValueError("DeliveryInfo buffers must be 0x100 bytes")

    nick_raw = nickname.encode("utf-8")[:0x80]
    nick_padded = nick_raw + b"\x00" * (0x81 - len(nick_raw))
    fixed_body = (
        struct.pack("<BBB", LCS_PROTOCOL_VERSION, 1, step_index)
        + nick_padded
        + b"\x00\x00\x00\x00"
        + sys_delivery_info
    )

    disp_ver = pkg.display_version.encode("utf-8")[:16].ljust(16, b"\x00")
    app_meta = struct.pack(
        "<QIIQ16s88s",
        pkg.application_id,
        pkg.nacp_3028,
        0,
        pkg.total_delivery_size,
        disp_ver,
        b"\x00" * 88,
    )
    app_hdr = struct.pack("<B7s", 1, b"\x00" * 7) + app_meta
    body = fixed_body + app_hdr + app_delivery_info
    return lcs_header(msg_type, len(body)) + body


def _msg_sysupdate_reply(status: int = 2) -> bytes:
    body = struct.pack("<B3s", status, b"\x00\x00\x00") + b"\x00" * 0x100
    return lcs_header(0x0D, len(body)) + body


def _msg_ready_reply(status: int = 2) -> bytes:
    body = struct.pack("<BB6s", status, 0, b"\x00" * 6)
    return lcs_header(0x13, len(body)) + body


def _msg_sender_ready(meta_keys: list[bytes]) -> bytes:
    body = struct.pack("<BB6s", 2, len(meta_keys), b"\x00" * 6) + b"".join(meta_keys)
    return lcs_header(0x15, len(body)) + body


async def run_lcs_client(
    *,
    host_ip: str,
    nickname: str,
    sys_delivery_info: bytes,
    app_delivery_info: bytes,
    pkg: UpdatePackage,
    nim_server: NimDeliveryServer,
    ctrl_port: int = LCS_CTRL_PORT,
) -> None:
    """Connect to the Switch LCS host on TCP 55555 and drive the transfer handshake."""
    stream = await trio.open_tcp_stream(host_ip, ctrl_port)
    async with stream:
        join_pkt = build_client_info_packet(
            0x05, nickname, sys_delivery_info, app_delivery_info, pkg, step_index=0
        )
        await stream.send_all(join_pkt)
        step_index = 0

        while True:
            try:
                hdr = await recv_exact(stream, 8)
            except EOFError:
                break

            _, msg_type, _, body_len = struct.unpack(">BBHI", hdr)
            body = await recv_exact(stream, body_len) if body_len > 0 else b""
            logger.debug("LCS <- 0x%02x (%d bytes)", msg_type, body_len)

            if msg_type == 0x07:  # Join accepted
                logger.info('Joined lobby as "%s" (v%s) — press "Start Session" on console', nickname, pkg.display_version)

            elif msg_type == 0x08:  # Join rejected / kicked
                reason = body[0] if body else -1
                raise RuntimeError(f"Console rejected or closed session (reason={reason})")

            elif msg_type == 0x0A:  # User pressed Start Session -> send 0x18 refresh
                logger.info("Console started session")
                pkt = build_client_info_packet(
                    0x18, nickname, sys_delivery_info, app_delivery_info, pkg, step_index=step_index
                )
                await stream.send_all(pkt)

            elif msg_type == 0x0C:  # System update check -> status 2 (no sysupdate)
                await stream.send_all(_msg_sysupdate_reply(2))

            elif msg_type == 0x0E:  # Unexpected sysupdate offer
                body_0f = struct.pack("<B3s", 2, b"\x00\x00\x00") + sys_delivery_info
                await stream.send_all(lcs_header(0x0F, len(body_0f)) + body_0f)

            elif msg_type == 0x10:
                body_11 = struct.pack("<B3s", 2, b"\x00\x00\x00") + b"\x00" * 0x100
                await stream.send_all(lcs_header(0x11, len(body_11)) + body_11)

            elif msg_type == 0x12:  # Storage / readiness check -> status 2 (OK)
                await stream.send_all(_msg_ready_reply(2))

            elif msg_type == 0x14:  # Transfer start: role 1 = sender, role 2 = receiver
                if len(body) < 24:
                    raise ValueError(f"Short LCS 0x14 message ({len(body)} bytes)")
                role = body[0]
                if role != 1:
                    logger.warning("Console assigned role=%d (not sender) — it may already have >= v%d", role, pkg.version)
                    continue

                # Announce our Patch ContentMetaKey (0x15) and wait for NIM TCP 55556 to finish
                nim_server.transfer_done = trio.Event()
                await stream.send_all(_msg_sender_ready([pkg.meta_key]))
                logger.info("Transferring update over TCP %d ...", 55556)
                await nim_server.transfer_done.wait()
                step_index += 1
                pkt = build_client_info_packet(
                    0x18, nickname, sys_delivery_info, app_delivery_info, pkg, step_index=step_index
                )
                await stream.send_all(pkt)

            elif msg_type == 0x1C:  # Session complete
                logger.info("Transfer complete — console is finishing installation")
                break
