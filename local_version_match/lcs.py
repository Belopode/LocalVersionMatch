"""qlaunch LCS control channel client (TCP 55555) for sending and dumping updates."""

from __future__ import annotations

import dataclasses
import logging
import socket
import struct
from collections.abc import Awaitable, Callable

import trio

from .delivery import (
    APP_DELIVERY_FLAGS_HAS_PATCH,
    DEFAULT_SYSTEM_VERSION,
    build_application_delivery_info_raw,
    build_receiver_application_delivery_info,
    build_system_delivery_info,
)
from .nim import DumpedUpdate, NimDeliveryServer, recv_exact
from .nsp import UpdatePackage

logger = logging.getLogger("local_version_match")

LCS_CTRL_PORT = 55555
LCS_PROTOCOL_VERSION = 0x13  # major 1, minor 3


@dataclasses.dataclass(frozen=True)
class AppAnnouncement:
    application_id: int
    display_version: str = "0.0.0"
    nacp_3028: int = 0
    total_delivery_size: int = 0


def lcs_header(msg_type: int, body_len: int) -> bytes:
    """Build the 8-byte big-endian LCS framing header (flags=0x10, msg_type, reserved, body_len)."""
    return struct.pack(">BBHI", 0x10, msg_type, 0, body_len)


def build_client_info_packet(
    msg_type: int,
    nickname: str,
    sys_delivery_info: bytes,
    app_delivery_info: bytes,
    app: AppAnnouncement | UpdatePackage,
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

    disp_ver = app.display_version.encode("utf-8")[:16].ljust(16, b"\x00")
    app_meta = struct.pack(
        "<QIIQ16s88s",
        app.application_id,
        app.nacp_3028,
        0,
        app.total_delivery_size,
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


def _msg_receiver_ready(status: int = 2) -> bytes:
    body = struct.pack("<B7s", status, b"\x00" * 7)
    return lcs_header(0x17, len(body)) + body


def _parse_msg09_required_system_version(body: bytes, application_id: int) -> int:
    """Extract the highest required_system_version for `application_id` from an LCS 0x09 roster."""
    if len(body) < 8:
        return 0
    app_count = body[0]
    off = 8
    max_req = 0
    for _ in range(app_count):
        if off + 0x88 > len(body):
            break
        delivery_count = body[off]
        off += 0x88
        for _ in range(delivery_count):
            if off + 0x100 > len(body):
                return max_req
            app_id = struct.unpack_from("<Q", body, off + 0x08)[0]
            req_sys_ver = struct.unpack_from("<I", body, off + 0x18)[0]
            if app_id == application_id and req_sys_ver > max_req:
                max_req = req_sys_ver
            off += 0x100
    return max_req


async def _handle_common_lcs_msg(
    stream: trio.SocketStream,
    msg_type: int,
    body: bytes,
    *,
    nickname: str,
    sys_delivery_info: bytes,
    app_delivery_info: bytes,
    app: AppAnnouncement | UpdatePackage,
    step_index: int,
) -> bool:
    """Handle LCS handshake messages shared by sender and receiver roles. Returns True if handled."""
    if msg_type == 0x08:  # Join rejected / kicked
        reason = body[0] if body else -1
        raise RuntimeError(f"Console rejected or closed session (reason={reason})")

    if msg_type == 0x0B:  # Host handover (triggered if pc.system_version > console.system_version)
        raise RuntimeError(
            "Console requested LDN host handover (msg 0x0b) — advertised system version is higher than console firmware"
        )

    if msg_type == 0x0A:  # User pressed Start Session -> refresh our client info (0x18)
        logger.info("Console started session")
        pkt = build_client_info_packet(
            0x18, nickname, sys_delivery_info, app_delivery_info, app, step_index=step_index
        )
        await stream.send_all(pkt)
        return True

    if msg_type == 0x0C:  # System update check -> status 2 (no sysupdate needed)
        await stream.send_all(_msg_sysupdate_reply(2))
        return True

    if msg_type == 0x0E:  # Unexpected sysupdate offer -> decline gracefully
        body_0f = struct.pack("<B3s", 2, b"\x00\x00\x00") + sys_delivery_info
        await stream.send_all(lcs_header(0x0F, len(body_0f)) + body_0f)
        return True

    if msg_type == 0x10:  # Unexpected sysupdate ack
        body_11 = struct.pack("<B3s", 2, b"\x00\x00\x00") + b"\x00" * 0x100
        await stream.send_all(lcs_header(0x11, len(body_11)) + body_11)
        return True

    if msg_type == 0x12:  # Storage / readiness check -> status 2 (OK)
        await stream.send_all(_msg_ready_reply(2))
        return True

    return False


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
    """Connect to the Switch LCS host on TCP 55555 and drive an outbound update transfer."""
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
            elif await _handle_common_lcs_msg(
                stream,
                msg_type,
                body,
                nickname=nickname,
                sys_delivery_info=sys_delivery_info,
                app_delivery_info=app_delivery_info,
                app=pkg,
                step_index=step_index,
            ):
                continue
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


PatchDownloader = Callable[[str, list[bytes]], Awaitable[DumpedUpdate]]


async def run_lcs_receiver(
    *,
    host_ip: str,
    nickname: str,
    application_id: int,
    sys_hmac_key: bytes,
    app_hmac_key: bytes,
    download_patch: PatchDownloader,
    system_version: int = DEFAULT_SYSTEM_VERSION,
    ctrl_port: int = LCS_CTRL_PORT,
) -> DumpedUpdate:
    """Connect to the Switch LCS host as a v0 receiver and dump its installed update."""
    current_sys_ver = system_version
    sys_delivery_info = build_system_delivery_info(sys_hmac_key, system_version=current_sys_ver)
    app_ann = AppAnnouncement(application_id=application_id)
    app_info = build_receiver_application_delivery_info(app_hmac_key, application_id)
    dumped: DumpedUpdate | None = None

    stream = await trio.open_tcp_stream(host_ip, ctrl_port)
    async with stream:
        join_pkt = build_client_info_packet(
            0x05, nickname, sys_delivery_info, app_info, app_ann, step_index=0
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
                logger.info(
                    'Joined lobby as "%s" (dumping 0x%016x) — press "Start Session" on console',
                    nickname,
                    application_id,
                )
            elif msg_type == 0x09:  # Lobby roster: match host app's required_system_version (<= host FW)
                req_ver = _parse_msg09_required_system_version(body, application_id)
                if req_ver > current_sys_ver:
                    current_sys_ver = req_ver
                    sys_delivery_info = build_system_delivery_info(sys_hmac_key, system_version=current_sys_ver)
                    logger.debug("Adjusted receiver system_version to 0x%08x from host roster", current_sys_ver)
            elif await _handle_common_lcs_msg(
                stream,
                msg_type,
                body,
                nickname=nickname,
                sys_delivery_info=sys_delivery_info,
                app_delivery_info=app_info,
                app=app_ann,
                step_index=step_index,
            ):
                continue
            elif msg_type == 0x14:  # Role notice (receiver waits for 0x16 carrying sender IP + meta_keys)
                role = body[0] if body else -1
                if role == 1:
                    raise RuntimeError("Console assigned sender role — it may not have an update installed")
            elif msg_type == 0x16:  # Receiver transfer start
                # Layout: [role:1][0x04,0x14:2][flags:1][meta_count:1][pad:3]
                #         [sender_ip:4][recv_ip:4][app_id:8BE][meta_keys:16*meta_count]
                if len(body) < 24:
                    raise ValueError(f"Short LCS 0x16 message ({len(body)} bytes)")
                meta_count = body[4]
                if meta_count < 1 or len(body) < 24 + meta_count * 16:
                    raise ValueError(f"Invalid LCS 0x16 meta_count={meta_count} (len={len(body)})")
                sender_ip = socket.inet_ntoa(body[8:12])
                meta_keys = [body[24 + i * 16 : 40 + i * 16] for i in range(meta_count)]

                # Acknowledge readiness (0x17), then pull NCAs from the console's NIM server (TCP 55556)
                await stream.send_all(_msg_receiver_ready(2))
                logger.info("Pulling update from %s:%d (%d meta key(s)) ...", sender_ip, 55556, meta_count)
                dumped = await download_patch(sender_ip, meta_keys)

                # Report the dumped patch version in 0x18 so the host closes cleanly with 0x1C
                step_index += 1
                app_ann = AppAnnouncement(
                    application_id=dumped.application_id,
                    display_version=dumped.display_version,
                    nacp_3028=dumped.nacp_3028,
                    total_delivery_size=dumped.total_size,
                )
                app_info = build_application_delivery_info_raw(
                    app_hmac_key,
                    application_id=dumped.application_id,
                    version=dumped.version,
                    required_system_version=dumped.required_system_version,
                    flags=APP_DELIVERY_FLAGS_HAS_PATCH,
                )
                pkt = build_client_info_packet(
                    0x18, nickname, sys_delivery_info, app_info, app_ann, step_index=step_index
                )
                await stream.send_all(pkt)
            elif msg_type == 0x1C:  # Session complete
                logger.info("Console closed transfer session cleanly")
                break

    if dumped is None:
        raise RuntimeError(
            f"Session ended without a transfer (does the console have an update installed for 0x{application_id:016x}?)"
        )
    return dumped
