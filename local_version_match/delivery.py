"""Signed HOS SystemDeliveryInfo & ApplicationDeliveryInfo builders."""

from __future__ import annotations

import hashlib
import hmac
import struct

from .nsp import UpdatePackage

SYS_UPDATE_ID_NX = 0x0100000000000816
SYS_DELIVERY_PROTOCOL_VERSION = 1
APP_DELIVERY_PROTOCOL_VERSION = 1
# 0 keeps pc.system_version <= host.system_version so lcs::SelectHost never triggers
# host handover (msg 0x0b); dump mode raises this dynamically from the host's msg 0x09.
DEFAULT_SYSTEM_VERSION = 0


def build_system_delivery_info(
    hmac_key: bytes,
    *,
    system_version: int = DEFAULT_SYSTEM_VERSION,
    sys_update_id: int = SYS_UPDATE_ID_NX,
) -> bytes:
    """Build a 256-byte SystemDeliveryInfo (0xE0 payload + 0x20 HMAC-SHA256 verified by ns)."""
    buf = bytearray(0xE0)
    struct.pack_into("<I", buf, 0x00, SYS_DELIVERY_PROTOCOL_VERSION)
    struct.pack_into("<I", buf, 0x04, APP_DELIVERY_PROTOCOL_VERSION)
    struct.pack_into("<I", buf, 0x08, 1)  # flags: bit 0 set
    struct.pack_into("<I", buf, 0x0C, system_version)
    struct.pack_into("<Q", buf, 0x10, SYS_UPDATE_ID_NX)
    # 0xFF in +0x18/+0x19 marks system-update delivery incompatible in ns::CanDeliverSystemUpdate,
    # preventing spurious FW update prompts on both Switch 1 and Switch 2 (any firmware).
    buf[0x18] = 0xFF
    buf[0x19] = 0xFF
    buf[0x1B] = 0  # platform: 0 = Switch 1 (valid on both Switch 1 and Switch 2)
    buf[0x1C] = 1  # has_system_update
    struct.pack_into("<Q", buf, 0x20, sys_update_id)
    return bytes(buf) + hmac.new(hmac_key, bytes(buf), hashlib.sha256).digest()


# ApplicationDeliveryInfo flags (offset +0x1C), checked by ns::CanDeliverApplication:
#   bit 1  (0x00000002): local delivery enabled (required on both sender and receiver)
#   bit 28 (0x10000000): patch exists locally (set when sending, clear for a v0 receiver)
#   bit 30 (0x40000000): patch content meta present
APP_DELIVERY_FLAGS_HAS_PATCH = 0x50000002
APP_DELIVERY_FLAGS_NO_PATCH = 0x00000002


def build_application_delivery_info_raw(
    hmac_key: bytes,
    *,
    application_id: int,
    version: int,
    required_system_version: int = 0,
    flags: int = APP_DELIVERY_FLAGS_HAS_PATCH,
) -> bytes:
    """Build a 256-byte HMAC-SHA256-authenticated ApplicationDeliveryInfo struct."""
    buf = bytearray(0xE0)
    struct.pack_into("<I", buf, 0x00, APP_DELIVERY_PROTOCOL_VERSION)
    struct.pack_into("<Q", buf, 0x08, application_id)
    struct.pack_into("<I", buf, 0x10, version)
    struct.pack_into("<I", buf, 0x18, required_system_version)
    struct.pack_into("<I", buf, 0x1C, flags)
    return bytes(buf) + hmac.new(hmac_key, bytes(buf), hashlib.sha256).digest()


def build_application_delivery_info(hmac_key: bytes, pkg: UpdatePackage) -> bytes:
    """Build ApplicationDeliveryInfo for an indexed UpdatePackage."""
    return build_application_delivery_info_raw(
        hmac_key,
        application_id=pkg.application_id,
        version=pkg.version,
        required_system_version=pkg.required_system_version,
        flags=APP_DELIVERY_FLAGS_HAS_PATCH,
    )


def build_receiver_application_delivery_info(hmac_key: bytes, application_id: int) -> bytes:
    """Build a v0 (no patch installed) ApplicationDeliveryInfo so the console sends its update."""
    return build_application_delivery_info_raw(
        hmac_key,
        application_id=application_id,
        version=0,
        required_system_version=0,
        flags=APP_DELIVERY_FLAGS_NO_PATCH,
    )
