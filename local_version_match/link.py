"""LDN STA discovery, connection (with iwlwifi fallback), and send/dump session runners."""

from __future__ import annotations

import contextlib
import copy
import logging
import os
import re
import shutil
import struct
import subprocess
import tempfile
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path

import ldn
import trio

from .delivery import (
    DEFAULT_SYSTEM_VERSION,
    build_application_delivery_info,
    build_system_delivery_info,
)
from .firmware import extract_delivery_hmac_keys
from .lcs import run_lcs_client, run_lcs_receiver
from .nim import NIM_DELIVERY_PORT, DumpedUpdate, NimDeliveryClient, NimDeliveryServer
from .nsp import load_keyfile, load_update_nsp, write_nsp

logger = logging.getLogger("local_version_match")

LCS_LOCAL_COMM_ID = 0x0100000000001000  # qlaunch
LCS_SCENE_ID = 1
LCS_LDN_APP_VERSION = 1
LCS_PASSPHRASE = bytes.fromhex("2d30885a658ab4e4d85092ed525a994c")
LCS_CLIENT_LDN_NAME = b"LcsClient"

SessionRunner = Callable[[ldn.STANetwork], Awaitable[None]]
TransportHandler = Callable[["SenderConfig | DumpConfig", dict[str, bytes], SessionRunner], Awaitable[None]]

_IWLWIFI_PATCHED = False


DEFAULT_SENDER_NICKNAME = "Updater"
DEFAULT_DUMPER_NICKNAME = "Dumper"


@dataclass
class SenderConfig:
    nsp_path: Path
    prod_keys_path: Path = Path("switch/prod.keys")
    firmware_path: Path = Path("switch")
    phy: str = "phy0"
    ifname: str = "ldn"
    channels: tuple[int, ...] = (1, 6, 11)
    dwell: float = 0.35
    nickname: str = DEFAULT_SENDER_NICKNAME
    sys_ver: int = DEFAULT_SYSTEM_VERSION
    verbose: bool = False


@dataclass
class DumpConfig:
    output_path: Path | None = None
    title_id: int | None = None
    prod_keys_path: Path = Path("switch/prod.keys")
    firmware_path: Path = Path("switch")
    phy: str = "phy0"
    ifname: str = "ldn"
    channels: tuple[int, ...] = (1, 6, 11)
    dwell: float = 0.35
    nickname: str = DEFAULT_DUMPER_NICKNAME
    sys_ver: int = DEFAULT_SYSTEM_VERSION
    verbose: bool = False


def install_iwlwifi_fallback() -> None:
    """Allow STA join on drivers (like Intel iwlwifi) that drop post-assoc Action frames."""
    global _IWLWIFI_PATCHED
    if _IWLWIFI_PATCHED:
        return

    async def _initialize_network_with_fallback(self: ldn.STANetwork) -> None:
        await self._interface.set_authorized()

        network = None
        index = 0
        with trio.move_on_after(1.0):
            network, index = await self._wait_for_network()

        if network is None:
            # Drivers like iwlwifi drop broadcast Action frames after STA association;
            # infer our 169.254.<subnet>.<slot+1> IP from the scanned host NetworkInfo.
            host_ip = self._network.participants[0].ip_address
            subnet = int(host_ip.split(".")[2])
            used_ips = {p.ip_address for p in self._network.participants if p.connected}

            inferred = None
            for slot in range(1, max(2, self._network.max_participants)):
                if f"169.254.{subnet}.{slot + 1}" not in used_ips:
                    inferred = slot
                    break
            if inferred is None:
                raise ConnectionError("Timed out waiting for LDN IP assignment")

            network = copy.deepcopy(self._network)
            while len(network.participants) <= inferred:
                network.participants.append(ldn.ParticipantInfo())
            p = network.participants[inferred]
            p.ip_address = f"169.254.{subnet}.{inferred + 1}"
            p.mac_address = self._interface.address()
            p.name = self._param.name
            p.connected = True
            p.app_version = self._param.app_version
            p.platform = self._param.platform
            index = inferred
            logger.debug("No post-assoc Action frame (e.g. iwlwifi); inferred IP %s", p.ip_address)

        self._network = network
        self._network_id = int(network.participants[0].ip_address.split(".")[2])
        self._participant_id = index

        local_addr = network.participants[index].ip_address
        bcast_addr = f"169.254.{self._network_id}.255"
        await self._interface.add_address(local_addr, bcast_addr)
        for participant in network.participants:
            if participant.connected:
                await self._interface.add_neighbor(participant.ip_address, participant.mac_address)

    ldn.STANetwork._initialize_network = _initialize_network_with_fallback  # type: ignore[method-assign]
    _IWLWIFI_PATCHED = True


def find_lcs_network(nets: list[ldn.NetworkInfo], *, title_id: int | None = None) -> ldn.NetworkInfo | None:
    """Return the first scanned LDN network matching qlaunch Local Version Match."""
    for net in nets:
        if net.local_communication_id != LCS_LOCAL_COMM_ID or net.scene_id != LCS_SCENE_ID:
            continue
        if title_id is not None:
            adv_id = parse_lcs_advertise_app_id(net)
            if adv_id is not None and adv_id != title_id:
                continue
        return net
    return None


def parse_lcs_advertise_app_id(net: ldn.NetworkInfo) -> int | None:
    """Extract the hosted Application ID from a console's 256-byte LCS LDN advertise data."""
    data = getattr(net, "application_data", b"") or b""
    # LCS beacon layout: [0x04]=app_count (0 or 1), [0xE0..0xE8]=big-endian u64 application_id.
    # Matching the host's exact app_id is required — LcsHost aborts (2162-0002) on mismatch.
    if len(data) < 0xE8 or data[0x04] == 0:
        return None
    (app_id,) = struct.unpack_from(">Q", data, 0xE0)
    return app_id if app_id != 0 else None


def build_connect_param(
    config: SenderConfig | DumpConfig,
    target: ldn.NetworkInfo,
    prod_keys: dict[str, bytes],
) -> ldn.ConnectNetworkParam:
    """Build ldn.ConnectNetworkParam for joining a Switch Local Version Match group."""
    return ldn.ConnectNetworkParam(
        ifname=config.ifname,
        phyname=config.phy,
        network=target,
        password=LCS_PASSPHRASE,
        name=LCS_CLIENT_LDN_NAME,
        app_version=LCS_LDN_APP_VERSION,
        platform=ldn.PLATFORM_NX,
        enable_challenge=(target.challenge != 0),
        keys=prod_keys,
    )


@contextlib.contextmanager
def _firewalld_trust(ifname: str):
    """Temporarily trust the LDN interface in firewalld so TCP 55556 reaches NIM."""
    fw = shutil.which("firewall-cmd")
    added = False
    if fw:
        res = subprocess.run(
            [fw, "--zone=trusted", f"--add-interface={ifname}"],
            capture_output=True,
            text=True,
        )
        added = res.returncode == 0
    try:
        yield
    finally:
        if added and fw:
            subprocess.run(
                [fw, "--zone=trusted", f"--remove-interface={ifname}"],
                capture_output=True,
                text=True,
            )


async def _default_ldn_transport(
    config: SenderConfig | DumpConfig,
    prod_keys: dict[str, bytes],
    run_session: SessionRunner,
) -> None:
    install_iwlwifi_fallback()
    logger.info("Scanning %s (ch %s) for console group ...", config.phy, ",".join(map(str, config.channels)))

    title_filter = config.title_id if isinstance(config, DumpConfig) else None
    target: ldn.NetworkInfo | None = None
    attempt = 0
    while target is None:
        attempt += 1
        nets = await ldn.scan(
            prod_keys,
            ifname=f"{config.ifname}-scan",
            phyname=config.phy,
            channels=list(config.channels),
            dwell_time=config.dwell,
            protocols=[1, 3],
        )
        target = find_lcs_network(nets, title_id=title_filter)
        if target is None:
            if attempt % 5 == 0:
                logger.info("Still scanning — open 'Match Version with Local Users -> Next -> Create Group' on console")
            await trio.sleep(0.5)

    logger.info("Found group on ch%d (proto=%d, bssid=%s)", target.channel, target.protocol, target.address)
    param = build_connect_param(config, target, prod_keys)
    async with ldn.connect(param) as sta:
        with _firewalld_trust(config.ifname):
            await run_session(sta)


async def run_sender(
    config: SenderConfig,
    *,
    transport: TransportHandler | None = None,
) -> None:
    """Load the update NSP, join the console's LDN group, and serve the update."""
    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required (run with sudo -E).")

    prod_keys = load_keyfile(config.prod_keys_path)
    sys_hmac_key, app_hmac_key = extract_delivery_hmac_keys(config.firmware_path, prod_keys)

    pkg = load_update_nsp(config.nsp_path, prod_keys)
    logger.info(
        "Update ready: App 0x%016x v%d (%s) — %.2f MB (%d NCAs)",
        pkg.application_id,
        pkg.version,
        pkg.display_version,
        pkg.total_delivery_size / (1024 * 1024),
        len(pkg.contents),
    )

    sys_info = build_system_delivery_info(sys_hmac_key, system_version=config.sys_ver)
    app_info = build_application_delivery_info(app_hmac_key, pkg)

    nim_server = NimDeliveryServer(pkg)

    async def _run_session(sta: ldn.STANetwork) -> None:
        local_ip = sta.participant().ip_address
        host_ip = sta.info().participants[0].ip_address
        logger.info("Connected to LDN (%s -> %s)", local_ip, host_ip)

        async with trio.open_nursery() as nursery:
            # Start NIM listener before LCS connects so TCP 55556 is ready the instant the console pulls
            listeners = await trio.open_tcp_listeners(NIM_DELIVERY_PORT, host=local_ip)
            nursery.start_soon(trio.serve_listeners, nim_server.handle_client, listeners)
            try:
                await run_lcs_client(
                    host_ip=host_ip,
                    nickname=config.nickname,
                    sys_delivery_info=sys_info,
                    app_delivery_info=app_info,
                    pkg=pkg,
                    nim_server=nim_server,
                )
            finally:
                nursery.cancel_scope.cancel()

    handler = transport or _default_ldn_transport
    await handler(config, prod_keys, _run_session)


def _format_dump_filename(dumped: DumpedUpdate) -> str:
    safe_title = re.sub(r'[\\/:*?"<>|\x00-\x1f]+', " ", dumped.title_name)
    safe_title = re.sub(r"\s+", " ", safe_title).strip(" .")
    safe_ver = re.sub(r"[^0-9A-Za-z._-]+", "_", dumped.display_version).strip("_")
    ver_tag = f"[{safe_ver}]" if safe_ver and safe_ver != "0.0.0" else ""
    prefix = f"{safe_title} " if safe_title else ""
    return f"{prefix}[{dumped.patch_title_id:016X}][v{dumped.version}]{ver_tag}[UPD].nsp"


async def run_dumper(
    config: DumpConfig,
    *,
    transport: TransportHandler | None = None,
) -> Path:
    """Join a console's Local Version Match group as a v0 receiver and save its update as an .nsp."""
    if os.geteuid() != 0:
        raise PermissionError("Root privileges are required (run with sudo -E).")

    prod_keys = load_keyfile(config.prod_keys_path)
    sys_hmac_key, app_hmac_key = extract_delivery_hmac_keys(config.firmware_path, prod_keys)
    sys_info = build_system_delivery_info(sys_hmac_key, system_version=config.sys_ver)

    out_arg = config.output_path.expanduser() if config.output_path else None
    if out_arg is not None and out_arg.suffix.lower() == ".nsp":
        explicit_file: Path | None = out_arg
        work_parent = out_arg.parent
    else:
        explicit_file = None
        work_parent = out_arg if out_arg is not None else Path.cwd()
    work_parent.mkdir(parents=True, exist_ok=True)

    saved_path: Path | None = None

    async def _run_session(sta: ldn.STANetwork) -> None:
        nonlocal saved_path
        local_ip = sta.participant().ip_address
        host_ip = sta.info().participants[0].ip_address
        app_id = config.title_id or parse_lcs_advertise_app_id(sta.info())
        if app_id is None:
            raw_adv = (getattr(sta.info(), "application_data", b"") or b"").hex()
            logger.debug("Beacon application_data=%s", raw_adv)
            raise RuntimeError("Could not detect Application ID from console beacon — pass --title-id <16-hex>")

        logger.info("Connected to LDN (%s -> %s, App 0x%016x)", local_ip, host_ip, app_id)
        nim_client = NimDeliveryClient()

        # Stage downloaded NCAs on the same filesystem as the output .nsp (avoids small /tmp tmpfs)
        with tempfile.TemporaryDirectory(prefix=".lvm-dump-", dir=work_parent) as tmp_dir:
            work_dir = Path(tmp_dir)

            async def _download(sender_ip: str, meta_keys: list[bytes]) -> DumpedUpdate:
                return await nim_client.download_patch(sender_ip, meta_keys, prod_keys, work_dir)

            dumped = await run_lcs_receiver(
                host_ip=host_ip,
                nickname=config.nickname,
                application_id=app_id,
                sys_delivery_info=sys_info,
                app_hmac_key=app_hmac_key,
                download_patch=_download,
            )

            final_path = explicit_file if explicit_file is not None else work_parent / _format_dump_filename(dumped)
            logger.info("Packing %d file(s) into %s ...", len(dumped.files), final_path)
            await trio.to_thread.run_sync(write_nsp, final_path, list(dumped.files))
            saved_path = final_path
            logger.info(
                "Saved update NSP: %s (%.2f MB, v%d / %s)",
                final_path,
                final_path.stat().st_size / (1024 * 1024),
                dumped.version,
                dumped.display_version,
            )

    handler = transport or _default_ldn_transport
    await handler(config, prod_keys, _run_session)
    assert saved_path is not None
    return saved_path
