"""Command-line interface for LocalVersionMatch."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from pathlib import Path

import trio

from .delivery import DEFAULT_SYSTEM_VERSION
from .link import SenderConfig, TransportHandler, run_sender


def _parse_channels(raw: str) -> tuple[int, ...]:
    channels = tuple(int(c.strip()) for c in raw.split(",") if c.strip())
    if not channels:
        raise argparse.ArgumentTypeError("Specify at least one channel (e.g. 1,6,11)")
    return channels


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="local-version-match",
        description="Send an official Switch update NSP over Local Version Match (LDN + LCS + NIM).",
    )
    p.add_argument("nsp", type=Path, help="Path to official Nintendo-signed Update NSP")
    p.add_argument(
        "--keys",
        type=Path,
        default=Path("switch/prod.keys"),
        help="Path to Switch prod.keys (default: switch/prod.keys)",
    )
    p.add_argument(
        "--firmware",
        type=Path,
        default=Path("switch"),
        help="Path to Switch firmware .zip or NCA folder (default: switch/)",
    )
    p.add_argument("--phy", default="phy0", help="Linux Wi-Fi phy (default: phy0)")
    p.add_argument("--ifname", default="ldn", help="LDN interface name (default: ldn)")
    p.add_argument(
        "--channels",
        type=_parse_channels,
        default=(1, 6, 11),
        help="Comma-separated channels to scan (default: 1,6,11)",
    )
    p.add_argument("--dwell", type=float, default=0.35, help="Scan dwell time per channel in seconds (default: 0.35)")
    p.add_argument("--nickname", default="UpdaterPC", help="Console nickname shown in lobby")
    p.add_argument(
        "--sys-ver",
        type=lambda x: int(x, 0),
        default=DEFAULT_SYSTEM_VERSION,
        help="Advertised system version (default: 0x5C010000; use 0 on older Switch 1 firmware)",
    )
    p.add_argument("-v", "--verbose", action="store_true", help="Enable verbose debug logging")
    return p


def config_from_args(args: argparse.Namespace) -> SenderConfig:
    return SenderConfig(
        nsp_path=args.nsp,
        prod_keys_path=args.keys,
        firmware_path=args.firmware,
        phy=args.phy,
        ifname=args.ifname,
        channels=args.channels,
        dwell=args.dwell,
        nickname=args.nickname,
        sys_ver=args.sys_ver,
        verbose=args.verbose,
    )


def configure_logging(verbose: bool) -> None:
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    if not verbose:
        logging.getLogger("ldn").setLevel(logging.WARNING)


def iter_leaf_exceptions(exc: BaseException):
    if isinstance(exc, BaseExceptionGroup):
        for sub in exc.exceptions:
            yield from iter_leaf_exceptions(sub)
    else:
        yield exc


def run_cli(
    argv: list[str] | None = None,
    *,
    transport: TransportHandler | None = None,
) -> None:
    args = build_parser().parse_args(argv)
    configure_logging(args.verbose)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    try:
        trio.run(lambda: run_sender(config_from_args(args), transport=transport))
    except KeyboardInterrupt:
        pass
    except BaseExceptionGroup as group:
        log = logging.getLogger("local_version_match")
        for sub in iter_leaf_exceptions(group):
            log.error("%s: %s", type(sub).__name__, sub, exc_info=args.verbose)
        sys.exit(1)
    except Exception as exc:
        logging.getLogger("local_version_match").error(
            "%s: %s", type(exc).__name__, exc, exc_info=args.verbose
        )
        sys.exit(1)


def main() -> None:
    run_cli()
