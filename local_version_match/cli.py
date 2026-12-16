"""Command-line interface for LocalVersionMatch."""

from __future__ import annotations

import argparse
import logging
import signal
import sys
from pathlib import Path

import trio

from .delivery import DEFAULT_SYSTEM_VERSION
from .link import (
    DEFAULT_DUMPER_NICKNAME,
    DEFAULT_SENDER_NICKNAME,
    DumpConfig,
    SenderConfig,
    TransportHandler,
    run_dumper,
    run_sender,
)


def _parse_channels(raw: str) -> tuple[int, ...]:
    channels = tuple(int(c.strip()) for c in raw.split(",") if c.strip())
    if not channels:
        raise argparse.ArgumentTypeError("Specify at least one channel (e.g. 1,6,11)")
    return channels


def _parse_title_id(raw: str) -> int:
    clean = raw.strip().lower().removeprefix("0x")
    if len(clean) != 16 or any(c not in "0123456789abcdef" for c in clean):
        raise argparse.ArgumentTypeError(f"Invalid Title ID {raw!r}: expected 16 hex digits (e.g. 0100d71004694000)")
    return int(clean, 16)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="local-version-match",
        description="Send or dump an official Switch update NSP over Local Version Match (LDN + LCS + NIM).",
    )
    p.add_argument(
        "nsp",
        nargs="?",
        type=Path,
        help="Update NSP to send (or output .nsp/directory when used with --dump)",
    )
    p.add_argument(
        "--dump",
        action="store_true",
        help="Dump the console's installed update into an .nsp instead of sending",
    )
    p.add_argument(
        "-o",
        "--output",
        type=Path,
        default=None,
        help="Output .nsp file or directory for --dump (default: current directory)",
    )
    p.add_argument(
        "--title-id",
        type=_parse_title_id,
        default=None,
        help="Override 16-hex Application ID for --dump (auto-detected from console by default)",
    )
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
    p.add_argument(
        "--nickname",
        default=None,
        help=f"Console nickname shown in lobby (default: {DEFAULT_SENDER_NICKNAME} or {DEFAULT_DUMPER_NICKNAME})",
    )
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
        nickname=args.nickname or DEFAULT_SENDER_NICKNAME,
        sys_ver=args.sys_ver,
        verbose=args.verbose,
    )


def dump_config_from_args(args: argparse.Namespace) -> DumpConfig:
    return DumpConfig(
        output_path=args.output or args.nsp,
        title_id=args.title_id,
        prod_keys_path=args.keys,
        firmware_path=args.firmware,
        phy=args.phy,
        ifname=args.ifname,
        channels=args.channels,
        dwell=args.dwell,
        nickname=args.nickname or DEFAULT_DUMPER_NICKNAME,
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
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.dump and args.nsp is None:
        parser.error("provide an update .nsp path to send, or use --dump to dump from a console")

    configure_logging(args.verbose)
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))

    async def _run() -> None:
        if args.dump:
            await run_dumper(dump_config_from_args(args), transport=transport)
        else:
            await run_sender(config_from_args(args), transport=transport)

    try:
        trio.run(_run)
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
