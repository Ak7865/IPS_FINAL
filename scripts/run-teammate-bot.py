#!/usr/bin/env python3
"""Run copied teammate bot modules against a configured Docker lab victim without editing teammate originals."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from pathlib import Path
from urllib.parse import urlsplit


ROOT = Path(__file__).resolve().parents[1]
BOT_DIR = ROOT / "teammate" / "bot" / "attackSimulator"
sys.path.insert(0, str(BOT_DIR))


def validate_lab_url(target_url: str) -> str:
    parsed = urlsplit(target_url)
    if parsed.scheme != "http" or not parsed.hostname or not parsed.port:
        raise ValueError("Target URL must be http://<lab-host>:<port>")
    if parsed.hostname.lower() != "localhost":
        addr = ipaddress.ip_address(parsed.hostname)
        if not (addr.is_loopback or addr.is_private):
            raise ValueError("Target host must be loopback or private RFC1918 lab address")
    return target_url.rstrip("/")


def main() -> int:
    parser = argparse.ArgumentParser(description="Bounded wrapper for teammate bot scripts")
    parser.add_argument("--bot", choices=["ddos", "sqli", "baseline"], required=True)
    parser.add_argument("--target", default="http://127.0.0.1:18091")
    parser.add_argument("--duration", type=int, default=5)
    parser.add_argument("--rate", type=float, default=1.0)
    args = parser.parse_args()

    target = validate_lab_url(args.target)
    if args.bot == "ddos":
        import Ddos  # type: ignore

        Ddos.TARGET_URL = f"{target}/api/Challenges"
        Ddos.DURATION = min(max(1, args.duration), 15)
        Ddos.MAX_WORKERS = 1
        Ddos.REQUESTS_PER_SECOND = min(max(0.2, args.rate), 2.0)
        Ddos.stop_time = Ddos.start_time + Ddos.DURATION
        Ddos.main()
    elif args.bot == "sqli":
        import Sql_injection_bot  # type: ignore
        import requests

        Sql_injection_bot.TARGET = target
        session = requests.Session()
        for case in Sql_injection_bot.TEST_CASE[:3]:
            res = Sql_injection_bot.run_test(session, case)
            print(res, flush=True)
    else:
        import baseline  # type: ignore

        baseline.TARGET = target
        if hasattr(baseline, "main"):
            baseline.main()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
