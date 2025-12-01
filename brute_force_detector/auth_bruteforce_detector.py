#!/usr/bin/env python3
"""
auth_bruteforce_detector.py

Detects simple brute force patterns and "suspicious success after failures"
from authentication logs in newline separated JSON format.
"""

import argparse
import json
import logging
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from typing import Deque, Dict, List, Iterable, Optional

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass
class AuthEvent:
    timestamp: datetime
    username: str
    src_ip: str
    status: str  # "SUCCESS" or "FAIL"


@dataclass
class BruteForceFinding:
    src_ip: str
    username: str
    fail_count: int
    first_fail: datetime
    last_fail: datetime
    success_time: Optional[datetime]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Detect brute force logins and suspicious successes from auth logs."
    )
    parser.add_argument(
        "logfile",
        type=Path,
        help="Path to newline separated JSON log file.",
    )
    parser.add_argument(
        "--window-minutes",
        type=int,
        default=5,
        help="Time window in minutes to consider for brute force detection.",
    )
    parser.add_argument(
        "--min-fails",
        type=int,
        default=5,
        help="Minimum number of failures to treat as brute force.",
    )
    return parser.parse_args()


def setup_logging() -> None:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
    )


def load_events(path: Path) -> Iterable[AuthEvent]:
    with path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                ts = datetime.strptime(raw["timestamp"], ISO_FORMAT)
                event = AuthEvent(
                    timestamp=ts,
                    username=str(raw.get("username", "")).lower(),
                    src_ip=str(raw.get("src_ip", "")),
                    status=str(raw.get("status", "")).upper(),
                )
                yield event
            except Exception as e:
                logging.warning("Failed to parse line %d: %s", line_num, e)


def detect_bruteforce(
    events: Iterable[AuthEvent],
    window: timedelta,
    min_fails: int,
) -> List[BruteForceFinding]:
    """
    Simple sliding window:
    - Track failures per (src_ip, username)
    - If fail count within window >= min_fails, raise finding
    - If a success follows soon after from same pair, capture that time
    """
    findings: List[BruteForceFinding] = []

    fail_windows: Dict[tuple, Deque[AuthEvent]] = defaultdict(deque)

    for ev in sorted(events, key=lambda e: e.timestamp):
        key = (ev.src_ip, ev.username)

        # Expire old failures
        q = fail_windows[key]
        while q and ev.timestamp - q[0].timestamp > window:
            q.popleft()

        if ev.status == "FAIL":
            q.append(ev)
            if len(q) >= min_fails:
                findings.append(
                    BruteForceFinding(
                        src_ip=ev.src_ip,
                        username=ev.username,
                        fail_count=len(q),
                        first_fail=q[0].timestamp,
                        last_fail=q[-1].timestamp,
                        success_time=None,
                    )
                )
        elif ev.status == "SUCCESS" and q:
            if len(q) >= min_fails:
                findings.append(
                    BruteForceFinding(
                        src_ip=ev.src_ip,
                        username=ev.username,
                        fail_count=len(q),
                        first_fail=q[0].timestamp,
                        last_fail=q[-1].timestamp,
                        success_time=ev.timestamp,
                    )
                )
            q.clear()

    return findings


def print_findings(findings: List[BruteForceFinding]) -> None:
    if not findings:
        print("No brute force patterns detected.")
        return

    print("Detected brute force or suspicious login patterns:")
    for f in findings:
        success_info = (
            f"success at {f.success_time.isoformat()}Z" if f.success_time else "no success seen"
        )
        print(
            f"- {f.src_ip} -> {f.username} "
            f"fails={f.fail_count} "
            f"window={f.first_fail.isoformat()}Z to {f.last_fail.isoformat()}Z, "
            f"{success_info}"
        )


def main() -> None:
    args = parse_args()
    setup_logging()

    logging.info("Loading events from %s", args.logfile)
    events = list(load_events(args.logfile))
    logging.info("Loaded %d events", len(events))

    window = timedelta(minutes=args.window_minutes)
    findings = detect_bruteforce(events, window, args.min_fails)
    print_findings(findings)


if __name__ == "__main__":
    main()
