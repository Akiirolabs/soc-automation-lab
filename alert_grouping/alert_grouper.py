#!/usr/bin/env python3
"""
alert_grouper.py

Groups similar alerts for ticketing and creates a simple summary report.
Good for deduplication before pushing to JIRA, ServiceNow, or a SOAR platform.
"""

import argparse
import json
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Dict, Iterable, List, Tuple

ISO_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


@dataclass
class Alert:
    alert_id: str
    src_ip: str
    dest_ip: str
    rule_name: str
    severity: str
    timestamp: datetime


@dataclass
class AlertGroup:
    key: Tuple[str, str, str]  # (src_ip, dest_ip, rule_name)
    severity: str
    first_seen: datetime
    last_seen: datetime
    alert_ids: List[str] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.alert_ids)


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Group similar alerts into problems for ticket creation."
    )
    parser.add_argument(
        "input_file",
        type=Path,
        help="Path to newline separated JSON alerts file (NDJSON).",
    )
    parser.add_argument(
        "--min-count",
        type=int,
        default=3,
        help="Minimum alerts per group to include in the output.",
    )
    return parser.parse_args()


def load_alerts(path: Path) -> Iterable[Alert]:
    with path.open("r", encoding="utf-8") as f:
        for line_num, line in enumerate(f, start=1):
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
                ts = datetime.strptime(raw["timestamp"], ISO_FORMAT)
                alert = Alert(
                    alert_id=str(raw.get("alert_id", "")),
                    src_ip=str(raw.get("src_ip", "")),
                    dest_ip=str(raw.get("dest_ip", "")),
                    rule_name=str(raw.get("rule_name", "")),
                    severity=str(raw.get("severity", "")).lower(),
                    timestamp=ts,
                )
                yield alert
            except Exception as e:
                print(f"Failed to parse line {line_num}: {e}")


def severity_rank(sev: str) -> int:
    order = {
        "critical": 4,
        "high": 3,
        "medium": 2,
        "low": 1,
    }
    return order.get(sev.lower(), 0)


def group_alerts(alerts: Iterable[Alert]) -> Dict[Tuple[str, str, str], AlertGroup]:
    groups: Dict[Tuple[str, str, str], AlertGroup] = {}

    for a in alerts:
        key = (a.src_ip, a.dest_ip, a.rule_name)
        if key not in groups:
            groups[key] = AlertGroup(
                key=key,
                severity=a.severity,
                first_seen=a.timestamp,
                last_seen=a.timestamp,
                alert_ids=[a.alert_id],
            )
        else:
            g = groups[key]
            g.alert_ids.append(a.alert_id)
            if a.timestamp < g.first_seen:
                g.first_seen = a.timestamp
            if a.timestamp > g.last_seen:
                g.last_seen = a.timestamp
            if severity_rank(a.severity) > severity_rank(g.severity):
                g.severity = a.severity

    return groups


def print_groups(groups: Dict[Tuple[str, str, str], AlertGroup], min_count: int) -> None:
    filtered = [g for g in groups.values() if g.count >= min_count]
    if not filtered:
        print("No groups with enough alerts.")
        return

    print(f"Found {len(filtered)} groups with at least {min_count} alerts:\n")
    for g in sorted(filtered, key=lambda x: (-severity_rank(x.severity), -x.count)):
        src_ip, dest_ip, rule_name = g.key
        print(
            f"- {rule_name} | src={src_ip} dest={dest_ip} "
            f"severity={g.severity} count={g.count} "
            f"window={g.first_seen.isoformat()}Z to {g.last_seen.isoformat()}Z"
        )
        print(f"  alert_ids: {', '.join(g.alert_ids[:10])}")
        if g.count > 10:
            print(f"  (+{g.count - 10} more alerts)")


def main() -> None:
    args = parse_args()
    alerts = list(load_alerts(args.input_file))
    print(f"Loaded {len(alerts)} alerts from file.")
    if not alerts:
        print("No alerts loaded.")
        return

    groups = group_alerts(alerts)
    print_groups(groups, args.min_count)


if __name__ == "__main__":
    main()
