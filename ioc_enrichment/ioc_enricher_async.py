#!/usr/bin/env python3
"""
ioc_enricher_async.py

Enriches a list of IP addresses using an external threat intel API,
using asyncio for concurrency and basic rate limiting.
"""

import argparse
import asyncio
import csv
from dataclasses import dataclass
from pathlib import Path
from typing import List, Optional

import aiohttp

API_URL = "https://api.example-ti.com/v1/ip"  # replace with real endpoint
API_KEY = "YOUR_API_KEY"  # supply via env var or secret manager in real use


@dataclass
class IOCResult:
    ip: str
    reputation: Optional[str]
    score: Optional[int]
    category: Optional[str]
    raw_error: Optional[str]


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Async IOC enrichment against a threat intel API."
    )
    parser.add_argument("input_file", type=Path, help="Path to text file with one IP per line.")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("ioc_enriched.csv"),
        help="Output CSV file path.",
    )
    parser.add_argument(
        "--concurrency",
        type=int,
        default=5,
        help="Number of concurrent requests to send.",
    )
    return parser.parse_args()


async def fetch_ip_info(
    session: aiohttp.ClientSession,
    ip: str,
    sem: asyncio.Semaphore,
) -> IOCResult:
    params = {"ip": ip}
    headers = {"Authorization": f"Bearer {API_KEY}"}

    async with sem:
        try:
            async with session.get(API_URL, params=params, headers=headers, timeout=10) as resp:
                if resp.status != 200:
                    return IOCResult(ip, None, None, None, f"HTTP {resp.status}")
                data = await resp.json()

                # Shape below is an example, adjust for real provider
                reputation = data.get("reputation")
                score = data.get("score")
                category = data.get("category")

                return IOCResult(ip, reputation, score, category, None)
        except Exception as e:
            return IOCResult(ip, None, None, None, str(e))


async def enrich_iocs(ips: List[str], concurrency: int) -> List[IOCResult]:
    sem = asyncio.Semaphore(concurrency)
    async with aiohttp.ClientSession() as session:
        tasks = [fetch_ip_info(session, ip, sem) for ip in ips]
        return await asyncio.gather(*tasks)


def read_ips(path: Path) -> List[str]:
    with path.open("r", encoding="utf-8") as f:
        ips = [line.strip() for line in f if line.strip()]
    return ips


def write_results(path: Path, results: List[IOCResult]) -> None:
    with path.open("w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["ip", "reputation", "score", "category", "error"])
        for r in results:
            writer.writerow([r.ip, r.reputation, r.score, r.category, r.raw_error])


def main() -> None:
    args = parse_args()
    ips = read_ips(args.input_file)
    if not ips:
        print("No IPs found in input file.")
        return

    print(f"Enriching {len(ips)} IPs with concurrency={args.concurrency} ...")
    results = asyncio.run(enrich_iocs(ips, args.concurrency))
    write_results(args.output, results)
    print(f"Wrote results to {args.output}")


if __name__ == "__main__":
    main()

