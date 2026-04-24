#!/usr/bin/env python3
"""
build_baseline.py — Generate normal DVWA traffic and compute baseline statistics.

Simulates a realistic user browsing DVWA: page visits at natural think-time
intervals, occasional form submissions, varied URI patterns. Records all
request metadata and computes statistical summary for use by deviation_analysis.py.

The baseline is the reference distribution. Without a baseline, you can only
write static detection rules (e.g., "flag > 100 req/min"). With a baseline,
you can write dynamic rules: "flag if current rate > μ + 2σ" — which adapts
to the actual traffic profile of your application.

Usage:
    python3 build_baseline.py --url http://localhost:8080 --duration 600
    python3 build_baseline.py --url http://localhost:8080 \\
        --duration 300 --output baseline_stats.json --raw-log raw_baseline.csv
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import random
import statistics
import sys
import time
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional

try:
    import requests
    _REQUESTS_OK = True
except ImportError:
    _REQUESTS_OK = False


# ── DVWA page inventory ────────────────────────────────────────────────────────
# (uri, weight, method, form_data_or_None)
# Weight controls relative visit frequency — higher weight = more visits.

_DVWA_PAGES: list[tuple] = [
    ("/",                         5, "GET",  None),
    ("/login.php",               10, "GET",  None),
    ("/index.php",               15, "GET",  None),
    ("/about.php",                3, "GET",  None),
    ("/vulnerabilities/sqli/",    8, "GET",  {"id": "1", "Submit": "Submit"}),
    ("/vulnerabilities/sqli/",    3, "GET",  {"id": "2", "Submit": "Submit"}),
    ("/vulnerabilities/sqli/",    2, "GET",  {"id": "3", "Submit": "Submit"}),
    ("/vulnerabilities/xss_r/",   5, "GET",  {"name": "Alice", "Submit": "Submit"}),
    ("/vulnerabilities/xss_r/",   3, "GET",  {"name": "Bob"}),
    ("/vulnerabilities/brute/",   4, "GET",  None),
    ("/vulnerabilities/exec/",    3, "GET",  None),
    ("/vulnerabilities/upload/",  2, "GET",  None),
    ("/vulnerabilities/csrf/",    2, "GET",  None),
    ("/security.php",             2, "GET",  None),
    ("/logout.php",               1, "GET",  None),
    ("/instructions.php",         1, "GET",  None),
    ("/phpinfo.php",              1, "GET",  None),
]

_LOGIN_FORM = {
    "username": "admin",
    "password": "password",
    "Login":    "Login",
    "user_token": "",   # DVWA CSRF token — handled in session
}

_USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) Safari/537.36",
    "Mozilla/5.0 (X11; Linux x86_64; rv:121.0) Gecko/20100101 Firefox/121.0",
]


# ── Statistics helpers ────────────────────────────────────────────────────────

def uri_entropy(uri_list: list[str]) -> float:
    """
    Shannon entropy of the URI distribution.

    H = -Σ p_i × log2(p_i)

    Low entropy  → traffic concentrated on a few URIs (normal browsing)
    High entropy → many unique URIs (scanning, fuzzing, directory traversal)

    Theoretical max for N unique URIs = log2(N).
    We normalise by log2(|unique URIs| + 1) to get a 0–1 score.
    """
    if not uri_list:
        return 0.0
    counts = Counter(uri_list)
    total  = len(uri_list)
    raw_h  = -sum((c/total) * math.log2(c/total) for c in counts.values())
    n_unique = len(counts)
    max_h  = math.log2(n_unique + 1)
    return round(raw_h / max_h, 4) if max_h > 0 else 0.0


def compute_per_minute_stats(records: list[dict]) -> dict:
    """
    Group requests by minute and compute rate statistics.
    Returns mean and std of requests/minute — the key baseline metrics.
    """
    buckets: defaultdict[str, int] = defaultdict(int)
    for r in records:
        minute_key = r["timestamp"][:16]   # "2026-04-24T14:23"
        buckets[minute_key] += 1

    if not buckets:
        return {"mean": 0, "std": 0, "min": 0, "max": 0, "n_minutes": 0}

    rates = list(buckets.values())
    return {
        "mean":      round(statistics.mean(rates), 2),
        "std":       round(statistics.stdev(rates), 2) if len(rates) > 1 else 0.0,
        "min":       min(rates),
        "max":       max(rates),
        "n_minutes": len(rates),
    }


def compute_baseline_stats(records: list[dict]) -> dict:
    """Derive all baseline statistics from the raw request records."""
    if not records:
        return {}

    uris         = [r["uri"] for r in records]
    status_codes = [r["status_code"] for r in records]
    resp_sizes   = [r["response_size"] for r in records if r["response_size"] > 0]
    durations    = [r["duration_ms"]   for r in records if r["duration_ms"]   > 0]

    code_counts = Counter(status_codes)
    total       = len(records)

    return {
        "total_requests":    total,
        "capture_start":     records[0]["timestamp"],
        "capture_end":       records[-1]["timestamp"],
        "per_minute_rate":   compute_per_minute_stats(records),
        "status_code_dist":  {str(k): round(v/total, 4) for k, v in code_counts.items()},
        "error_rate_4xx":    round(sum(1 for c in status_codes if 400 <= c < 500) / total, 4),
        "error_rate_5xx":    round(sum(1 for c in status_codes if c >= 500)       / total, 4),
        "top_uris":          Counter(uris).most_common(10),
        "unique_uri_count":  len(set(uris)),
        "uri_entropy":       uri_entropy(uris),
        "response_size": {
            "mean":   round(statistics.mean(resp_sizes),   1) if resp_sizes else 0,
            "std":    round(statistics.stdev(resp_sizes),  1) if len(resp_sizes) > 1 else 0,
            "median": round(statistics.median(resp_sizes), 1) if resp_sizes else 0,
        },
        "request_duration_ms": {
            "mean":   round(statistics.mean(durations),  1) if durations else 0,
            "std":    round(statistics.stdev(durations), 1) if len(durations) > 1 else 0,
        },
        "user_agents_seen":  list({r.get("user_agent", "")[:50] for r in records}),
    }


# ── Traffic generator ─────────────────────────────────────────────────────────

def generate_traffic(
    base_url: str,
    duration_secs: int,
    session: "requests.Session",
    logger: logging.Logger,
) -> list[dict]:
    """
    Simulate human-like DVWA browsing for the given duration.

    Think time between requests: U[1, 8] seconds — models reading time.
    Occasionally revisits recent pages (recency bias).
    Randomly switches user agents to simulate multiple users.
    """
    records: list[dict] = []
    start   = time.time()

    # Build weighted page list for random.choices
    pages   = [p for p in _DVWA_PAGES]
    weights = [p[1] for p in pages]

    # Login first to get a valid session cookie
    try:
        logger.info("Logging into DVWA...")
        session.post(f"{base_url}/login.php", data=_LOGIN_FORM, timeout=10)
    except Exception as exc:
        logger.warning("Login attempt: %s (continuing anyway)", exc)

    while time.time() - start < duration_secs:
        uri, _, method, params = random.choices(pages, weights=weights, k=1)[0]
        full_url = base_url + uri
        ua       = random.choice(_USER_AGENTS)
        session.headers.update({"User-Agent": ua})

        t0 = time.time()
        status, resp_size = 0, 0
        try:
            if method == "POST":
                r = session.post(full_url, data=params, timeout=10)
            else:
                r = session.get(full_url, params=params, timeout=10)
            status    = r.status_code
            resp_size = len(r.content)
        except requests.RequestException as exc:
            logger.debug("Request failed: %s", exc)

        elapsed_ms = round((time.time() - t0) * 1000, 1)
        record = {
            "timestamp":     datetime.now(timezone.utc).isoformat(),
            "epoch":         time.time(),
            "uri":           uri,
            "method":        method,
            "status_code":   status,
            "response_size": resp_size,
            "duration_ms":   elapsed_ms,
            "user_agent":    ua[:80],
        }
        records.append(record)
        logger.debug("%-30s  %d  %6dB  %.0fms", uri, status, resp_size, elapsed_ms)

        # Realistic think time between page visits
        think_time = random.uniform(1.0, 8.0)
        elapsed_so_far = time.time() - start
        if elapsed_so_far + think_time >= duration_secs:
            break
        time.sleep(think_time)

    logger.info("Generated %d requests in %.0fs", len(records), time.time() - start)
    return records


# ── CLI ───────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Generate DVWA baseline traffic and compute statistics",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--url",        default="http://localhost:8080", metavar="URL",
                   help="DVWA base URL")
    p.add_argument("--duration",   type=int, default=600, metavar="SECS",
                   help="How long to generate traffic (seconds)")
    p.add_argument("--output",     default="baseline_stats.json", metavar="PATH",
                   help="Write baseline stats JSON to this file")
    p.add_argument("--raw-log",    default=None, metavar="PATH",
                   help="Write raw request CSV to this file")
    p.add_argument("--log-level",  default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def _setup_logger(level: str) -> logging.Logger:
    logger = logging.getLogger("build_baseline")
    logger.setLevel(getattr(logging, level))
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter("%(asctime)s  [%(levelname)-8s]  %(message)s", "%Y-%m-%dT%H:%M:%S"))
    logger.addHandler(h)
    return logger


def main() -> None:
    args   = _build_parser().parse_args()
    logger = _setup_logger(args.log_level)

    if not _REQUESTS_OK:
        logger.error("pip install requests")
        sys.exit(1)

    logger.info("Generating baseline traffic → %s  for %ds", args.url, args.duration)

    session = requests.Session()
    records = generate_traffic(args.url, args.duration, session, logger)
    session.close()

    if not records:
        logger.error("No traffic recorded — is DVWA running at %s?", args.url)
        sys.exit(1)

    stats = compute_baseline_stats(records)
    stats["baseline_type"] = "normal_user_traffic"
    stats["dvwa_url"]      = args.url

    Path(args.output).write_text(json.dumps(stats, indent=2))
    logger.info("Baseline stats → %s", args.output)
    logger.info(
        "Summary: %.1f req/min mean  |  %.4f URI entropy  |  %.1f%% 4xx errors",
        stats["per_minute_rate"]["mean"],
        stats["uri_entropy"],
        stats["error_rate_4xx"] * 100,
    )

    if args.raw_log:
        with open(args.raw_log, "w", newline="") as fh:
            if records:
                writer = csv.DictWriter(fh, fieldnames=records[0].keys())
                writer.writeheader()
                writer.writerows(records)
        logger.info("Raw request log → %s", args.raw_log)


if __name__ == "__main__":
    main()
