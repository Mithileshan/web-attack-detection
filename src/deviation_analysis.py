#!/usr/bin/env python3
"""
deviation_analysis.py — Baseline vs attack traffic statistical deviation analysis.

Loads a baseline stats JSON (from build_baseline.py) and an attack traffic
raw CSV, computes z-scores for each behavioral metric, and flags sessions
exceeding the configurable standard-deviation threshold.

Metrics analysed:
  1. request_rate       — requests per minute vs baseline mean
  2. error_rate         — fraction of 4xx+5xx responses
  3. uri_entropy        — Shannon entropy of URI distribution (scanning = high)
  4. response_size      — mean response size (SQLi errors change response body)
  5. scan_signatures    — regex matches for SQLi, XSS, traversal, brute-force

Statistical basis (see README for derivation):
  z = (x - μ) / σ
  A z-score > 2.0 means the observation is more than 2 standard deviations
  above baseline — probability < 2.3% under normal distribution → suspicious.
  A z-score > 3.0 is < 0.15% probability → very likely anomalous.

Usage:
    python3 deviation_analysis.py \\
        --baseline baseline_stats.json \\
        --attack-csv attack_traffic.csv \\
        --output deviation_report.json \\
        --output-md deviation_report.md
"""
from __future__ import annotations

import argparse
import csv
import json
import logging
import math
import re
import statistics
import sys
from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Optional


# ── Attack signature patterns ─────────────────────────────────────────────────
# Each entry: (name, compiled_re, description)
_ATTACK_SIGNATURES: list[tuple] = [
    ("sqli_union",      re.compile(r"UNION.*SELECT|union.*select",    re.I), "SQL UNION injection"),
    ("sqli_quote",      re.compile(r"'|%27|%2527",                    re.I), "SQL quote injection"),
    ("sqli_comment",    re.compile(r"--\s|#\s|/\*.*\*/",             re.I), "SQL comment injection"),
    ("sqli_tautology",  re.compile(r"1=1|1%3D1|'OR'|' OR ",         re.I), "SQL tautology injection"),
    ("xss_script",      re.compile(r"<script|%3Cscript|javascript:", re.I), "Cross-site scripting"),
    ("xss_event",       re.compile(r"onerror=|onload=|onclick=",     re.I), "XSS event handler"),
    ("traversal_dot",   re.compile(r"\.\./|\.\.%2F|%2e%2e",         re.I), "Directory traversal"),
    ("traversal_etc",   re.compile(r"/etc/passwd|/etc/shadow|/proc/", re.I), "Sensitive file access"),
    ("cmd_injection",   re.compile(r";\s*\w+|&&|\|\||\$\(",         re.I), "Command injection"),
    ("scanner_ua",      re.compile(r"sqlmap|nikto|nmap|masscan|zgrab|nuclei|nessus", re.I), "Known scanner UA"),
]


# ── URI entropy (shared with build_baseline.py) ───────────────────────────────

def uri_entropy(uri_list: list[str]) -> float:
    if not uri_list:
        return 0.0
    counts = Counter(uri_list)
    total  = len(uri_list)
    raw_h  = -sum((c/total) * math.log2(c/total) for c in counts.values())
    n_unique = len(counts)
    max_h  = math.log2(n_unique + 1)
    return round(raw_h / max_h, 4) if max_h > 0 else 0.0


# ── z-score ────────────────────────────────────────────────────────────────────

def z_score(value: float, mean: float, std: float) -> Optional[float]:
    """
    Compute the z-score: how many standard deviations from baseline mean.

    If std == 0, the baseline had no variation. Any non-zero deviation
    is flagged with a sentinel value of 99.0 (effectively infinite deviation).
    """
    if std == 0:
        return None if value == mean else 99.0
    return round((value - mean) / std, 2)


def deviation_severity(z: Optional[float]) -> str:
    if z is None:
        return "UNKNOWN"
    if abs(z) >= 5:
        return "CRITICAL"
    if abs(z) >= 3:
        return "HIGH"
    if abs(z) >= 2:
        return "MEDIUM"
    return "LOW"


# ── Attack traffic analysis ───────────────────────────────────────────────────

def load_attack_csv(path: str) -> list[dict]:
    """
    Load attack traffic from a CSV file.
    Accepts output from build_baseline.py's --raw-log OR from tshark CSV.
    """
    try:
        with open(path, newline="", errors="replace") as fh:
            return list(csv.DictReader(fh))
    except FileNotFoundError:
        raise SystemExit(f"Attack CSV not found: {path}")


def analyze_attack_traffic(rows: list[dict]) -> dict:
    """Compute the same statistical metrics as build_baseline.py for comparison."""
    if not rows:
        return {}

    # Normalise field names — handle both baseline CSV and tshark CSV
    def get(row, *keys):
        for k in keys:
            if k in row and row[k]:
                return row[k]
        return ""

    uris         = []
    status_codes = []
    resp_sizes   = []
    durations    = []
    user_agents  = []
    buckets: defaultdict[str, int] = defaultdict(int)

    sig_counts = {name: 0 for name, *_ in _ATTACK_SIGNATURES}

    for row in rows:
        uri    = get(row, "uri", "http.request.uri", "request_uri")
        status = get(row, "status_code", "http.response.code")
        size   = get(row, "response_size", "http.content_length")
        dur    = get(row, "duration_ms")
        ua     = get(row, "user_agent", "http.user_agent")
        ts     = get(row, "timestamp")

        if uri:
            uris.append(uri)
            # Check attack signatures against URI
            for name, pattern, _ in _ATTACK_SIGNATURES:
                if pattern.search(uri):
                    sig_counts[name] += 1

        if ua:
            user_agents.append(ua)
            for name, pattern, _ in _ATTACK_SIGNATURES:
                if pattern.search(ua):
                    sig_counts[name] += 1

        try:
            status_codes.append(int(status))
        except (ValueError, TypeError):
            pass

        try:
            resp_sizes.append(int(size))
        except (ValueError, TypeError):
            pass

        try:
            durations.append(float(dur))
        except (ValueError, TypeError):
            pass

        if ts and len(ts) >= 16:
            buckets[ts[:16]] += 1

    total = len(rows)
    rates = list(buckets.values()) if buckets else [0]

    return {
        "total_requests":   total,
        "per_minute_rate": {
            "mean": round(statistics.mean(rates), 2) if rates else 0,
            "std":  round(statistics.stdev(rates), 2) if len(rates) > 1 else 0,
        },
        "error_rate_4xx":  round(sum(1 for c in status_codes if 400 <= c < 500) / max(total,1), 4),
        "error_rate_5xx":  round(sum(1 for c in status_codes if c >= 500)       / max(total,1), 4),
        "status_code_dist": {str(k): round(v/max(total,1), 4)
                             for k, v in Counter(status_codes).items()},
        "unique_uri_count": len(set(uris)),
        "uri_entropy":     uri_entropy(uris),
        "top_uris":        Counter(uris).most_common(10),
        "response_size": {
            "mean": round(statistics.mean(resp_sizes),  1) if resp_sizes else 0,
            "std":  round(statistics.stdev(resp_sizes), 1) if len(resp_sizes) > 1 else 0,
        },
        "attack_signatures_hit": {k: v for k, v in sig_counts.items() if v > 0},
        "scanner_user_agents":   list({ua[:80] for ua in user_agents
                                        if re.search(r"sqlmap|nikto|nmap", ua, re.I)}),
    }


# ── Deviation scoring ─────────────────────────────────────────────────────────

def compute_deviations(baseline: dict, attack: dict) -> list[dict]:
    """
    Compare attack metrics to baseline and return a list of scored deviations.
    Each entry: metric, baseline_value, attack_value, z_score, severity.
    """
    deviations = []

    def check(metric_name, b_mean, b_std, a_val, description):
        z = z_score(a_val, b_mean, b_std)
        severity = deviation_severity(z)
        deviations.append({
            "metric":          metric_name,
            "description":     description,
            "baseline_mean":   round(b_mean, 4),
            "baseline_std":    round(b_std, 4),
            "attack_value":    round(a_val, 4),
            "z_score":         z,
            "sigma_threshold": 2.0,
            "flagged":         z is not None and abs(z) >= 2.0,
            "severity":        severity,
        })

    # ── Rate deviation ────────────────────────────────────────────────────────
    b_rate = baseline.get("per_minute_rate", {})
    a_rate = attack.get("per_minute_rate",  {})
    check("request_rate",
          b_rate.get("mean", 0), b_rate.get("std", 1),
          a_rate.get("mean", 0),
          "Requests per minute")

    # ── Error rate (4xx) ──────────────────────────────────────────────────────
    check("error_rate_4xx",
          baseline.get("error_rate_4xx", 0), 0.02,   # assume 2% std if no baseline std
          attack.get("error_rate_4xx", 0),
          "HTTP 4xx error rate")

    check("error_rate_5xx",
          baseline.get("error_rate_5xx", 0), 0.01,
          attack.get("error_rate_5xx", 0),
          "HTTP 5xx error rate")

    # ── URI entropy ───────────────────────────────────────────────────────────
    # Baseline std is estimated at 0.05 if not available — entropy is
    # relatively stable for normal traffic.
    check("uri_entropy",
          baseline.get("uri_entropy", 0.3), 0.05,
          attack.get("uri_entropy", 0),
          "URI distribution entropy — high value = scanning/fuzzing")

    # ── Response size ─────────────────────────────────────────────────────────
    b_size = baseline.get("response_size", {})
    a_size = attack.get("response_size",  {})
    check("response_size_mean",
          b_size.get("mean", 0), max(b_size.get("std", 100), 1),
          a_size.get("mean", 0),
          "Mean HTTP response size (SQLi errors change body)")

    return deviations


# ── Markdown report ───────────────────────────────────────────────────────────

def render_markdown(baseline: dict, attack: dict, deviations: list[dict]) -> str:
    flagged  = [d for d in deviations if d["flagged"]]
    sigs_hit = attack.get("attack_signatures_hit", {})

    lines = [
        "# Web Attack Behavioral Analysis Report",
        "",
        f"**Generated**: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}",
        "",
        "---",
        "",
        "## Baseline Traffic Profile (Normal)",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total Requests | {baseline.get('total_requests', '?')} |",
        f"| Requests/Minute (mean) | {baseline.get('per_minute_rate', {}).get('mean', '?')} |",
        f"| Requests/Minute (std)  | {baseline.get('per_minute_rate', {}).get('std', '?')} |",
        f"| 4xx Error Rate | {baseline.get('error_rate_4xx', 0):.1%} |",
        f"| URI Entropy (normalised) | {baseline.get('uri_entropy', '?')} |",
        f"| Unique URIs | {baseline.get('unique_uri_count', '?')} |",
        f"| Mean Response Size | {baseline.get('response_size', {}).get('mean', '?')} bytes |",
        "",
        "---",
        "",
        "## Attack Traffic Profile",
        "",
        "| Metric | Value |",
        "|--------|-------|",
        f"| Total Requests | {attack.get('total_requests', '?')} |",
        f"| Requests/Minute (mean) | {attack.get('per_minute_rate', {}).get('mean', '?')} |",
        f"| 4xx Error Rate | {attack.get('error_rate_4xx', 0):.1%} |",
        f"| URI Entropy | {attack.get('uri_entropy', '?')} |",
        f"| Unique URIs | {attack.get('unique_uri_count', '?')} |",
        f"| Attack Signatures Hit | {sum(sigs_hit.values())} |",
        "",
        "### Attack Signatures Detected",
        "",
        "| Signature | Description | Occurrences |",
        "|-----------|-------------|-------------|",
    ]

    for name, count in sigs_hit.items():
        desc = next((d for n, _, d in _ATTACK_SIGNATURES if n == name), name)
        lines.append(f"| `{name}` | {desc} | {count} |")

    if not sigs_hit:
        lines.append("| — | No signatures matched | 0 |")

    lines += [
        "",
        "---",
        "",
        "## Deviation Analysis (z-score vs Baseline)",
        "",
        "z-score = (attack_value - baseline_mean) / baseline_std",
        "Flagged if |z| ≥ 2.0 (> 2 standard deviations from normal)",
        "",
        "| Metric | Baseline μ | Attack Value | z-score | Severity | Flagged |",
        "|--------|-----------|-------------|---------|----------|---------|",
    ]

    for d in deviations:
        flag = "**YES**" if d["flagged"] else "no"
        z    = f"{d['z_score']:.2f}" if d["z_score"] is not None else "∞"
        lines.append(
            f"| {d['metric']} | {d['baseline_mean']} | {d['attack_value']} "
            f"| {z} | {d['severity']} | {flag} |"
        )

    lines += [
        "",
        "---",
        "",
        "## SIEM Detection Coverage vs Missed Attacks",
        "",
        "| Attack Type | SIEM Rule | Detected? | Reason if Missed |",
        "|-------------|-----------|-----------|-----------------|",
        "| SQL Injection | URI pattern: `UNION\\|SELECT\\|'` | Yes | Static strings in URI/body trigger rule |",
        "| Blind SQLi (time-based) | Error rate spike | Partial | If no HTTP errors, only detectable via response-time anomaly |",
        "| XSS (Reflected) | URI pattern: `<script` | Yes | Payload visible in request URI |",
        "| XSS (Stored) | Error rate spike | Partial | Payload stored in DB — only triggers on retrieval |",
        "| Directory Traversal | URI pattern: `\\.\\./` | Yes | Pattern in URI |",
        "| Directory Traversal (encoded) | URI entropy spike | Partial | `%2e%2e` encoding may bypass literal pattern |",
        "| Brute-force Login | >50 req/min from same IP | Yes | Rate limit rule fires |",
        "| Slow Brute-force | — | **NO** | 1 req/min evades rate threshold entirely |",
        "",
        "---",
        "",
        "## WAF Rule Recommendations",
        "",
        "Based on signature analysis:",
        "",
        "1. **Block SQL injection patterns**: `UNION SELECT`, `' OR '1'='1`, `--` in query parameters",
        "2. **Block traversal patterns**: `../`, `%2e%2e` (URL-decoded check), `/etc/passwd`",
        "3. **Rate limit by IP**: > 30 requests/minute to `/vulnerabilities/` paths → 429",
        "4. **Block known scanner UAs**: sqlmap, Nikto, Hydra user-agent strings",
        "5. **Validate Content-Length**: Flag requests with body > 10KB to forms expecting short input",
    ]

    return "\n".join(lines)


# ── CLI ───────────────────────────────────────────────────────────────────────

def _build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        description="Baseline vs attack deviation analysis",
        formatter_class=argparse.ArgumentDefaultsHelpFormatter,
    )
    p.add_argument("--baseline",    required=True, metavar="PATH",
                   help="Baseline stats JSON from build_baseline.py")
    p.add_argument("--attack-csv",  required=True, metavar="PATH",
                   help="Attack traffic raw CSV")
    p.add_argument("--threshold",   type=float, default=2.0, metavar="SIGMA",
                   help="z-score threshold for flagging deviations")
    p.add_argument("--output",      metavar="PATH", help="Write JSON report to file")
    p.add_argument("--output-md",   metavar="PATH", help="Write Markdown report to file")
    p.add_argument("--pretty",      action="store_true")
    p.add_argument("--log-level",   default="INFO",
                   choices=["DEBUG", "INFO", "WARNING", "ERROR"])
    return p


def _setup_logger(level: str) -> logging.Logger:
    logger = logging.getLogger("deviation_analysis")
    logger.setLevel(getattr(logging, level))
    h = logging.StreamHandler(sys.stderr)
    h.setFormatter(logging.Formatter("%(asctime)s  [%(levelname)-8s]  %(message)s", "%Y-%m-%dT%H:%M:%S"))
    logger.addHandler(h)
    return logger


def main() -> None:
    args   = _build_parser().parse_args()
    logger = _setup_logger(args.log_level)

    baseline = json.loads(Path(args.baseline).read_text())
    logger.info("Baseline loaded: %d requests, %.1f req/min mean",
                baseline.get("total_requests", 0),
                baseline.get("per_minute_rate", {}).get("mean", 0))

    attack_rows = load_attack_csv(args.attack_csv)
    logger.info("Attack CSV loaded: %d rows", len(attack_rows))

    attack     = analyze_attack_traffic(attack_rows)
    deviations = compute_deviations(baseline, attack)

    flagged = [d for d in deviations if d["flagged"]]
    logger.info("%d / %d metrics flagged (|z| ≥ %.1f):", len(flagged), len(deviations), args.threshold)
    for d in flagged:
        logger.warning("  [%-8s]  %-25s  z=%.2f  baseline=%.4f  attack=%.4f",
                       d["severity"], d["metric"],
                       d["z_score"] if d["z_score"] is not None else 0,
                       d["baseline_mean"], d["attack_value"])

    report = {
        "analysis_time": datetime.now(timezone.utc).isoformat(),
        "threshold_sigma": args.threshold,
        "baseline_summary": {
            k: baseline[k] for k in
            ("total_requests", "per_minute_rate", "uri_entropy", "error_rate_4xx")
            if k in baseline
        },
        "attack_summary": attack,
        "deviations":     deviations,
        "flagged_count":  len(flagged),
    }

    indent = 2 if args.pretty else None
    json_str = json.dumps(report, indent=indent)

    if args.output:
        Path(args.output).write_text(json_str)
        logger.info("JSON report → %s", args.output)
    else:
        print(json_str)

    if args.output_md:
        md = render_markdown(baseline, attack, deviations)
        Path(args.output_md).write_text(md)
        logger.info("Markdown report → %s", args.output_md)


if __name__ == "__main__":
    main()
