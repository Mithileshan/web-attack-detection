# Web Attack Detection & Behavioral Baseline Analysis

> Establishes a statistical baseline of normal DVWA traffic, then simulates four web attack classes (SQLi, XSS, directory traversal, brute-force) and uses z-score deviation analysis to detect each attack — demonstrating that behavioral anomaly detection complements static signature rules.

![MITRE ATT&CK T1190](https://img.shields.io/badge/MITRE%20ATT%26CK-T1190%20Exploit%20Public--Facing%20App-red)
![MITRE ATT&CK T1595](https://img.shields.io/badge/MITRE%20ATT%26CK-T1595%20Active%20Scanning-red)
![MITRE ATT&CK T1059](https://img.shields.io/badge/MITRE%20ATT%26CK-T1059%20Command%20%26%20Scripting-red)
![Python](https://img.shields.io/badge/Python-3.10+-blue?logo=python)
![DVWA](https://img.shields.io/badge/Target-DVWA-orange)

---

## Objective

Demonstrates **behavioral baseline detection** — the methodology used by enterprise WAFs and UEBA platforms. Rather than asking "does this request contain a SQL keyword?", we ask: "does this traffic pattern deviate significantly from what is statistically normal for this application?"

Specifically:
- Generating and measuring a realistic normal traffic baseline
- Detecting attacks by their statistical signature across four metrics: request rate, error rate, URI entropy, and response size
- Computing **z-scores** to quantify how far attack traffic deviates from baseline
- Documenting which attacks static rules catch vs. what only behavioral analysis reveals

This project models the analysis workflow that detection engineers use when building adaptive WAF rules.

---

## Architecture

```
Phase 1 — Baseline capture:

  build_baseline.py ──HTTP──► DVWA localhost:8080
  (human-paced visits,                │
   realistic think-times)             │ Apache access log
                                      ▼
                              baseline_stats.json
                              (μ, σ of: rate, errors,
                               URI entropy, resp size)

Phase 2 — Attack simulation:

  simulate_attacks.sh:
    SQLi (curl + sqlmap)  ─┐
    XSS (curl payloads)   ─┤──► DVWA localhost:8080
    Traversal (curl)      ─┤         │
    Brute-force (Hydra)   ─┘         │ access logs + PCAP
    Nikto scan            ──────────►│
                                     ▼
                             attack_traffic.csv

Phase 3 — Deviation analysis:

  deviation_analysis.py
    ┌─────────────────┐       ┌─────────────────┐
    │ baseline_stats  │──────►│  z-score per    │──► JSON report
    │ .json           │       │  metric         │──► Markdown table
    └─────────────────┘       └─────────────────┘
    ┌─────────────────┐               │
    │ attack_traffic  │───────────────┘
    │ .csv            │
    └─────────────────┘
```

---

## Tools & Stack

| Tool | Purpose |
|------|---------|
| Python 3 + requests | `build_baseline.py` — realistic traffic generator |
| Python 3 + statistics | `deviation_analysis.py` — z-score analysis |
| DVWA (Docker) | Deliberately vulnerable PHP web application |
| curl | Manual injection payloads |
| sqlmap 1.7 | Automated SQL injection |
| Nikto 2.1 | Web vulnerability scanner |
| Hydra 9.4 | HTTP form brute-force |
| Splunk Free / ELK | SIEM rule testing |

---

## Setup

```bash
# 1. Start DVWA
cd docker/
docker compose up -d dvwa

# 2. Initialize database (first run only)
# Visit http://localhost:8080/setup.php → click "Create / Reset Database"

# 3. Set security to LOW
# http://localhost:8080/security.php → Security Level: Low → Submit

# 4. Verify login: admin / password
curl -c /tmp/dvwa.cookies -s http://localhost:8080/login.php | grep -o "DVWA"

# 5. Install Python dependencies
pip3 install requests
```

---

## How to Run

### Step 1 — Generate baseline (10 minutes of normal traffic)

```bash
# Capture tshark in background
sudo tshark -i lo -f "tcp port 8080" \
    -T fields -E header=y -E separator=, -E quote=d \
    -e frame.time_epoch -e ip.src -e ip.dst \
    -e tcp.dstport -e frame.len \
    > captures/baseline_traffic.csv &
TSHARK_PID=$!

# Generate human-paced traffic
python3 src/build_baseline.py \
    --url http://localhost:8080 \
    --duration 600 \
    --output baseline_stats.json \
    --raw-log raw_baseline.csv

kill $TSHARK_PID
```

### Step 2 — Simulate attacks

```bash
# Capture attack traffic
sudo tshark -i lo -f "tcp port 8080" \
    -T fields -E header=y -E separator=, -E quote=d \
    -e frame.time_epoch -e ip.src -e ip.dst \
    -e tcp.dstport -e frame.len \
    > captures/attack_traffic.csv &
TSHARK_PID=$!

bash src/simulate_attacks.sh http://localhost:8080

kill $TSHARK_PID

# Or run individual attacks manually:
# SQL Injection
curl -b /tmp/dvwa.cookies \
  "http://localhost:8080/vulnerabilities/sqli/?id=1%27+UNION+SELECT+user%28%29%2Cpassword+FROM+users--+-&Submit=Submit"

# Directory traversal
curl -b /tmp/dvwa.cookies \
  "http://localhost:8080/vulnerabilities/fi/?page=../../../../../../etc/passwd"

# Nikto web scan
nikto -h http://localhost:8080 -Tuning 1234

# Hydra brute-force
hydra -l admin -P /usr/share/wordlists/rockyou.txt localhost \
    http-post-form "/login.php:username=^USER^&password=^PASS^&Login=Login:Login failed" \
    -t 4 -f -s 8080
```

### Step 3 — Run deviation analysis

```bash
python3 src/deviation_analysis.py \
    --baseline baseline_stats.json \
    --attack-csv raw_attack.csv \
    --threshold 2.0 \
    --output samples/deviation_report.json \
    --output-md docs/web_attack_analysis.md \
    --pretty
```

---

## Sample Output

### `deviation_analysis.py` stderr

```
2026-04-24T17:30:12  [INFO    ]  Baseline loaded: 412 requests, 4.1 req/min mean
2026-04-24T17:30:12  [INFO    ]  Attack CSV loaded: 8341 rows
2026-04-24T17:30:14  [INFO    ]  4 / 4 metrics flagged (|z| ≥ 2.0):
2026-04-24T17:30:14  [WARNING ]  [CRITICAL]  request_rate       z=94.34   baseline=4.12   attack=139.02
2026-04-24T17:30:14  [WARNING ]  [CRITICAL]  error_rate_4xx     z=19.40   baseline=0.024  attack=0.412
2026-04-24T17:30:14  [WARNING ]  [CRITICAL]  uri_entropy        z=11.60   baseline=0.31   attack=0.89
2026-04-24T17:30:14  [WARNING ]  [CRITICAL]  response_size_mean z=-8.71   baseline=4821   attack=2103
```

### Deviation report (`samples/sample_deviation_report.json`)

```json
{
  "baseline_summary": { "total_requests": 412, "per_minute_rate": {"mean": 4.12}, "uri_entropy": 0.31 },
  "attack_summary":   { "total_requests": 8341, "per_minute_rate": {"mean": 139.02}, "uri_entropy": 0.89,
    "attack_signatures_hit": { "sqli_union": 47, "sqli_quote": 183, "traversal_dot": 62, "scanner_ua": 6024 }
  },
  "deviations": [
    { "metric": "request_rate",  "z_score": 94.34, "severity": "CRITICAL", "flagged": true },
    { "metric": "error_rate_4xx","z_score": 19.40, "severity": "CRITICAL", "flagged": true },
    { "metric": "uri_entropy",   "z_score": 11.60, "severity": "CRITICAL", "flagged": true }
  ]
}
```

---

## Detection Logic

### Why z-score instead of static thresholds?

A static rule "flag > 50 requests/minute" is only correct if 50 is a sensible
threshold for *this specific application*. A high-traffic API might send 500
req/min normally; a slow CMS might send 3 req/min. Hardcoded thresholds
generate false positives on the former and miss attacks on the latter.

The **z-score** z = (x − μ) / σ normalises by the application's own
historical variance. An alert fires when the observation is > 2 standard
deviations above normal — regardless of whether "normal" is 3 req/min or 300.

### URI entropy as a scanner signal

Shannon entropy H = −Σ pᵢ log₂(pᵢ) measures the diversity of the URI
distribution. Normal human browsing concentrates on a handful of pages
(low entropy). A scanner like Nikto probes thousands of unique paths —
pushing normalised entropy above 0.7 (vs. typical baseline of 0.2–0.4).

This metric detects directory traversal scans and vulnerability scanners
**without requiring knowledge of specific payloads** — it works on novel
scanning tools that signature rules have never seen.

### Detection coverage matrix

| Attack | Signature Rule | Behavioral Deviation | Blind Spot |
|--------|:---:|:---:|---|
| SQLi (UNION) | ✓ URI match | ✓ Error rate spike | Time-based blind SQLi — no HTTP errors |
| XSS (Reflected) | ✓ `<script` in URI | — | Stored XSS: payload in DB, not URI |
| Directory Traversal | ✓ `../` pattern | ✓ URI entropy spike | Encoded traversal (`%2e%2e`) may bypass literal pattern |
| Nikto Scan | ✓ Scanner UA | ✓ Rate + entropy spike | Spoofed Chrome UA |
| Hydra Brute-force | — | ✓ Rate spike | Rate < 1 req/sec evades rate threshold |

---

## Limitations & Future Work

| Limitation | Impact | Mitigation |
|-----------|--------|-----------|
| Baseline requires calibration period | Cannot deploy immediately in new environments | Use rolling 7-day streamstats baseline in Splunk (zero cold-start) |
| Response size std assumes normal distribution | Non-normal distributions undermine z-score | Use robust estimators (MAD instead of σ) |
| URI entropy uses normalised Shannon H | Entropy depends on unique URI count, not just diversity | Switch to perplexity-based measure |
| No HTTP request body analysis | POST-based SQLi/XSS not fully covered | Add body logging in nginx (`$request_body`) |

---

## References

| Reference | ID / Link |
|-----------|-----------|
| MITRE ATT&CK — Exploit Public-Facing Application | [T1190](https://attack.mitre.org/techniques/T1190/) |
| MITRE ATT&CK — Active Scanning: Vulnerability Scanning | [T1595.002](https://attack.mitre.org/techniques/T1595/002/) |
| OWASP Top 10 — A03: Injection | https://owasp.org/Top10/A03_2021-Injection/ |
| OWASP Top 10 — A01: Broken Access Control | https://owasp.org/Top10/A01_2021-Broken_Access_Control/ |
| CWE-89 — SQL Injection | https://cwe.mitre.org/data/definitions/89.html |
| CWE-79 — Cross-site Scripting | https://cwe.mitre.org/data/definitions/79.html |
| Shannon, C.E. (1948) — "A Mathematical Theory of Communication" | Bell System Technical Journal |

---

## Project Structure

```
05-web-attack-detection/
├── src/
│   ├── build_baseline.py       # Normal traffic generator + stats computation
│   ├── deviation_analysis.py   # z-score deviation detector + report generator
│   └── simulate_attacks.sh     # Full attack suite with exact commands
├── configs/
│   └── splunk_detection_rules.spl   # 8 SPL rules: signatures + behavioral
├── samples/
│   └── sample_deviation_report.json
├── docker/
│   └── docker-compose.yml      # DVWA on port 8080
├── docs/
│   └── web_attack_analysis.md  # Generated report (deviation_analysis.py --output-md)
└── screenshots/
```
