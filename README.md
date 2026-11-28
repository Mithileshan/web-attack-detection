# Web Traffic Anomaly Detection

An offline Python workflow for comparing a recorded HTTP access window with a known-good baseline. It scores request rate, HTTP error rates, URI entropy, and response size to help analysts identify where traffic changed. The repository also includes reference Splunk rules for analysts working with historical logs.

## Reproduce the offline check

From the repository root with Python 3.10 or later:

```bash
python src/deviation_analysis.py --baseline samples/offline_baseline.json --attack-csv samples/offline_observation.csv --pretty
```

The existing CLI uses the option name `--attack-csv` for the observed access logs. Both fixtures contain synthetic requests to ordinary application paths. Four HTTP 503 responses in the observation model a service incident. The detector flagged the 5xx rate alone and reported zero signature matches. [Verification evidence](results/offline-verification.md)

## Analyze your own sanitized exports

1. Normalize baseline and observation exports with consistent timestamps, status codes, and route names. Remove credentials and personal data before analysis.
2. Build baseline JSON from the known-good rows using `compute_baseline_stats` in [src/build_baseline.py](src/build_baseline.py). The function accepts dictionaries with a timestamp, URI, integer status code and response size, and numeric duration in milliseconds. The bundled [baseline CSV](samples/offline_baseline.csv) shows the input format.
3. Run [the analyzer](src/deviation_analysis.py) with the baseline JSON and observation CSV. Its JSON output includes measured values, z-scores, and per-metric flags.
4. Interpret alerts with application and deployment context. Review the [Splunk rules](configs/splunk_detection_rules.spl) against your own log fields and source types before using them.

## What the scores mean

The current scoring path flags deviations when the absolute z-score reaches 2.0. Request-rate and response-size comparisons use baseline statistics. The error-rate and URI entropy comparisons use fixed scale assumptions. Treat the output as a triage signal. Thin baselines, routine workload changes, and instrumentation differences can all change the scores.

The offline check verifies one known 5xx shift. It does not establish detector precision, recall, or production coverage. The repository retains a [historical sample report](samples/sample_deviation_report.json) separately from the synthetic check.
