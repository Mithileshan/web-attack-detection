# Offline verification

Executed on Windows with Python 3.10.11 on November 28, 2026. No network traffic or dependencies were needed for the check.

The baseline and observation each contain 12 synthetic rows spread over two minute buckets. Both use the same paths, response sizes, and request rate. The baseline uses HTTP 200 throughout. The observation changes four status codes to HTTP 503.

The baseline JSON was generated from `samples/offline_baseline.csv` by reading the CSV, converting status and byte counts to integers and duration to a float, and calling `compute_baseline_stats`. The checked-in JSON contains the resulting summary. The analyzer ran with its default settings and wrote its result locally as JSON.

| Check | Observed |
|---|---|
| Baseline request rate | 6.0 requests per occupied minute |
| Observed status distribution | 8 HTTP 200 and 4 HTTP 503 |
| Observed 5xx rate | 33.33% |
| 5xx z-score | 33.33 against a baseline rate of 0 with the detector's fixed 0.01 scale |
| Flagged metrics | 1 of 5, `error_rate_5xx` |
| Signature matches | 0 |

The command exited successfully. Assertions checked both input counts, the status distribution, the exact flagged metric and score, and the empty signature result. The check exercised anomaly scoring for a synthetic service incident. Splunk rules and the historical capture were outside this run.
