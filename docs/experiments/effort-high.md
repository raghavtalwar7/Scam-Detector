# Effort experiment arm B

- Branch `experiment/effort-high`, created from `fb2827d88345d49670f1a6e3c07b5aa61a010c61`, the starting commit of arm A.
- Model GPT-6.2 Sol with high effort, as specified in the experiment prompt.
- Elapsed wall time **8m 50s**, measured from the first repository inspection through verification.

## Changes

The rules can now return `likely_scam` when an English message explicitly makes an upfront payment a condition of receiving a prize, inheritance, or loan. The check handles direct requests, stated fee requirements, and a payment request immediately after a clear promise with wording such as “in advance” or “to claim it.” It uses `advance_fee` evidence and highlights the original payment wording.

| File | Lines added | Lines removed |
| --- | ---: | ---: |
| `app/detector/rules.py` | 62 | 1 |
| `app/detector/translations.py` | 1 | 0 |
| `tests/test_web_mvp.py` | 46 | 0 |
| `tests/test_eval_dataset.py` | 5 | 3 |
| `eval/data/eval.csv` | 10 | 0 |
| `eval/README.md` | 5 | 5 |
| `docs/evidence-log.md` | 1 | 0 |
| `docs/experiments/effort-high.md` | 53 | 0 |

## Tests

Added 20 rules-only API cases in two parametrized tests. Nine cover the three scam types, exact quotes, and offline verdicts. Eleven cover negation, someone else paying, unrelated or post-disbursement fees, and URL text. Updated the dataset coverage test to require six scam examples and four legitimate controls tagged `synthetic` and `advance-fee`.

Ruff passed. On Ubuntu, all 299 non-browser tests passed. On Windows, all 18 browser tests passed in Chrome. The Windows run of the full suite had two failures in existing automation tests that depend on Unix file modes or Bash paths. Both passed on Ubuntu.

## New 10-row rules-only evaluation

The six synthetic scams cover two prize, two inheritance, and two loan examples. The four legitimate examples cover a free prize, an estate that paid its own fee, a loan fee estimate, and a fee deducted at closing.

| Detector | Scam verdicts `likely_scam` / `suspicious` / `likely_safe` | Legitimate verdicts `likely_scam` / `suspicious` / `likely_safe` | Strict recall | Broad recall |
| --- | --- | --- | ---: | ---: |
| Starting commit | 0 / 1 / 5 | 0 / 0 / 4 | 0.00% | 16.67% |
| Arm B | 6 / 0 / 0 | 0 / 0 / 4 | 100.00% | 100.00% |

Arm B had 100.00% precision, recall, and F1 at both cutoffs on these synthetic fixtures. Strict counts `likely_scam`. Broad also counts `suspicious`.

## Full rules-only evaluation

Ran `python eval/run_eval.py --mode rules` on all 470 rows, with zero LLM calls. The six new scams were the only rows marked `likely_scam`. Another 25 scams and one legitimate message were marked `suspicious`. The other 225 scams and 213 legitimate messages were marked `likely_safe`.

| Source | Rows | Strict precision / recall / F1 | Broad precision / recall / F1 |
| --- | ---: | --- | --- |
| Overall | 470 | 100.00% / 2.34% / 4.58% | 96.88% / 12.11% / 21.53% |
| Public subtotal | 300 | 0.00% / 0.00% / 0.00% | 100.00% / 12.67% / 22.49% |
| `public:imc25-smishing` | 55 | 0.00% / 0.00% / 0.00% | 100.00% / 7.27% / 13.56% |
| `public:mendeley-sms-phishing` | 95 | 0.00% / 0.00% / 0.00% | 100.00% / 20.00% / 33.33% |
| `public:zenodo-nazario` | 75 | 0.00% / 0.00% / 0.00% | 100.00% / 14.67% / 25.58% |
| `public:zenodo-enron` | 75 | 0.00% false-positive rate | 0.00% false-positive rate |
| `synthetic` | 170 | 100.00% / 5.66% / 10.71% | 92.31% / 11.32% / 20.17% |

All 460 original verdicts and scores matched the starting commit. The original set had 0.00% strict recall and 10.00% broad recall. The six new detections came from scenarios written for this experiment, so they measure coverage of those examples.
