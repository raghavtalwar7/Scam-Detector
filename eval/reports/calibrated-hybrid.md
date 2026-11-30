# Detector evaluation

Mode `hybrid` · Rows evaluated 60

The strict metrics count `likely_scam` as positive. The broader metrics also count `suspicious`.
Metrics with a zero denominator are reported as 0%. Scam types are the dataset's labels.
Synthetic results describe performance on generated examples.
The strict error lists rank false positives from highest score and false negatives from lowest score.
Ties follow CSV order.

## Detector coverage

- LLM rows — 60
- Rules-only rows — 0
- `used` — 60

## LLM metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 60 | 7 | 100.00% | 80.00% | 88.89% |
| Type · `bank` | 13 | 1 | 100.00% | 90.00% | 94.74% |
| Type · `crypto` | 2 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 5 | 1 | 100.00% | 75.00% | 85.71% |
| Type · `investment` | 2 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 3 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `otp` | 3 | 0 | 0.00% | 0.00% | 0.00% |
| Type · `parcel` | 10 | 2 | 100.00% | 71.43% | 83.33% |
| Type · `unknown` | 22 | 3 | 100.00% | 57.14% | 72.73% |
| Source · `public` | 38 | 7 | 100.00% | 68.18% | 81.08% |
| Source · `synthetic` | 22 | 0 | 100.00% | 100.00% | 100.00% |
| Source · `public:imc25-smishing` | 8 | 4 | 100.00% | 50.00% | 66.67% |
| Source · `public:mendeley-sms-phishing` | 13 | 2 | 100.00% | 60.00% | 75.00% |
| Source · `public:zenodo-enron` | 8 | 0 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 9 | 1 | 100.00% | 88.89% | 94.12% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 60 | 7 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 13 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `crypto` | 2 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 5 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `investment` | 2 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 3 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `otp` | 3 | 0 | 0.00% | 0.00% | 0.00% |
| Type · `parcel` | 10 | 2 | 100.00% | 100.00% | 100.00% |
| Type · `unknown` | 22 | 3 | 100.00% | 100.00% | 100.00% |
| Source · `public` | 38 | 7 | 100.00% | 100.00% | 100.00% |
| Source · `synthetic` | 22 | 0 | 100.00% | 100.00% | 100.00% |
| Source · `public:imc25-smishing` | 8 | 4 | 100.00% | 100.00% | 100.00% |
| Source · `public:mendeley-sms-phishing` | 13 | 2 | 100.00% | 100.00% | 100.00% |
| Source · `public:zenodo-enron` | 8 | 0 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 9 | 1 | 100.00% | 100.00% | 100.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 28 | 7 | 0 |
| legitimate | 0 | 0 | 25 |

### Worst false positives

None.

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `unknown` | scam |
| `unknown` | scam |
| `bank` | scam |
| `parcel` | scam |
| `parcel` | scam |
| `family` | scam |
| `unknown` | scam |


## Rules-only metrics

No rows.
