# Detector evaluation

Mode `hybrid` · Rows evaluated 460

The strict metrics count `likely_scam` as positive. The broader metrics also count `suspicious`.
Metrics with a zero denominator are reported as 0%. Scam types are the dataset's labels.
Synthetic results describe performance on generated examples.
The strict error lists rank false positives from highest score and false negatives from lowest score.
Ties follow CSV order.

## Detector coverage

- LLM rows — 459
- Rules-only rows — 1
- `invalid_response` — 1
- `used` — 459

## LLM metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 459 | 115 | 98.09% | 61.60% | 75.68% |
| Type · `bank` | 91 | 19 | 96.61% | 80.28% | 87.69% |
| Type · `crypto` | 16 | 12 | 100.00% | 25.00% | 40.00% |
| Type · `family` | 32 | 14 | 100.00% | 40.74% | 57.89% |
| Type · `investment` | 16 | 8 | 100.00% | 50.00% | 66.67% |
| Type · `job` | 17 | 7 | 100.00% | 58.82% | 74.07% |
| Type · `otp` | 19 | 15 | 0.00% | 0.00% | 0.00% |
| Type · `parcel` | 62 | 14 | 100.00% | 64.29% | 78.26% |
| Type · `unknown` | 206 | 26 | 100.00% | 60.66% | 75.51% |
| Source · `public` | 300 | 52 | 100.00% | 64.00% | 78.05% |
| Source · `synthetic` | 159 | 63 | 95.08% | 58.00% | 72.05% |
| Source · `public:imc25-smishing` | 55 | 23 | 100.00% | 52.73% | 69.05% |
| Source · `public:mendeley-sms-phishing` | 95 | 2 | 100.00% | 90.00% | 94.74% |
| Source · `public:zenodo-enron` | 75 | 3 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 75 | 24 | 100.00% | 65.33% | 79.03% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 459 | 115 | 89.71% | 97.60% | 93.49% |
| Type · `bank` | 91 | 19 | 89.74% | 98.59% | 93.96% |
| Type · `crypto` | 16 | 12 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 32 | 14 | 100.00% | 92.59% | 96.15% |
| Type · `investment` | 16 | 8 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 17 | 7 | 100.00% | 100.00% | 100.00% |
| Type · `otp` | 19 | 15 | 0.00% | 0.00% | 0.00% |
| Type · `parcel` | 62 | 14 | 97.56% | 95.24% | 96.39% |
| Type · `unknown` | 206 | 26 | 95.24% | 98.36% | 96.77% |
| Source · `public` | 300 | 52 | 97.97% | 96.67% | 97.32% |
| Source · `synthetic` | 159 | 63 | 79.84% | 99.00% | 88.39% |
| Source · `public:imc25-smishing` | 55 | 23 | 100.00% | 94.55% | 97.20% |
| Source · `public:mendeley-sms-phishing` | 95 | 2 | 100.00% | 100.00% | 100.00% |
| Source · `public:zenodo-enron` | 75 | 3 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 75 | 24 | 100.00% | 97.33% | 98.65% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 154 | 90 | 6 |
| legitimate | 3 | 25 | 181 |

### Worst false positives

| Scam type | Expected label |
| --- | --- |
| `bank` | legitimate |
| `bank` | legitimate |
| `otp` | legitimate |

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `bank` | scam |
| `parcel` | scam |
| `family` | scam |
| `unknown` | scam |
| `parcel` | scam |
| `family` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `bank` | scam |
| `bank` | scam |


## Rules-only metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 1 | 0 | 0.00% | 0.00% | 0.00% |
| Type · `otp` | 1 | 0 | 0.00% | 0.00% | 0.00% |
| Source · `public` | 0 | 0 | 0.00% | 0.00% | 0.00% |
| Source · `synthetic` | 1 | 0 | 0.00% | 0.00% | 0.00% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 1 | 0 | 0.00% | 0.00% | 0.00% |
| Type · `otp` | 1 | 0 | 0.00% | 0.00% | 0.00% |
| Source · `public` | 0 | 0 | 0.00% | 0.00% | 0.00% |
| Source · `synthetic` | 1 | 0 | 0.00% | 0.00% | 0.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 0 | 0 | 0 |
| legitimate | 0 | 0 | 1 |

### Worst false positives

None.

### Worst false negatives

None.
