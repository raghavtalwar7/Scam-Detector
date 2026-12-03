# Detector evaluation

Mode `hybrid` · Rows evaluated 621

The strict metrics count `likely_scam` as positive. The broader metrics also count `suspicious`.
For groups with scams, metrics with a zero denominator are shown as 0%.
For legitimate-only groups, the false-positive rate is the share flagged at that cutoff.
Specificity is the share that did not receive a flag at that cutoff.
Scam types are the dataset's labels.
Synthetic results describe performance on generated examples.
The strict error lists rank false positives from highest score and false negatives from lowest score.
Ties follow CSV order.

## Detector coverage

- LLM rows — 619
- Rules-only rows — 2
- `invalid_response` — 1
- `provider_error` — 1
- `used` — 619

## LLM metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 619 | 95 | 100.00% | 75.42% | 85.99% |
| Type · `advance-fee` | 10 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 132 | 19 | 100.00% | 82.42% | 90.36% |
| Type · `crypto` | 16 | 2 | 100.00% | 87.50% | 93.33% |
| Type · `digital-arrest` | 15 | 1 | 100.00% | 93.33% | 96.55% |
| Type · `electricity` | 11 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 32 | 7 | 100.00% | 74.07% | 85.11% |
| Type · `investment` | 29 | 6 | 100.00% | 79.31% | 88.46% |
| Type · `job` | 31 | 11 | 100.00% | 64.52% | 78.43% |
| Type · `parcel` | 93 | 20 | 100.00% | 64.41% | 78.35% |
| Type · `unknown` | 206 | 24 | 100.00% | 62.30% | 76.77% |
| Type · `upi` | 13 | 1 | 100.00% | 92.31% | 96.00% |
| Source · `public` | 300 | 55 | 100.00% | 62.00% | 76.54% |
| Source · `public:imc25-smishing` | 55 | 27 | 100.00% | 49.09% | 65.85% |
| Source · `public:mendeley-sms-phishing` | 95 | 4 | 100.00% | 80.00% | 88.89% |
| Source · `public:zenodo-nazario` | 75 | 23 | 100.00% | 66.67% | 80.00% |
| Source · `synthetic` | 170 | 19 | 100.00% | 87.74% | 93.47% |
| Source · `synthetic-india` | 149 | 21 | 100.00% | 82.35% | 90.32% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 31 | 3 | 0.00% | 100.00% |
| Source · `public:zenodo-enron` | 75 | 1 | 0.00% | 100.00% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 619 | 95 | 97.26% | 99.16% | 98.20% |
| Type · `advance-fee` | 10 | 1 | 85.71% | 100.00% | 92.31% |
| Type · `bank` | 132 | 19 | 95.74% | 98.90% | 97.30% |
| Type · `crypto` | 16 | 2 | 100.00% | 100.00% | 100.00% |
| Type · `digital-arrest` | 15 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `electricity` | 11 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 32 | 7 | 100.00% | 100.00% | 100.00% |
| Type · `investment` | 29 | 6 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 31 | 11 | 100.00% | 100.00% | 100.00% |
| Type · `parcel` | 93 | 20 | 98.28% | 96.61% | 97.44% |
| Type · `unknown` | 206 | 24 | 98.39% | 100.00% | 99.19% |
| Type · `upi` | 13 | 1 | 100.00% | 100.00% | 100.00% |
| Source · `public` | 300 | 55 | 99.32% | 98.00% | 98.66% |
| Source · `public:imc25-smishing` | 55 | 27 | 100.00% | 98.18% | 99.08% |
| Source · `public:mendeley-sms-phishing` | 95 | 4 | 100.00% | 100.00% | 100.00% |
| Source · `public:zenodo-nazario` | 75 | 23 | 100.00% | 97.33% | 98.65% |
| Source · `synthetic` | 170 | 19 | 94.64% | 100.00% | 97.25% |
| Source · `synthetic-india` | 149 | 21 | 97.14% | 100.00% | 98.55% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 31 | 3 | 9.68% | 90.32% |
| Source · `public:zenodo-enron` | 75 | 1 | 1.33% | 98.67% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 270 | 85 | 3 |
| legitimate | 0 | 10 | 251 |

### Worst false positives

None.

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `parcel` | scam |
| `parcel` | scam |
| `bank` | scam |
| `bank` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `bank` | scam |
| `bank` | scam |
| `bank` | scam |


## Rules-only metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 2 | 1 | 100.00% | 50.00% | 66.67% |
| Type · `electricity` | 1 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 1 | 1 | 0.00% | 0.00% | 0.00% |
| Source · `synthetic-india` | 2 | 1 | 100.00% | 50.00% | 66.67% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 2 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `electricity` | 1 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 1 | 1 | 100.00% | 100.00% | 100.00% |
| Source · `synthetic-india` | 2 | 1 | 100.00% | 100.00% | 100.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 1 | 1 | 0 |
| legitimate | 0 | 0 | 0 |

### Worst false positives

None.

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `job` | scam |
