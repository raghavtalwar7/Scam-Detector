# Detector evaluation

Mode `rules` · Rows evaluated 621

The strict metrics count `likely_scam` as positive. The broader metrics also count `suspicious`.
For groups with scams, metrics with a zero denominator are shown as 0%.
For legitimate-only groups, the false-positive rate is the share flagged at that cutoff.
Specificity is the share that did not receive a flag at that cutoff.
Scam types are the dataset's labels.
Synthetic results describe performance on generated examples.
The strict error lists rank false positives from highest score and false negatives from lowest score.
Ties follow CSV order.

## Detector coverage

- LLM rows — 0
- Rules-only rows — 621
- `not_configured` — 621

## LLM metrics

No rows.


## Rules-only metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 621 | 43 | 100.00% | 20.00% | 33.33% |
| Type · `advance-fee` | 10 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 132 | 19 | 100.00% | 16.48% | 28.30% |
| Type · `crypto` | 16 | 1 | 0.00% | 0.00% | 0.00% |
| Type · `digital-arrest` | 15 | 0 | 100.00% | 66.67% | 80.00% |
| Type · `electricity` | 12 | 0 | 100.00% | 81.82% | 90.00% |
| Type · `family` | 32 | 1 | 0.00% | 0.00% | 0.00% |
| Type · `investment` | 29 | 2 | 100.00% | 27.59% | 43.24% |
| Type · `job` | 32 | 3 | 100.00% | 21.88% | 35.90% |
| Type · `parcel` | 93 | 9 | 100.00% | 13.56% | 23.88% |
| Type · `unknown` | 206 | 8 | 0.00% | 0.00% | 0.00% |
| Type · `upi` | 13 | 0 | 100.00% | 69.23% | 81.82% |
| Source · `public` | 300 | 20 | 0.00% | 0.00% | 0.00% |
| Source · `public:imc25-smishing` | 55 | 5 | 0.00% | 0.00% | 0.00% |
| Source · `public:mendeley-sms-phishing` | 95 | 4 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 75 | 11 | 0.00% | 0.00% | 0.00% |
| Source · `synthetic` | 170 | 7 | 100.00% | 5.66% | 10.71% |
| Source · `synthetic-india` | 151 | 16 | 100.00% | 63.46% | 77.65% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 31 | 0 | 0.00% | 100.00% |
| Source · `public:zenodo-enron` | 75 | 0 | 0.00% | 100.00% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 621 | 43 | 99.13% | 31.67% | 48.00% |
| Type · `advance-fee` | 10 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 132 | 19 | 97.06% | 36.26% | 52.80% |
| Type · `crypto` | 16 | 1 | 100.00% | 6.25% | 11.76% |
| Type · `digital-arrest` | 15 | 0 | 100.00% | 66.67% | 80.00% |
| Type · `electricity` | 12 | 0 | 100.00% | 81.82% | 90.00% |
| Type · `family` | 32 | 1 | 100.00% | 3.70% | 7.14% |
| Type · `investment` | 29 | 2 | 100.00% | 34.48% | 51.28% |
| Type · `job` | 32 | 3 | 100.00% | 31.25% | 47.62% |
| Type · `parcel` | 93 | 9 | 100.00% | 28.81% | 44.74% |
| Type · `unknown` | 206 | 8 | 100.00% | 13.11% | 23.19% |
| Type · `upi` | 13 | 0 | 100.00% | 69.23% | 81.82% |
| Source · `public` | 300 | 20 | 100.00% | 13.33% | 23.53% |
| Source · `public:imc25-smishing` | 55 | 5 | 100.00% | 9.09% | 16.67% |
| Source · `public:mendeley-sms-phishing` | 95 | 4 | 100.00% | 20.00% | 33.33% |
| Source · `public:zenodo-nazario` | 75 | 11 | 100.00% | 14.67% | 25.58% |
| Source · `synthetic` | 170 | 7 | 92.31% | 11.32% | 20.17% |
| Source · `synthetic-india` | 151 | 16 | 100.00% | 78.85% | 88.17% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 31 | 0 | 0.00% | 100.00% |
| Source · `public:zenodo-enron` | 75 | 0 | 0.00% | 100.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 72 | 42 | 246 |
| legitimate | 0 | 1 | 260 |

### Worst false positives

None.

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `bank` | scam |
| `unknown` | scam |
| `parcel` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `bank` | scam |
| `bank` | scam |
| `unknown` | scam |
