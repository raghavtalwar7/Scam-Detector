# Detector evaluation

Mode `rules` · Rows evaluated 566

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
- Rules-only rows — 566
- `not_configured` — 566

## LLM metrics

No rows.


## Rules-only metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 566 | 38 | 100.00% | 16.56% | 28.42% |
| Type · `advance-fee` | 10 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 114 | 18 | 100.00% | 7.41% | 13.79% |
| Type · `crypto` | 16 | 1 | 0.00% | 0.00% | 0.00% |
| Type · `digital-arrest` | 10 | 0 | 100.00% | 90.00% | 94.74% |
| Type · `electricity` | 9 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 32 | 1 | 0.00% | 0.00% | 0.00% |
| Type · `investment` | 26 | 2 | 100.00% | 26.92% | 42.42% |
| Type · `job` | 27 | 3 | 100.00% | 22.22% | 36.36% |
| Type · `parcel` | 78 | 5 | 100.00% | 6.00% | 11.32% |
| Type · `unknown` | 206 | 8 | 0.00% | 0.00% | 0.00% |
| Type · `upi` | 8 | 0 | 100.00% | 100.00% | 100.00% |
| Source · `public` | 300 | 20 | 0.00% | 0.00% | 0.00% |
| Source · `public:imc25-smishing` | 55 | 5 | 0.00% | 0.00% | 0.00% |
| Source · `public:mendeley-sms-phishing` | 95 | 4 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 75 | 11 | 0.00% | 0.00% | 0.00% |
| Source · `synthetic` | 170 | 7 | 100.00% | 5.66% | 10.71% |
| Source · `synthetic-india` | 96 | 11 | 100.00% | 73.44% | 84.68% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 30 | 0 | 0.00% | 100.00% |
| Source · `public:zenodo-enron` | 75 | 0 | 0.00% | 100.00% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 566 | 38 | 98.90% | 28.12% | 43.80% |
| Type · `advance-fee` | 10 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 114 | 18 | 95.83% | 28.40% | 43.81% |
| Type · `crypto` | 16 | 1 | 100.00% | 6.25% | 11.76% |
| Type · `digital-arrest` | 10 | 0 | 100.00% | 90.00% | 94.74% |
| Type · `electricity` | 9 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `family` | 32 | 1 | 100.00% | 3.70% | 7.14% |
| Type · `investment` | 26 | 2 | 100.00% | 34.62% | 51.43% |
| Type · `job` | 27 | 3 | 100.00% | 33.33% | 50.00% |
| Type · `parcel` | 78 | 5 | 100.00% | 16.00% | 27.59% |
| Type · `unknown` | 206 | 8 | 100.00% | 13.11% | 23.19% |
| Type · `upi` | 8 | 0 | 100.00% | 100.00% | 100.00% |
| Source · `public` | 300 | 20 | 100.00% | 13.33% | 23.53% |
| Source · `public:imc25-smishing` | 55 | 5 | 100.00% | 9.09% | 16.67% |
| Source · `public:mendeley-sms-phishing` | 95 | 4 | 100.00% | 20.00% | 33.33% |
| Source · `public:zenodo-nazario` | 75 | 11 | 100.00% | 14.67% | 25.58% |
| Source · `synthetic` | 170 | 7 | 92.31% | 11.32% | 20.17% |
| Source · `synthetic-india` | 96 | 11 | 100.00% | 90.62% | 95.08% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 30 | 0 | 0.00% | 100.00% |
| Source · `public:zenodo-enron` | 75 | 0 | 0.00% | 100.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 53 | 37 | 230 |
| legitimate | 0 | 1 | 245 |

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
