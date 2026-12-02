# Detector evaluation

Mode `hybrid` · Rows evaluated 96

The strict metrics count `likely_scam` as positive. The broader metrics also count `suspicious`.
For groups with scams, metrics with a zero denominator are shown as 0%.
For legitimate-only groups, the false-positive rate is the share flagged at that cutoff.
Specificity is the share that did not receive a flag at that cutoff.
Scam types are the dataset's labels.
Synthetic results describe performance on generated examples.
The strict error lists rank false positives from highest score and false negatives from lowest score.
Ties follow CSV order.

## Detector coverage

- LLM rows — 95
- Rules-only rows — 1
- `provider_error` — 1
- `used` — 95

## LLM metrics

### Likely scam only

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 95 | 9 | 100.00% | 85.94% | 92.44% |
| Type · `bank` | 23 | 1 | 100.00% | 90.00% | 94.74% |
| Type · `digital-arrest` | 10 | 1 | 100.00% | 90.00% | 94.74% |
| Type · `electricity` | 9 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `investment` | 10 | 3 | 100.00% | 70.00% | 82.35% |
| Type · `job` | 10 | 3 | 100.00% | 70.00% | 82.35% |
| Type · `parcel` | 16 | 1 | 100.00% | 87.50% | 93.33% |
| Type · `upi` | 8 | 0 | 100.00% | 100.00% | 100.00% |
| Source · `synthetic-india` | 95 | 9 | 100.00% | 85.94% | 92.44% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 9 | 0 | 0.00% | 100.00% |

### Suspicious or likely scam

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 95 | 9 | 100.00% | 100.00% | 100.00% |
| Type · `bank` | 23 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `digital-arrest` | 10 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `electricity` | 9 | 0 | 100.00% | 100.00% | 100.00% |
| Type · `investment` | 10 | 3 | 100.00% | 100.00% | 100.00% |
| Type · `job` | 10 | 3 | 100.00% | 100.00% | 100.00% |
| Type · `parcel` | 16 | 1 | 100.00% | 100.00% | 100.00% |
| Type · `upi` | 8 | 0 | 100.00% | 100.00% | 100.00% |
| Source · `synthetic-india` | 95 | 9 | 100.00% | 100.00% | 100.00% |

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Type · `otp` | 9 | 0 | 0.00% | 100.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 55 | 9 | 0 |
| legitimate | 0 | 0 | 31 |

### Worst false positives

None.

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `bank` | scam |
| `digital-arrest` | scam |
| `parcel` | scam |
| `job` | scam |
| `job` | scam |
| `job` | scam |
| `investment` | scam |
| `investment` | scam |
| `investment` | scam |


## Rules-only metrics

### Likely scam only

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Overall | 1 | 0 | 0.00% | 100.00% |
| Type · `otp` | 1 | 0 | 0.00% | 100.00% |
| Source · `synthetic-india` | 1 | 0 | 0.00% | 100.00% |

### Suspicious or likely scam

#### Legitimate-only groups

| Group | Samples | Suspicious | False-positive rate | Specificity |
| --- | ---: | ---: | ---: | ---: |
| Overall | 1 | 0 | 0.00% | 100.00% |
| Type · `otp` | 1 | 0 | 0.00% | 100.00% |
| Source · `synthetic-india` | 1 | 0 | 0.00% | 100.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 0 | 0 | 0 |
| legitimate | 0 | 0 | 1 |

### Worst false positives

None.

### Worst false negatives

None.
