# Detector evaluation

Mode `rules` · Rows evaluated 460

Only `likely_scam` counts as positive. Both `suspicious` and `likely_safe` count as negative.
Metrics with a zero denominator are reported as 0%. Scam types are the dataset's labels.
Synthetic results describe performance on generated examples.
False positives are ranked from highest score. False negatives are ranked from lowest score.
Ties follow CSV order.

## Detector coverage

- LLM rows — 0
- Rules-only rows — 460
- `not_configured` — 460

## LLM metrics

No rows.


## Rules-only metrics

| Group | Samples | Suspicious | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: | ---: |
| Overall | 460 | 460 | 0.00% | 0.00% | 0.00% |
| Type · `bank` | 91 | 91 | 0.00% | 0.00% | 0.00% |
| Type · `crypto` | 16 | 16 | 0.00% | 0.00% | 0.00% |
| Type · `family` | 32 | 32 | 0.00% | 0.00% | 0.00% |
| Type · `investment` | 16 | 16 | 0.00% | 0.00% | 0.00% |
| Type · `job` | 17 | 17 | 0.00% | 0.00% | 0.00% |
| Type · `otp` | 20 | 20 | 0.00% | 0.00% | 0.00% |
| Type · `parcel` | 62 | 62 | 0.00% | 0.00% | 0.00% |
| Type · `unknown` | 206 | 206 | 0.00% | 0.00% | 0.00% |
| Source · `public` | 300 | 300 | 0.00% | 0.00% | 0.00% |
| Source · `synthetic` | 160 | 160 | 0.00% | 0.00% | 0.00% |
| Source · `public:imc25-smishing` | 55 | 55 | 0.00% | 0.00% | 0.00% |
| Source · `public:mendeley-sms-phishing` | 95 | 95 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-enron` | 75 | 75 | 0.00% | 0.00% | 0.00% |
| Source · `public:zenodo-nazario` | 75 | 75 | 0.00% | 0.00% | 0.00% |

### Confusion table

| Expected label | likely_scam | suspicious | likely_safe |
| --- | ---: | ---: | ---: |
| scam | 0 | 250 | 0 |
| legitimate | 0 | 210 | 0 |

### Worst false positives

None.

### Worst false negatives

| Scam type | Expected label |
| --- | --- |
| `bank` | scam |
| `unknown` | scam |
| `parcel` | scam |
| `bank` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `bank` | scam |
| `unknown` | scam |
| `unknown` | scam |
| `unknown` | scam |
