# 05 Test · Detector calibration

## What the cache showed

The original hybrid run evaluated the first 20 CSV rows. All 20 were labeled scams from the public Mendeley SMS set, so the run measured recall and had no legitimate messages with which to measure false positives. The detector rated 8 as `likely_scam`, 10 as `suspicious`, and 2 as `likely_safe`. Strict recall was 40.00%. Counting both warning verdicts raised recall to 90.00%.

The cached predictions for the 12 strict misses all recorded `used`. The unchanged local rules found no evidence on 11 and found only urgency on one. The 10 suspicious results scored 0.50, the validated model's suspicious weight. The other two scored 0.00, which means neither had a grounded model tactic or a rule finding. The cache holds only the final verdict, score, and provider status. It cannot distinguish a cautious raw model verdict from a proposed scam verdict downgraded during quote validation.

| Signal in the missed cases | Cases | Historical verdicts |
| --- | ---: | --- |
| Tax, account, or card verification directed to a supplied contact | 5 | 5 suspicious |
| Parcel or order pretext with a supplied route | 2 | 2 suspicious |
| Prize, refund, or unsolicited offer | 4 | 3 suspicious, 1 likely safe |
| Vague solicitation with a link | 1 | 1 likely safe |

The old prompt and validator required payment or private-information requests for a high-confidence model verdict. That excluded some lures that sent the recipient to a supplied site or number before making either request. Local rules rarely recognized those lures. The hybrid merge already took the higher of the rule and model scores, so it did not downgrade a validated high-confidence assessment. It did have a separate false-positive problem when the model was unavailable. Its 0.40 fallback floor marked every legitimate message in the rules-only baseline as suspicious, including all 20 legitimate bank fixtures. [Original 460-row rules report](../../eval/reports/rules.md)

## Changes

- The prompt now checks for account and delivery pretexts, unexpected rewards, and supplied links or contacts. It distinguishes these from routine updates and verification through a known channel. A model-proposed `likely_scam` can use a grounded routing action with a separate exact quote for impersonation or a reward lure. Payment and private-information requests still require a separate corroborating cue.
- Local rules recognize specific account-recovery and reward-claim lures with a supplied route. They found new evidence on three of the original misses. Rules-only results now use the rule evidence score. The verdict cutoffs remain 0.40 for `suspicious` and 0.80 for `likely_scam`. Telegram replies identify checks that used rules only.
- `--limit` uses seed 42, samples without replacement by joint label, type, and source, and gives each stratum one slot when the limit allows. The 60-row sample covers all 21 strata. It contains 35 scams and 25 legitimate messages, split into 38 public rows (22 scams) and 22 synthetic rows (13 scams). The original detector at `582748a` and the revised detector both use those same 60 rows for the paired comparison.
- The eval report shows precision, recall, and F1 separately for `likely_scam` alone and for `suspicious` or `likely_scam`. It gives both views by type and source and keeps model coverage separate from rules-only coverage. The reports and this note contain no message text.

## Before and after

Each metrics cell lists precision, recall, and F1 in that order. The final two columns count false positives among legitimate rows at each cutoff. A metric with a zero denominator is displayed as 0.00%.

| Run | Scams / legitimate | Strict P / R / F1 | Broader P / R / F1 | Strict FP | Broader FP |
| --- | ---: | --- | --- | ---: | ---: |
| Historical hybrid · first 20 | 20 / 0 | 100.00% / 40.00% / 57.14% | 100.00% / 90.00% / 94.74% | — | — |
| Historical rules-only baseline · full set | 250 / 210 | 0.00% / 0.00% / 0.00% | 54.35% / 100.00% / 70.42% | 0 / 210 | 210 / 210 |
| Rules only before · paired 60 | 35 / 25 | 0.00% / 0.00% / 0.00% | 58.33% / 100.00% / 73.68% | 0 / 25 | 25 / 25 |
| Rules only after · paired 60 | 35 / 25 | 0.00% / 0.00% / 0.00% | 100.00% / 5.71% / 10.81% | 0 / 25 | 0 / 25 |
| Rules only after · full set | 250 / 210 | 0.00% / 0.00% / 0.00% | 96.15% / 10.00% / 18.12% | 0 / 210 | 1 / 210 |
| Hybrid before · paired 60 | 35 / 25 | 100.00% / 62.86% / 77.19% | 97.14% / 97.14% / 97.14% | 0 / 25 | 1 / 25 |
| Hybrid after · paired 60 | 35 / 25 | 100.00% / 80.00% / 88.89% | 100.00% / 100.00% / 100.00% | 0 / 25 | 0 / 25 |

Removing the rules-only floor cut broad false positives from 210 to 1 on the full set. The remaining false positive was a synthetic bank notice that triggered the existing payment-request rule. Broad rules-only recall also fell from 100.00% to 10.00%, and broad F1 fell from 70.42% to 18.12%. The old floor warned on every row, and the current rules have low scam coverage when the model is unavailable.

Both hybrid runs used a model assessment on all 60 rows, with Gemini configured first and Groq as fallback. Seven scam results moved from `suspicious` to `likely_scam`, one moved from `likely_scam` to `suspicious`, and one moved from `likely_safe` to `suspicious`. The original hybrid false positive was a synthetic bank example. The revised run rated it `likely_safe`. [Calibrated hybrid report](../../eval/reports/calibrated-hybrid.md)

| Hybrid source | Scams / legitimate | Strict recall before → after | Broader recall before → after | Broader FP before → after |
| --- | ---: | ---: | ---: | ---: |
| Public | 22 / 16 | 45.45% → 68.18% | 95.45% → 100.00% | 0 → 0 |
| Synthetic | 13 / 9 | 92.31% → 100.00% | 100.00% → 100.00% | 1 → 0 |

Four of the 12 historical misses appeared in the stratified sample. Two moved from `suspicious` to `likely_scam`, one stayed `suspicious`, and one moved from `likely_safe` to `suspicious` compared with the original cache. The historical 20-row run and the paired runs overlap, so the paired sample is only a check on this curated dataset. The public links are sanitized. The synthetic figures measure performance on generated scenarios.

Verified with Python 3.12, 132 offline tests, Ruff, the web script syntax check, a 460-row exact-quote check for the local rules, and a cache replay that reproduced the revised live report.

The review follow-up added regression tests for full winnings amounts and quotes interrupted by a URL. All 135 offline tests and Ruff passed. Comparing the rules before and after the follow-up produced identical findings, verdicts, and scores on the paired 60 and on all 460 rows.
