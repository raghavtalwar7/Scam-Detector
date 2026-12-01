# 09 Effort experiment

Both runs used GPT-6.2 Sol and started from `fb2827d`. They added rules-only detection for English messages that ask for money before releasing a prize, inheritance, or loan. The low arm was captured from the working tree on `experiment/effort-low`. The high arm was reviewed at `3ab0210` on `experiment/effort-high`.

| Measure | Low effort | High effort |
| --- | --- | --- |
| Elapsed time, confirmed from the arm notes | 3 min 27 sec | 8 min 50 sec |
| Total change, including experiment note and evidence | 6 files, +99 / −3 | 8 files, +183 / −9 |
| Tests added | 8 detector cases and an updated dataset coverage test | 20 offline API cases and an updated dataset coverage test |
| Full rules-only eval on each arm's own 470 rows, strict precision / recall / F1 | 100.00% / 2.72% / 5.30% | 100.00% / 2.34% / 4.58% |
| Same runs, broad precision / recall / F1 | 96.97% / 12.45% / 22.07% | 96.88% / 12.11% / 21.53% |
| Same 20 new synthetic fixtures, strict / broad scam recall | 7/13 (53.85%) / 8/13 (61.54%) | 10/13 (76.92%) / 11/13 (84.62%) |
| Local Codex review | 3 P2 and 1 P3 | 6 P2 and 1 P3 |

## Test results

Ruff passed on both arms and the proposed PR. On Ubuntu with Python 3.12, `pytest -q` passed 287 tests on low, 299 on high, and 330 on the proposed PR. Each run skipped 18 optional browser tests. All 18 passed for the proposed PR in Chrome on Windows. The PR adds 12 regression cases to the high arm.

## Evaluation results

Strict counts `likely_scam`. Broad also counts `suspicious`. Each arm flagged all the scams in its own new rows at the strict cutoff (7/7 low, 6/6 high). The 20-row comparison uses both sets of messages, with 13 labelled scams and 7 legitimate controls. The base flagged 0/13 strictly and 3/13 broadly. Both arms cleared all seven controls at both cutoffs, giving each arm 100% precision on these 20 fixtures. These generated examples measure scenario coverage. They provide no estimate of real-world accuracy.

All 460 original scores and verdicts matched the common base in both arms. The rows below report the two 470-row runs by source. Each cell gives precision / recall / F1 as percentages.

| Source | Rows | Low strict | Low broad | High strict | High broad |
| --- | ---: | --- | --- | --- | --- |
| Public subtotal | 300 | 0 / 0 / 0 | 100 / 12.67 / 22.49 | 0 / 0 / 0 | 100 / 12.67 / 22.49 |
| `public:imc25-smishing` | 55 | 0 / 0 / 0 | 100 / 7.27 / 13.56 | 0 / 0 / 0 | 100 / 7.27 / 13.56 |
| `public:mendeley-sms-phishing` | 95 | 0 / 0 / 0 | 100 / 20.00 / 33.33 | 0 / 0 / 0 | 100 / 20.00 / 33.33 |
| `public:zenodo-nazario` | 75 | 0 / 0 / 0 | 100 / 14.67 / 25.58 | 0 / 0 / 0 | 100 / 14.67 / 25.58 |
| `public:zenodo-enron` | 75 | 0% false-positive rate | 0% false-positive rate | 0% false-positive rate | 0% false-positive rate |
| `synthetic` | 170 | 100 / 6.54 / 12.28 | 92.86 / 12.15 / 21.49 | 100 / 5.66 / 10.71 | 92.31 / 11.32 / 20.17 |

## Review findings

- Low effort could promote routine loan documents and safety questions to `likely_scam`. It missed some fee-and-amount combinations and showed two clues for one payment request.
- High effort also promoted loan applications and safety questions. A fee for a separate event could trigger a warning after a prize or loan announcement. The arm missed requests with a named recipient, a prize value, or a request qualifier after a leading condition. Rules and the model could also produce duplicate advance-fee evidence for one payment.
- The PR adds regressions for those high-arm findings. It requires a complete payout clause and an affirmative request, handles payment recipients and prize amounts, accepts common request qualifiers after a leading condition, and emits one advance-fee finding for an overlapping rule and model-assisted signal when their quotes match.

## Merge decision

Merge the high-effort arm with the review fixes. It covered three more scams strictly on the shared fixtures and handled conditions stated before the payment request, passive fee requirements, and follow-up requests tied to a promised payout. High effort took 5 min 23 sec longer and changed two more files. That trade-off is worthwhile here because a high-confidence payment warning can also alert a Telegram guardian. The candidate on current `main` reproduced the high arm's two eval cutoffs and matched the original 460 scores and verdicts.

## Choosing an effort level

- **Low** suits isolated changes with clear expected behavior, such as a copy edit, a fixture correction, or one narrowly scoped rule with obvious positive and negative cases.
- **Medium** suits changes to shared detector behavior or integration paths where several cases need comparison, such as adding one evidence type across the API and its clients.
- **High** suits verdict changes that affect alerts or combine multiple language patterns, model output, or scoring rules. Budget for shared fixtures, examples of legitimate lookalikes, and a second pass on findings.
