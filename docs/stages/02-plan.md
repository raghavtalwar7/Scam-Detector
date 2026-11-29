# 02 Plan — Second Look

This four-week plan follows the task queue and stage names in the [project spec](../plan.md). The weeks are relative to the workshop. Each task has one GitHub issue and is sized for one PR, following the project spec's task queue.

## Weekly milestones

| Week | Milestone | Exit criteria | Tasks |
| --- | --- | --- | --- |
| 1 | Workshop MVP and detector foundation | Deploy a paste-to-verdict web page with highlighted tactics on a free host, record its URL in the README, and pass three fixed-message tests. Record the research, plan, and detector design, then verify URL, domain, phone, and sender checks. | T01–T05 |
| 2 | Complete the web and Telegram flows | The web page and bot share the merged detector. The web page highlights exact quotes, a linked guardian receives a high-risk alert, and users can access aftermath steps for their scam type. | T06–T10 |
| 3 | Measure accuracy and address findings | A source-tagged evaluation set produces a Markdown report with precision and recall by scam type. Fixes for the worst false positives have regression coverage, and open PRs have Codex review with findings addressed. | T11–T14 |
| 4 | Release, automate, and package evidence | The full web app and bot are live and healthy. A weekly workflow refreshes phishing inputs, publishes evaluation results, and opens an issue on regression. The README and evidence pack support the demo and submission. | T15–T18 |

### Workshop checkpoint

Use the 90-minute workshop for the minimal LLM-backed web path from the spec. Confirm that the repository setup, `AGENTS.md`, and evidence log are committed. Verify that the detector returns JSON with a verdict, score, exact tactic quotes, and next steps. Exercise the page with three fixed-message unit tests and record the free-host URL in the README. The Week 2 UI task completes the initial highlighting, and the Week 4 deployment covers the complete app and bot.

## Week 1 tasks

### T01 Research common scam types and public datasets

**Understand · Cloud · Medium** · [#1](https://github.com/raghavtalwar7/Scam-Detector/issues/1)

- [ ] `docs/stages/01-understand.md` documents parcel, bank, family impersonation, job, and crypto scams, with representative tactics and cited sources.
- [ ] The note lists candidate public datasets with links, coverage, label provenance, and access or licensing constraints, and identifies gaps for the evaluation set.

### T02 Turn the spec into milestones and issues

**Plan · Cloud · Medium** · [#2](https://github.com/raghavtalwar7/Scam-Detector/issues/2)

- [ ] `docs/stages/02-plan.md` covers all four weekly milestones and gives verifiable acceptance criteria for all 18 queue tasks.
- [ ] Each queue task has exactly one linked GitHub issue carrying its stage label.
- [ ] The Plan task is recorded in `docs/evidence-log.md` with the prompt's model field, effort, and rationale.

### T03 Design the detector JSON schema and architecture

**Design · CLI · High** · [#3](https://github.com/raghavtalwar7/Scam-Detector/issues/3)

- [ ] The design note traces web and Telegram requests through FastAPI, the shared detector, and the high-risk guardian path, including provider failures and the rules-only fallback.
- [ ] The detector response schema defines verdict, score, tactics with exact input quotes, evidence, next steps, and aftermath, with a valid example.
- [ ] A wireframe shows message input, optional sender, verdict, highlighted tactics, and the aftermath entry point.

### T04 Build URL and lookalike-domain checks with tests

**Build · Cloud · Medium** · [#5](https://github.com/raghavtalwar7/Scam-Detector/issues/5)

- [ ] Unit tests show that URL extraction and normalization handle punctuation and malformed inputs, and that lookalike checks distinguish suspect domains from official domains.
- [ ] Flagged URLs and lookalike domains produce structured evidence. Mocked reputation tests cover a hit, a miss, and an unavailable service.

### T05 Build phone and sender pattern checks with tests

**Build · Cloud · Low** · [#4](https://github.com/raghavtalwar7/Scam-Detector/issues/4)

- [ ] Phone and sender checks emit structured evidence for documented suspicious patterns and accept an omitted sender.
- [ ] Offline tests cover suspicious patterns, legitimate examples, missing sender data, and malformed inputs.

## Week 2 tasks

### T06 Merge the rule score and LLM verdict

**Build · CLI · High** · [#6](https://github.com/raghavtalwar7/Scam-Detector/issues/6)

- [ ] The shared detector produces a single bounded score and verdict using documented weights and thresholds, including how conflicting signals are resolved.
- [ ] Tests cover agreement, conflicting signals, threshold boundaries, and rules-only responses when the LLM times out, rate-limits, or returns invalid JSON.

### T07 Highlight tactic spans in the web UI

**Build · Cloud · Medium** · [#9](https://github.com/raghavtalwar7/Scam-Detector/issues/9)

- [ ] The static page calls the detector with pasted text and optional sender, presents the verdict and next steps, and highlights exact input quotes with their tactic names and plain-language explanations.
- [ ] Checks cover repeated or overlapping spans, a verdict with no tactics, request failure, and input containing literal HTML that renders as text.

### T08 Build the Telegram bot using the shared detector

**Build · Cloud · Medium** · [#8](https://github.com/raghavtalwar7/Scam-Detector/issues/8)

- [ ] A Telegram webhook accepts forwarded or typed text and uses the same detector as the web page to reply with the verdict, main tactics, and next steps in plain language in the user's supported language.
- [ ] Mocked Telegram tests cover supported text, a non-text update, and detector failure. Message text is kept out of logs and storage.

### T09 Link guardians and send high-risk alerts

**Build · Cloud · Medium** · [#7](https://github.com/raghavtalwar7/Scam-Detector/issues/7)

- [ ] A user can establish and verify a guardian chat link in Telegram, and the linked guardian receives an alert when a check crosses the documented high-risk threshold.
- [ ] Mocked tests cover a successful alert, an unlinked user, and a verdict below the alert threshold.

### T10 Add aftermath checklists by scam type

**Build · Cloud · Low** · [#10](https://github.com/raghavtalwar7/Scam-Detector/issues/10)

- [ ] The web flow offers an “I already clicked or paid” entry point and displays a short, ordered checklist for each of the five scam types.
- [ ] Checklists cover the relevant clicked or paid actions and direct users to official channels. An unknown scam type shows a general checklist.

## Week 3 tasks

### T11 Assemble the labelled evaluation set

**Test · Cloud · Medium** · [#12](https://github.com/raghavtalwar7/Scam-Detector/issues/12)

- [ ] The dataset includes permitted public examples, synthetic recent-style scams, and legitimate lookalikes, with an expected label, scam type, and source tag on every row.
- [ ] A dataset summary documents provenance and counts by label, scam type, and source, and a validation check confirms all rows conform to the schema.

### T12 Report precision and recall by scam type

**Test · Cloud · Medium** · [#13](https://github.com/raghavtalwar7/Scam-Detector/issues/13)

- [ ] The eval runner reads the labelled set and writes a Markdown report with precision, recall, and sample counts by scam type and data source.
- [ ] A fixed fixture checks metric calculations and zero-denominator handling. The report documents how the suspicious verdict is counted.

### T13 Investigate and fix the worst false positives

**Test · CLI · High** · [#11](https://github.com/raghavtalwar7/Scam-Detector/issues/11)

- [ ] The investigation uses the evaluation report to identify recurring false positives, including legitimate bank-message cases when present, and records the causes behind the prioritized fixes.
- [ ] Regression tests cover the fixed cases. Before-and-after reports use the same evaluation set and record any precision or recall trade-offs.

### T14 Run Codex review on open PRs and fix findings

**Review · Review bot · Low** · [#16](https://github.com/raghavtalwar7/Scam-Detector/issues/16)

- [ ] Every PR open for the review pass has a Codex review or a link to its review result.
- [ ] Actionable findings have linked fixes and re-verification. A review note records at least one documented round of findings and fixes.

## Week 4 tasks

### T15 Deploy the web app and Telegram bot with a health check

**Deploy · CLI · Medium** · [#14](https://github.com/raghavtalwar7/Scam-Detector/issues/14)

- [ ] A free-tier deployment serves the static page, detector API, and Telegram webhook. The README lists the live web URL and bot link.
- [ ] A deployed `GET /health` returns HTTP 200. Live smoke checks exercise a web verdict, a Telegram reply, and a high-risk alert to a linked test guardian.

### T16 Automate the weekly phishing evaluation

**Automate · Cloud · Medium** · [#17](https://github.com/raghavtalwar7/Scam-Detector/issues/17)

- [ ] A weekly GitHub Action refreshes phishing URLs as evaluation input, runs the detector evaluation, and commits a Markdown report.
- [ ] The workflow compares the report with a recorded baseline using a documented regression threshold. A controlled run verifies that a drop beyond the threshold opens an issue and a run within the threshold completes without an alert.

### T17 Compile the Codex evidence pack

**Automate · Cloud · Low** · [#15](https://github.com/raghavtalwar7/Scam-Detector/issues/15)

- [ ] The pack links the evidence log and one artifact for each of the eight lifecycle stages, with relevant PR and review links.
- [ ] Each completed task's evidence row records the Codex surface, model field, effort, rationale, and outcome so the work can be traced to its deliverable.

### T18 Polish the README and add a demo GIF and architecture diagram

**Deploy · Cloud · Low** · [#18](https://github.com/raghavtalwar7/Scam-Detector/issues/18)

- [ ] The README explains the product, links the live app and bot, and gives local setup and evaluation commands with the latest precision and recall results.
- [ ] A demo GIF shows the paste-to-verdict flow with highlighted tactics. The diagram shows web and Telegram clients, the shared detector, and guardian alerts.
- [ ] The README links the two-minute demo video required by the submission checklist.
