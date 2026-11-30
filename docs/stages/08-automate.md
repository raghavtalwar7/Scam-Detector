# 08 Automate — Weekly phishing evaluation

The **Weekly phishing evaluation** action runs every Monday at 07:23 UTC. To run it manually, open the repository’s **Actions** tab, select the workflow, then choose **Run workflow** on the default branch. Manual runs use the current week's Monday date in UTC.

Each run evaluates two sets with the shared detector in rules-only mode. It needs no LLM key.

- The bundled dataset uses `python eval/run_eval.py --mode rules --limit 100`. The runner selects a reproducible sample across labels, scenario types, and sources.
- The action downloads the free OpenPhish Community Feed and selects up to 25 entries from distinct hosts. It puts the links in synthetic scam messages and runs the same evaluator. The workflow fetches only the feed file. It drops query strings and fragments and keeps the generated messages, URLs, and prediction cache on the temporary runner. Published results contain aggregate counts and scenario types. [OpenPhish feed](https://openphish.com/phishing_feeds.html) · [Terms of use](https://openphish.com/terms.html)

Both results go in `eval/reports/weekly/<YYYY-MM-DD>.md` through one PR per week. The existing repository Actions secret `AUTOMERGE_TOKEN` must allow pushing the report branch and creating a PR so the normal PR checks can run. The workflow uses its GitHub token with `issues: write` to create alerts. A retry reuses the report already committed to the default branch or to the weekly report branch. A failed or empty feed download fails the run before publishing a new report.

Each report PR appends one row to `docs/evidence-log.md` using the report week. The workflow has no Codex task header, so it records the model, effort, and reason as `unknown`.

## Recall regression alerts

The alert compares strict recall on the labelled sample with the report for the Monday exactly seven days earlier on the default branch. Strict recall is the share of scam-labelled rows that received `likely_scam`. The comparison uses the exact counts in each Markdown report. It opens an issue for a drop greater than 5 percentage points. A drop of exactly 5 points produces no issue.

The first report establishes a baseline. A missing previous-week report or a change in the sampled rows skips the comparison. Only one alert is filed per week. The fresh-feed results show how the rules handle a changing set of URLs in generated messages. Use the labelled sample for regression comparisons and keep public and synthetic results separate when interpreting the report.

## Verification

Run `pytest -q tests/test_weekly_eval.py` for controlled runs with the GitHub CLI mocked. The tests cover issue creation after a drop of six points, no issue at or below five points, missing and changed baselines, and duplicate alert suppression. The other tests cover feed filtering and the summary used for comparison.
