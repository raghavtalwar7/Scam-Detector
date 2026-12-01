# 08 Automate — Weekly phishing evaluation

The **Weekly phishing evaluation** action runs every Monday at 07:23 UTC. To run it manually, open the repository’s **Actions** tab, select the workflow, then choose **Run workflow** on the default branch. Manual runs use the current week's Monday date in UTC.

Each run evaluates two sets with the shared detector in rules-only mode. It needs no LLM key.

- The bundled dataset uses `python eval/run_eval.py --mode rules --limit 100`. The runner selects a reproducible sample across labels, scenario types, and sources.
- The action downloads the free OpenPhish Community Feed and selects up to 25 entries from distinct hosts. It puts the links in synthetic scam messages and runs the same evaluator. The workflow fetches only the feed file. It drops query strings and fragments and keeps the generated messages, URLs, and prediction cache on the temporary runner. Published results contain aggregate counts and scenario types. [OpenPhish feed](https://openphish.com/phishing_feeds.html) · [Terms of use](https://openphish.com/terms.html)

Both results go in `eval/reports/weekly/<YYYY-MM-DD>.md` through one PR per week. The existing repository Actions secret `AUTOMERGE_TOKEN` must allow pushing the report branch and creating a PR so the normal PR checks can run. The workflow uses its GitHub token with `issues: write` to create alerts. A retry reuses the report already committed to the default branch or to the weekly report branch. A failed or empty feed download fails the run before publishing a new report.

Each report PR appends one row to `docs/evidence-log.md` using the report week. The workflow has no Codex task header, so it records the model, effort, and reason as `unknown`.

## Recall regression alerts

The workflow compares strict recall on the labelled sample with the report for the Monday exactly seven days earlier on the default branch. Strict recall is the share of scam-labelled rows that received `likely_scam`. The comparison uses the exact counts in each Markdown report. A drop greater than 5 percentage points appears in the generated PR description and triggers an issue.

The first report establishes a baseline. A missing previous-week report or a change in the sampled rows skips the comparison. Only one alert is filed per week. The fresh-feed results show how the rules handle a changing set of URLs in generated messages. Use the labelled sample for regression comparisons and keep public and synthetic results separate when interpreting the report.

## Verification

Run `pytest -q tests/test_weekly_eval.py` for controlled runs with the GitHub CLI mocked. The tests cover issue creation after a drop of six points, no issue at or below five points, missing and changed baselines, and duplicate alert suppression. The other tests cover feed filtering and the summary used for comparison.

## Codex regression triage

The same Monday workflow can ask Codex for a fix when **strict recall or
precision drops by any amount** on the same labelled sample compared with the
preceding Monday. It uses exact confusion-table counts and treats zero positive
predictions as zero precision. The existing recall issue still uses its
five-percentage-point threshold. A missing baseline or changed sample skips
triage. The fresh feed has no legitimate examples and changes each week.

### Setup

1. On a trusted machine, configure Codex CLI with
   `cli_auth_credentials_store = "file"` and run `codex login` with a ChatGPT
   account that has included Codex usage. Follow the OpenAI guide to confirm
   the file's `auth_mode` is `chatgpt` and it has a refresh token.
   [OpenAI's CI authentication guide](https://learn.chatgpt.com/docs/auth/ci-cd-auth)
2. In **Settings → Secrets and variables → Actions**, add the contents of
   the resulting `auth.json` as a repository Actions secret named
   `CODEX_AUTH_JSON`. Keep this account credential in trusted repository
   administration. Store a dedicated CLI session for this workflow and keep
   its contents out of logs, artifacts, and Git.
3. Reuse the report workflow's `AUTOMERGE_TOKEN` with repository contents and
   pull-request write access. The workflow uses it to push to the weekly
   triage branch and open a draft PR. The repository's auto-merge job
   excludes these branches even after a PR is marked ready.

The workflow uses `codex exec` through ChatGPT sign-in and included plan usage.
OpenAI lists Codex CLI on ChatGPT Free, with plan-specific usage limits. A Free
account still needs a working session secret and remaining Codex usage. When
`CODEX_AUTH_JSON` is absent, the weekly job records a clean skip in its summary.
Report publishing and recall alerts run as usual. An invalid or expired
credential, exhausted quota, or runner error stops the proposal. This setup
uses GitHub-hosted runners and keeps refreshed credentials only for the run.
Reseed the secret from a fresh login when the session stops working. A
maintainer can use **Run workflow** on the default branch to retry that week.
[Codex plan availability](https://help.openai.com/en/articles/11369540-using-codex-with-your-chatgpt-plan)

### What can reach a PR

Codex receives the aggregate report on a job with read-only GitHub access
and sandboxed shell commands. Its patch must change
`app/detector/rules.py`, `app/detector/merge.py`, or `app/detector/llm.py` and
add or update `tests/weekly_detector/test_regression.py`. The two parts
share an 80-line change limit. The sandbox allows shell writes to
`app/detector/` and `tests/weekly_detector/` and disables shell network access. The repo's weekly eval runs rules-only, so prompt-only
changes cannot clear verification. Hybrid and production performance need
human review.

A fresh runner checks patch scope, runs Ruff, runs the dedicated test file and
the full pytest suite, and repeats the
100-row rules-only eval before and after the patch. Each regressed metric
must improve and neither strict metric may decline. An empty proposal,
out-of-scope edit, or failed check yields no PR. The publishing job applies
the same patch on a clean runner, appends the week's evidence row, and opens
at most one draft PR per week.
If publication stops after pushing, retry the failed publishing job to
reuse the matching branch and verified patch. A maintainer reviews the PR
and decides whether to merge it.

Run `pytest -q tests/test_eval_triage.py tests/test_weekly_eval.py` to check
regression detection and patch limits offline.
