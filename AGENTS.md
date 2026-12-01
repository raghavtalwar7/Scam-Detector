# AGENTS.md — Second Look (scam message detector)

## What this project is
A service that judges whether a message (SMS, email, chat) is likely a scam, explains the manipulation tactics it found, and suggests next steps. Two clients share one detector: a static web page and a Telegram bot with a guardian alert.

## Repo layout
- `app/detector/rules.py` — deterministic checks: URLs, lookalike domains, phone and sender patterns
- `app/detector/llm.py` — LLM call returning structured JSON, behind a provider interface (Gemini or Groq free tier; set by `LLM_PROVIDER`)
- `app/detector/merge.py` — combines rule evidence and LLM verdict into one score
- `app/api.py` — FastAPI app (`POST /check`, `GET /health`)
- `app/bot.py` — Telegram webhook handler and guardian alerts
- `web/` — single static page (plain HTML, CSS, JS)
- `eval/` — labelled datasets, `run_eval.py`, generated reports
- `docs/stages/` — one note per lifecycle stage
- `docs/evidence-log.md` — one line per Codex task (do not delete rows)

## Detector output contract
`POST /check` returns:
```json
{
  "verdict": "likely_scam | suspicious | likely_safe",
  "score": 0.0,
  "tactics": [{"name": "urgency", "quote": "exact span from the message", "why": "plain-language reason"}],
  "evidence": [{"check": "lookalike_domain", "detail": "paypa1.com resembles paypal.com"}],
  "next_steps": ["..."],
  "aftermath": ["..."]
}
```
Every `quote` must be an exact substring of the input. Never claim certainty; use "likely".

## Commands
- Install: `pip install -r requirements.txt`
- Run locally: `uvicorn app.api:app --reload`
- Tests: `pytest -q`
- Lint: `ruff check .`
- Eval: `python eval/run_eval.py --out eval/reports/latest.md`

## Rules for agents
- One task = one branch = one small PR. Title format: `[stage] short description`.
- Add or update tests for every behaviour change; `pytest` and `ruff` must pass before opening a PR.
- Never commit secrets. Read keys from env vars: `LLM_PROVIDER`, `GEMINI_API_KEY` or `GROQ_API_KEY`, `TELEGRAM_BOT_TOKEN`, `SAFE_BROWSING_KEY`.
- Zero cost is a hard constraint: use only free tiers. Do not add any paid service or dependency.
- Free-tier LLMs are rate limited: cache LLM results by message hash, throttle eval runs, and fall back to rules-only verdicts on rate-limit errors.
- Keep user messages out of persistent storage by default. Explicitly shared feedback may retain text only after phone numbers and emails are removed, in a separate table without account or chat details. Never log message text.
- Mock all external APIs (OpenAI, Telegram, Safe Browsing) in tests; tests must run offline.
- Keep the web page in plain HTML, CSS, and JavaScript. Up to two free Google Fonts families are permitted with system font fallbacks. No JavaScript frameworks or build step.
- If an eval score drops by more than 5 points, say so in the PR description.
- In each PR description, add the stage, what changed, and how it was tested.
- Every PR description must include `Closes #<issue>` for its task when one exists.
- Eval data comes from public labelled datasets and synthetic recent-style scams. Private opt-in feedback may be used after manual review and labelling. Mark every row with a `source` column (`public:<dataset>`, `synthetic`, or `user-feedback`) and report scores separately for each source. Never present synthetic results as real-world accuracy.

## Evidence log (required on every task)
Every task prompt starts with a header like:
`[model: <model> | effort: <low/medium/high> | why: <one line> | stage: <stage>]`

As part of the same PR, append one row to `docs/evidence-log.md`:
`| <date> | <stage> | <task summary> | <CLI/Cloud/Review> | <model> | <effort> | <why> | <PR number or "this PR"> | <outcome> |`
- Copy model, effort and why exactly from the header; never guess them.
- If the header is missing, write `unknown` and say so in the PR description.
- Outcome: one line on what was done and how it was tested.
- Never edit or delete existing rows.

## Review guidelines
- Flag any secret, API key or token committed to the repo.
- Flag any code that logs message text, persists it without explicit feedback consent, or stores opted-in text before removing phone numbers and emails.
- Flag `quote` values in detector output that are not exact substrings of the input.
- Flag new paid services or dependencies (zero-cost project).
- Flag behaviour changes without tests, and tests that call real external APIs.
- Flag PRs that do not append a row to `docs/evidence-log.md`.

## Style
- Python 3.12, type hints, small pure functions in `detector/`.
- User-facing text: short, plain words, no jargon, readable by non-technical older adults.
