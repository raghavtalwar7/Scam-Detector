# Scam Detector — Build with Codex Plan

## Product spec

**Working name: Second Look.** Paste or forward a suspicious message and get a verdict, the exact manipulation tactics highlighted, and what to do next. A family member can be set as a guardian who gets alerted.

**Problem:** scam messages (fake parcel, bank, "hi mum", job and crypto scams) are hard to judge in the moment, and existing checkers give a bare score without teaching anything or helping afterwards.

**Angle (what makes it different):**

- **Explainable:** every verdict highlights the phrases and links that triggered it, named by tactic (urgency, impersonation, payment request, lookalike link).
- **Family guardian:** a parent forwards messages to a Telegram bot; the bot answers in simple words in their language, and pings the linked guardian on high-risk messages.
- **Aftermath help:** "I already clicked or paid" gives a short, ordered checklist for that scam type.

**Users:** non-technical people in India and their adult children who worry about them. Focus on UPI, KYC, courier, job, and digital arrest scams and point people who lost money to India’s 1930 helpline and cybercrime.gov.in.

**MVP features:**

1. Web page: paste text (and optional sender), get verdict + highlighted tactics + next steps.
2. Hybrid detector: deterministic checks (URLs, lookalike domains, phone and sender patterns) plus an LLM explanation, merged into one score.
3. Telegram bot with the same detector and the guardian alert.
4. Evaluation harness with a labelled test set and published precision and recall.

**Non-goals:** reading the user's inbox or SMS automatically, WhatsApp integration (Meta API setup is too heavy for an unattended build), screenshots and OCR (stretch goal only), accounts and logins beyond the bot's chat link.

## Architecture and stack

One Python service holds the detector; the web page and the Telegram bot are thin clients, so Codex builds and tests the logic once.

Flow: web page and Telegram bot → API service → rules engine + LLM explainer → score merger (verdict, tactics, next steps) → guardian alert on high risk. A weekly eval GitHub Action re-runs the detector.

Rules give hard evidence (a lookalike domain, a flagged URL); the LLM explains tactics in plain words; the merger weighs both into one score.

| Part | Choice | Why it suits an unattended build |
| --- | --- | --- |
| Backend | Python, FastAPI | Simple, well tested, Codex is fluent in it |
| Frontend | One static page, plain HTML and JS | Nothing to configure or babysit |
| LLM | Gemini or Groq free tier behind one provider interface, JSON output | Structured verdicts are easy to test |
| URL reputation | Google Safe Browsing API, PhishTank feed | Free, no scraping |
| Bot | Telegram Bot API, webhook | Free, no business verification |
| Hosting | One free-tier host for API, page and bot | One deploy, one URL |
| CI and automation | GitHub Actions | Tests, Codex review, weekly eval |

## How it maps to the rubric

75 of 100 points reward process, so the plan optimises for visible, logged use of Codex across every stage, not for feature count.

| Criterion | Points | How this project earns them |
| --- | --- | --- |
| Lifecycle coverage and depth | 30 | One labelled PR series per stage, from research notes to a scheduled automation job; each stage leaves an artifact in `docs/stages/` |
| Codex capability use and fit | 25 | CLI for local work, cloud tasks run in parallel, Codex code review on every PR, AGENTS.md, Codex in GitHub Actions for the weekly eval |
| Model and reasoning-effort discipline | 20 | Every task logged with model, effort and a one-line reason; low effort for boilerplate, high for detector design and failing evals |
| Working result and engineering craft | 15 | Live web app and bot, tests and CI green, eval numbers in the README |
| Problem worth solving and originality | 10 | Guardian alert and aftermath checklist, which generic checkers lack |

Check the official names of the eight lifecycle stages at the workshop; the plan below uses a likely set and should be renamed to match.

## Lifecycle stages and the workshop MVP

**Workshop goal (90 min):** a deployed web page where you paste a message and get a verdict with highlighted tactics. Everything else is added in the month.

**Workshop checkpoints:**

1. Repo, AGENTS.md and evidence log committed.
2. Detector function: LLM prompt returns JSON (verdict, score, tactics with quoted spans, next steps).
3. Minimal web page calling it.
4. Three unit tests on fixed example messages.
5. Deployed to a free host; URL in the README.

**Stage plan (rename to the official eight):**

1. **Understand:** Codex researches scam types and public datasets and writes `docs/stages/01-understand.md`.
2. **Plan:** spec, milestones and the task queue below go into `docs/stages/02-plan.md`.
3. **Design:** architecture note, detector JSON schema, UI wireframe.
4. **Build:** detector, rules engine, web app, Telegram bot, guardian alerts.
5. **Test:** unit tests, a labelled eval set, an eval script reporting precision and recall per scam type.
6. **Review:** Codex code review on every PR; one documented round of fixes from review findings.
7. **Deploy:** web app and bot live; health check endpoint.
8. **Automate:** weekly GitHub Action pulls fresh phishing URLs, re-runs the eval, commits a report and opens an issue if scores drop.

## Four-week Codex task queue

Paste one row per Codex task, two or three a day; each becomes one PR. Effort is the reasoning level to pick; use the models your Codex workspace offers and record which one in the log.

| Week | Task for Codex | Stage | Where | Effort |
| --- | --- | --- | --- | --- |
| 1 | Research common scam types and public datasets; write the understand note | Understand | Cloud | Medium |
| 1 | Turn the spec into milestones and issues | Plan | Cloud | Medium |
| 1 | Design the detector JSON schema and architecture note | Design | CLI | High |
| 1 | Build URL and lookalike-domain checks with tests | Build | Cloud | Medium |
| 1 | Build phone and sender pattern checks with tests | Build | Cloud | Low |
| 2 | Merge rule score and LLM verdict into one score; explain the weighting | Build | CLI | High |
| 2 | Highlight tactic spans in the web UI | Build | Cloud | Medium |
| 2 | Telegram bot reusing the detector | Build | Cloud | Medium |
| 2 | Guardian linking and high-risk alert | Build | Cloud | Medium |
| 2 | Aftermath checklist per scam type | Build | Cloud | Low |
| 3 | Assemble labelled eval set from public datasets plus synthetic recent-style scams and look-alike legit messages, each row tagged by source | Test | Cloud | Medium |
| 3 | Eval script: precision and recall per scam type, report as Markdown | Test | Cloud | Medium |
| 3 | Investigate the worst false positives and fix | Test | CLI | High |
| 3 | Run Codex review on all open PRs; fix findings | Review | Review bot | Low |
| 4 | Deploy web app and bot; health check | Deploy | CLI | Medium |
| 4 | Weekly GitHub Action: fresh phishing feed, re-run eval, open issue on drops | Automate | Cloud | Medium |
| 4 | Compile the evidence pack from the log | Automate | Cloud | Low |
| 4 | README polish, demo GIF, architecture diagram | Deploy | Cloud | Low |

Optional: spend 10 minutes skimming 20 random rows of the eval set to catch wrong labels.

## Phase 2: weeks 2 to 4

The MVP, bot, guardian alert, deploy and eval were done in the first two days. Phase 2 deepens the product and runs a second full lifecycle loop driven by real-user feedback.

| Week | Feature or task | Stage | Where | Effort |
| --- | --- | --- | --- | --- |
| 2 | Website redesign: calm, high-trust, large type, accessible for older adults | Design, Build | CLI | High |
| 2 | Screenshot input: upload or forward an image, text extracted with Gemini vision | Build | CLI | Medium |
| 2 | Link inspector: expand short links, show real destination, domain age via RDAP, Safe Browsing result | Build | Cloud | Medium |
| 2 | Review, deploy notes and README polish | Review, Deploy | Cloud | Low |
| 3 | Reply in the user's language, including Hindi, Hinglish, Tamil, Telugu, Bengali, Marathi, Gujarati, Kannada, Malayalam and Punjabi | Build | Cloud | Medium |
| 3 | Report helper: ready-to-send report text for the bank, police or fraud helpdesk | Build | Cloud | Low |
| 3 | Opt-in "Was this right?" feedback that adds hard cases to the eval set | Build, Test | Cloud | Medium |
| 3 | Codex in GitHub Actions: weekly triage of eval regressions that opens a fix PR | Automate | Cloud | High |
| 3 | Model and effort experiment: one task at low vs high effort, results recorded | Review | CLI | Varies |
| 4 | Real-user week: 5 to 10 people use the bot; fix their disagreements | Understand, Test | CLI | High |
| 4 | Final full eval and README results | Test | CLI | Medium |
| 4 | Demo video, evidence pack, public post, submission | Deploy | You + Cloud | Low |

Stretch goals: browser extension (right-click to check a message), shareable warning card for family groups, anonymous weekly scam-trend page with counts only.

## Evidence log and daily routine

The log is worth 20 points. Codex appends one row to `docs/evidence-log.md` in every PR, copying model, effort and reason from the header line at the top of each task prompt (see AGENTS.md).

**Daily routine (about 20 minutes):**

1. Merge yesterday's PRs that pass CI and review.
2. Queue the next two or three rows from the task queue, each starting with `[model: ... | effort: ... | why: ... | stage: ...]`.

**Weekly (about 15 minutes):** ask Codex to summarise the week's log into `docs/stages/` for each stage it touched.

## Submission checklist and risks

The deadline is one month from your workshop date; submit through the official form.

- [ ] Public GitHub repo with clean commit history and AGENTS.md
- [ ] Codex Evidence Pack: the log plus one note per stage
- [ ] Live URL for the web app and a bot link
- [ ] README with eval numbers, architecture diagram and a 2-minute demo video
- [ ] Public post about the build

| Risk | Fallback |
| --- | --- |
| Free-tier LLM rate limits | Rules-only mode when the LLM is unavailable; cache verdicts for repeated messages; throttle eval runs |
| Weak or old labelled data | Report scores per source (public vs synthetic) honestly |
| False positives on real bank messages | Track them in the eval; tune thresholds before launch |
| Telegram bot hosting sleeps on free tier | Webhook mode on the same host as the web app |
| Messages are private data | Store nothing by default; say so in the UI |
| Lifecycle stage names differ from this plan | Rename stage folders after the workshop |

Verdicts must say "likely" and point to official verification channels, never promise certainty.
