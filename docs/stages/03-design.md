# 03 Design — Second Look

Second Look checks a pasted or forwarded message, shows the words that raised concern, and gives the recipient a way to check the claim safely. The design covers the web and Telegram clients, the scam patterns they need to catch, and the legitimate messages they might resemble. [Project plan](../plan.md) · [Understand note](01-understand.md)

## Architecture and data flow

```text
Static web page -> POST /check ---------+
                                        +-> Shared detector
Telegram -> FastAPI webhook -> app/bot -+       |-> Rules and URL reputation
                                                |-> Cached LLM assessment
                                                v
                                           Score and response
                                                |
                       +------------------------+-----------------------+
                       v                                                v
                Web JSON response                          Bot replies to the user
                                                             + alerts linked guardian
                                                               on high risk
```

| Component | Responsibility |
| --- | --- |
| `web/` | Same-origin, dependency-free HTML, CSS, and JavaScript. Sends a message and optional sender to `POST /check`, highlights exact quotes, and shows the next steps and aftermath checklist. |
| `app/api.py` | FastAPI serves the page, accepts `POST /check` and the Telegram webhook, and provides `GET /health` for process liveness. A dependency outage can degrade a check while liveness still returns HTTP 200. |
| `app/detector/rules.py` | Extracts URLs and checks lookalike domains, URL reputation, phone numbers, and sender patterns. Works on parsed or normalized copies and keeps any tactic quote tied to the original text. |
| `app/detector/llm.py` | Uses the free-tier Gemini or Groq adapter selected by `LLM_PROVIDER`. Sends the message as untrusted data and expects a structured assessment. The adapter validates it before the merger sees it. |
| `app/detector/merge.py` | Combines the rule and LLM signals, validates and deduplicates highlights, and selects app-owned advice and aftermath templates. Both clients consume the same response contract. |
| `app/bot.py` | Verifies webhook requests, handles forwarded or typed text, and calls the shared detector in process. It formats a plain-language reply using the user's supported language, with English as the fallback. It also manages verified guardian links and sends high-risk alerts. |
| `eval/` | Invokes the same detector on source-tagged fixtures, throttles provider calls, and reports precision and recall separately for each public dataset and the synthetic set. The weekly workflow runs this path outside live traffic. |

1. The web request contains a required `message` string and an optional `sender` string. The bot passes received message text and any available original sender metadata through the same validation. A missing sender, a sender hidden by Telegram, and a whitespace-only sender are treated as absent. The bot asks for text if it gets a non-text message. Blank messages and messages over 8,000 Unicode code points are rejected, as are senders over 256 code points. An accepted message retains its original whitespace, case, punctuation, and Unicode for matching quotes.
2. The rules inspect URLs and metadata without following message links. A local phishing feed can supply reputation matches. An optional configured Safe Browsing lookup can check eligible URLs within the free quota and a short deadline. Keep URLs with credentials, query strings, or fragments out of external lookups. A reputation miss, skipped lookup, or timeout provides zero scoring evidence. The rules can still report local findings.
3. The LLM sees message text only and receives no sender metadata or rule findings. Its internal assessment contains a provisional verdict, a suspected scam type from the aftermath list or `unknown`, and tactic names with verbatim quotes. Accept only known verdicts, types, and tactic names. Drop individual tactic entries without exact quotes or meaningful support for their label. Derive link tactics from local rules and prefer the rule quote when it duplicates or contains a model quote for the same tactic, or vice versa. The merger checks that the remaining text cues support the provisional verdict. Use server-owned explanations, next steps, and aftermath text. Treat tool requests, instructions, and proposed links in model output as untrusted data.
4. Set the Gemini temperature to `0`. Cache validated LLM results for five minutes in each running process, keyed by a keyed hash of the exact message and the provider, model, and prompt version. Store only fixed labels and character offsets. Reconstruct quotes from the current request. Concurrent checks of the same message share one provider call. Read provider credentials from the environment, loading the project `.env` at startup. Cache successful assessments and use a short cooldown after a rate limit.
5. Return the merged response, including in rules-only mode. The bot replies with the verdict, main tactics, and next steps. For a verified, opted-in guardian link, a Telegram check scoring `0.80` or above also triggers a private alert with the verdict and a suggestion to contact the user. The alert contains no message text, quotes, sender details, or suspect links. Deduplicate by Telegram update ID so redelivery does not normally send another alert. A failed alert is separate from the detector result and the user's reply.

The requesting client receives the result, the configured model receives the message text, and an enabled reputation provider can receive eligible URLs. Tell users about these checks before they submit. Store guardian links as chat IDs and consent state. Keep message bodies, quotes, URLs, and sender fields out of logs and traces. Provider diagnostics log fixed failure categories and HTTP status codes without request or response content.

Ordinary votes retain the verdict and vote. Explicitly shared feedback goes into a separate table with the text, verdict, vote, and reply language. Remove phone numbers and email addresses, and omit chat IDs and sender fields. Private Telegram checks keep a scrubbed copy in memory for up to 10 minutes to offer sharing after a vote. Export shared examples to a private review queue before evaluation.

## Detector response schema

For a successful `POST /check`, including a rules-only result, the JSON body follows this schema. The bot consumes the same fields.

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "type": "object",
  "additionalProperties": false,
  "required": ["verdict", "score", "analysis_source", "llm_status", "tactics", "evidence", "next_steps", "aftermath"],
  "properties": {
    "verdict": { "enum": ["likely_scam", "suspicious", "likely_safe"] },
    "score": { "type": "number", "minimum": 0, "maximum": 1 },
    "analysis_source": { "enum": ["llm", "rules_only"] },
    "llm_status": {
      "enum": ["used", "not_configured", "unsupported_provider", "rate_limited", "timeout", "provider_error", "invalid_response"]
    },
    "tactics": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["name", "quote", "why"],
        "properties": {
          "name": {
            "enum": [
              "impersonation", "urgency", "reward", "trust_building",
              "payment_request", "sensitive_information_request", "channel_switch",
              "lookalike_link", "obscured_link", "suspicious_link"
            ]
          },
          "quote": { "type": "string", "minLength": 1 },
          "why": { "type": "string", "minLength": 1 }
        }
      }
    },
    "evidence": {
      "type": "array",
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["check", "detail"],
        "properties": {
          "check": {
            "enum": [
              "flagged_url", "lookalike_domain", "sender_mismatch",
              "obscured_url", "phone_pattern", "sender_pattern",
              "payment_request", "urgency", "brand_impersonation", "suspicious_tld"
            ]
          },
          "detail": { "type": "string", "minLength": 1 }
        }
      }
    },
    "next_steps": { "$ref": "#/$defs/checklist" },
    "aftermath": { "$ref": "#/$defs/checklist" }
  },
  "$defs": {
    "checklist": {
      "type": "array",
      "minItems": 1,
      "items": { "type": "string", "minLength": 1 }
    }
  }
}
```

| Field | Rules the detector enforces |
| --- | --- |
| `verdict`, `score` | The merger assigns the verdict from the returned score using the thresholds below. The score is a risk ranking from `0.00` to `1.00`. User text uses “Likely a scam”, “Suspicious”, or “Likely safe” and points to independent verification when unsure. |
| `analysis_source`, `llm_status` | `llm` with `used` means the detector considered a validated Gemini assessment, including a cache hit. `rules_only` reports why the model was unavailable. The web result shows the source and, when applicable, the fallback reason. |
| `tactics` | `name` is a stable ID from the taxonomy. `quote` is a nonblank, contiguous substring of the original `message`, with its original case, spaces, and punctuation. Quotes from sender metadata, translations, and paraphrases fail this check. `why` explains the specific cue in plain words without claiming to know the sender's identity or intent. Deduplicate by `(name, quote)` and order by the quote's first appearance, breaking ties by name. An empty array is valid. |
| `evidence` | Only positive rule findings appear here, including findings about sender metadata and URL reputation. `detail` is a plain-text explanation based on observable facts and may identify a hostname. Omit URL queries, credentials, full phone numbers, and full sender values. Deduplicate by `(check, detail)`, then order by descending rule weight, check ID, and detail. Use an empty array when there are no findings. |
| `next_steps` | A short ordered list of actions the user can take now. For `suspicious` and `likely_scam` results, lead with pausing the requested action and checking through an official app, a saved number, or another contact obtained independently. A likely-safe result still advises an independent check before paying or sharing sensitive information. |
| `aftermath` | A short ordered list for the suspected scam type, chosen from app-owned templates. Local parcel wording can select the parcel checklist when the model supplies no type. Use the general checklist when the type is still unclear. Put time-sensitive recovery steps first and open the checklist by default for `likely_scam` and `suspicious`. |

Example input `Northwind Parcel: Pay the fee today at https://northw1nd.example/parcel`.

```json
{
  "verdict": "likely_scam",
  "score": 0.80,
  "analysis_source": "llm",
  "llm_status": "used",
  "tactics": [
    {
      "name": "payment_request",
      "quote": "Pay the fee",
      "why": "The message asks you to make a payment."
    },
    {
      "name": "urgency",
      "quote": "today",
      "why": "The message asks you to pay the same day."
    },
    {
      "name": "lookalike_link",
      "quote": "northw1nd.example",
      "why": "The link uses a 1 where the courier's name uses an i."
    }
  ],
  "evidence": [
    {
      "check": "lookalike_domain",
      "detail": "northw1nd.example resembles northwind.example."
    }
  ],
  "next_steps": [
    "Leave the link unopened and hold off on paying.",
    "Check the delivery in the courier's official app or on a site you open yourself."
  ],
  "aftermath": [
    "If you entered card details or paid, call your card provider using the number on your card.",
    "If you entered a password, change it in the official app or website.",
    "If you only opened the page, close it."
  ]
}
```

## Score and verdict

Start with the strongest rule finding, or `0.00` when there are none. Rule weights reflect the strength of each observable signal. Repeated findings stay visible when they add distinct details and have no effect on the weight.

| Rule | Weight | When it fires |
| --- | ---: | --- |
| `flagged_url` | 0.95 | An exact URL match in a configured phishing reputation source. |
| `lookalike_domain` | 0.80 | A high-confidence lookalike of a known official registrable domain, such as a curated character substitution. Verify the domain boundary and exclude known official hosts. |
| `sender_mismatch` | 0.50 | A claimed organization conflicts with comparable sender-domain metadata and a known reference for that organization. Missing or hidden metadata supplies no evidence. |
| `payment_request` | 0.40 | The message directly asks for payment or says a fee or deposit is due. |
| `urgency` | 0.40 | The wording pressures the reader to act quickly or gives a short deadline. |
| `brand_impersonation` | 0.40 | A link hostname contains a known brand name outside its configured official domains. |
| `suspicious_tld` | 0.40 | The hostname uses a configured low-cost ending, such as `.top` or `.xyz`. |
| `obscured_url` | 0.25 | A shortener or misleading URL structure hides the destination. Use the visible URL structure to support the explanation. |
| `phone_pattern` | 0.20 | A documented suspicious numbering pattern in a known region. An unfamiliar or international number alone supplies no evidence. |
| `sender_pattern` | 0.20 | A documented sender pattern, such as a known brand name displayed with a deceptive character substitution. An unfamiliar sender alone supplies no evidence. |

Convert the grounded LLM verdict to a fixed weight. The model's self-reported confidence has no effect. A proposed `likely_scam` needs at least two distinct cues supported by non-overlapping quotes, including a risky requested action in context, such as a transfer to a new recipient or sharing a one-time code. A routine reminder can include a date and a fee without providing a meaningful warning cue. Lower a weakly supported `likely_scam` to `suspicious` when a meaningful warning cue remains. If a proposed `suspicious` or `likely_scam` has no grounded warning cue after validation, use the rules-only path. A `likely_safe` assessment with a grounded warning cue uses `suspicious`.

| Validated LLM verdict | Weight |
| --- | ---: |
| `likely_scam` | 0.80 |
| `suspicious` | 0.50 |
| `likely_safe` | 0.00 |

Three or more distinct rule types with weights of at least `0.40` raise the rule score to at least `0.80`. Multiple findings from the same check count once. Take the higher of the rule score and LLM weight. In rules-only mode, the final score has a `0.40` floor so the user is prompted to verify an inconclusive result.

| Final score | Verdict | Linked Telegram guardian |
| --- | --- | --- |
| `0.00` to below `0.40` | `likely_safe` | No alert |
| `0.40` to below `0.80` | `suspicious` | No alert |
| `0.80` to `1.00` | `likely_scam` | Alert |

| Scenario | Rule weight | LLM weight | Final result |
| --- | ---: | ---: | --- |
| Flagged URL despite a reassuring model result | 0.95 | 0.00 | 0.95 · likely scam |
| Link-free family message with a grounded request for an urgent transfer to a new recipient | 0.00 | 0.80 | 0.80 · likely scam |
| Short link alongside a concerning but ambiguous message | 0.25 | 0.50 | 0.50 · suspicious |
| Short link in an otherwise ordinary message | 0.25 | 0.00 | 0.25 · likely safe |
| Lookalike domain while the LLM is rate-limited | 0.80 | Unavailable | 0.80 · likely scam |
| No rule signals while the model is unavailable | 0.00 | Unavailable | 0.40 · suspicious |

These weights describe the original design. The test stage records the updated fallback scoring, routing evidence, and metrics at both cutoffs. [Test stage](05-test.md)

## Tactic taxonomy

Tactics describe what the message asks or shows. The same scam type can use several tactics, and the same tactic can appear in a legitimate message. An ordinary greeting or a link by itself supplies little context.

| ID | Label shown to the user | What supports a highlight |
| --- | --- | --- |
| `impersonation` | Uses a trusted name | A claim of a trusted identity paired with a mismatch, an unexpected contact route, or a risky request. Quote the original hostname when it contains a known brand name outside its official domains. |
| `urgency` | Pressure to act quickly | A deadline, threat, or emergency used to hurry the requested action. |
| `reward` | Promise of a reward | An unexpected prize, easy earnings, or a guaranteed return used to prompt action. |
| `trust_building` | Tries to earn your trust | A testimonial, claimed initial payout, or personal story used to make a follow-up request seem credible. A friendly opener alone is too ambiguous. |
| `payment_request` | Asks for money | A request to pay an upfront fee, make a deposit, or send money by bank transfer, gift card, or crypto. |
| `sensitive_information_request` | Asks for private information | A request for a password, one-time code, card details, or other private information. |
| `channel_switch` | Asks you to switch contacts | A request to use a new number, a supplied callback number, or a different app to continue. |
| `lookalike_link` | Link looks like a known site | A rule-supported resemblance between a visible hostname and an official domain. Quote the visible hostname. |
| `obscured_link` | Link hides where it goes | A visible short link or deceptive URL structure. Explain what the user can see without claiming where the link ultimately leads. |
| `suspicious_link` | Suspicious link | The visible hostname uses a configured low-cost domain ending. Quote the original hostname. |

## Web wireframe

Square brackets in the message preview represent highlights. The web page uses text labels alongside color, renders pasted text and model-derived quotes as literal text, and leaves suspicious URLs and numbers as plain text.

```text
+-----------------------------------------------------------------------+
| Second Look                                                           |
| Paste a message you want to check                                     |
| +-------------------------------------------------------------------+ |
| | Northwind Parcel: Pay the fee today at                            | |
| | https://northw1nd.example/parcel                                  | |
| +-------------------------------------------------------------------+ |
| Sender (optional)  [                                               ]  |
| The model provider may see the text. A service may check links.       |
| [ Check message ]                                                     |
|                                                                       |
| Likely a scam                                                         |
| Checked with rules and Gemini AI.                                     |
| Northwind Parcel: [Pay the fee] [today] at                            |
| https://[northw1nd.example]/parcel                                    |
|                                                                       |
| Asks for money · The message asks you to make a payment.              |
| Pressure to act quickly · The message asks you to pay the same day.   |
| Link looks like a known site · It replaces an i with a 1.             |
|                                                                       |
| What to do                                                            |
| 1. Leave the link unopened and hold off on paying.                    |
| 2. Check the delivery in the courier's official app or website.       |
|                                                                       |
| [ I already clicked or paid ]                                         |
|   Recovery checklist is open for likely scam and suspicious results.  |
+-----------------------------------------------------------------------+
```

Match all occurrences of each quote against the checked text with exact case and punctuation. If matches overlap, visually highlight the union and keep each tactic and its quote in the text list. Keep the successful result tied to the submitted text so edits cannot move its highlights onto a different message. Show rule evidence as an explanation even if there are no tactic quotes. If both arrays are empty, show the verdict and advice without highlights. For an empty `suspicious` result, add “We couldn't check enough to tell. Verify the message using a contact you trust.” For a failed request, keep the input and show “We couldn't check this message. Please try again.” Make result and error updates available to screen readers, and keep the aftermath disclosure keyboard-accessible.

## Web redesign

The page starts with one promise, a large paste box, and one **Check message** button. Warm cream, sage, and pine colors keep the light theme calm. A Georgia headline sets it apart from the 18 px system type used for reading and filling in the form. Phones get one column and a full-width button. Wider screens place **How it works** and **Privacy** beside the form.

Each result puts a written verdict beside a distinct symbol and a red, amber, or green banner. Exact phrases are highlighted in the submitted text. Plain-language tags repeat the phrases and explain why they stood out. Pasted text and detector output are rendered as text, so a link in the message stays inert. **What to do** and **I already clicked or paid** use numbered steps. Recovery steps open automatically for scam and suspicious verdicts.

The check announces that a sleeping free server may take about 30 seconds to wake. Validation points to the field that needs attention. A failed request keeps the input for a retry, and a completed request moves focus to the verdict. The form reminds people to remove passwords and one-time codes, links to the provider disclosure, and keeps the Telegram link in the footer.

The page follows the device’s light or dark setting until someone chooses a theme. Only the theme choice is saved in browser storage. Both themes use visible keyboard focus and meet the tested 4.5:1 text and 3:1 control contrast thresholds. The browser checks cover 320 px reflow, 200% text resizing, all three verdicts, the theme switch, and keyboard submission and recovery. Axe reported no violations on the tested idle, invalid-input, and verdict screens in either theme. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

The offline browser tests use mocked responses. Install the optional Playwright tooling with `python -m pip install playwright` and `python -m playwright install chromium`, then run `python -m pytest -q tests/test_web_browser.py`. A separate local smoke check exercised the actual FastAPI form and rules-only result.

| View | Before | After |
| --- | --- | --- |
| Desktop form, 1440 px | [Light](../screenshots/before-desktop.png) | [Light](../screenshots/after-desktop.png) |
| Phone result, 390 px | [Light](../screenshots/before-mobile-result.png) | [Light](../screenshots/after-mobile-result.png) |
| Desktop result, 1440 px | | [Dark](../screenshots/after-desktop-dark-result.png) |

The result screenshots use the same synthetic message and mocked verdict.

## Web redesign second pass

The home page leads with “Check before you click.” A single Manrope family, normal headline spacing, and cream and pine surfaces give the form a clearer hierarchy. Body text starts at 18 px and uses system fonts if Google Fonts is unavailable. The trust strip links to the README Results and shows the full sample of 460 messages, with 300 public and 160 synthetic. Keep the strip in sync with the README when those figures change.

Keyboard-operable **Paste text** and **Screenshot** tabs keep the two inputs separate. The screenshot tab supports the file picker and drag and drop, validates the format and size, and previews the file on the device before upload. The three examples fill the text box without starting a check. The optional sender field remains available for pasted text.

The verdict pairs words and an icon with a color and a labeled risk meter. Short tags sit next to exact highlighted phrases, with longer explanations underneath. Both advice sections are keyboard-operable disclosures. **Copy to share** copies the verdict, score, and next steps and leaves out the original message and screenshot. A selectable summary is available if clipboard access fails.

Result, score, highlight, example, hover, scroll, and theme effects use short transitions. The waiting panel rotates plain-language messages. Reduced motion shows the final states immediately and keeps the first waiting message steady. The page uses a moon for the dark option and a sun for the light option. The sections below the checker explain the three steps, show a sample Telegram bot reply, explain guardian alerts, and summarize privacy.

Chrome checks covered both themes, keyboard tabs and disclosures, the file picker and drag and drop, clipboards, reduced motion, WCAG AA contrast thresholds, 320 px reflow, and 200% text resizing. Axe reported no violations on the tested text, screenshot, validation, and verdict screens in either theme. The local FastAPI form also checked all three examples with rules alone. [W3C tabs pattern](https://www.w3.org/WAI/ARIA/apg/patterns/tabs/)

| View | Before | After |
| --- | --- | --- |
| Light desktop form, 1440 px | [Before](../screenshots/product-before-desktop.png) | [After](../screenshots/product-after-desktop.png) |
| Light phone result, 390 px | [Before](../screenshots/product-before-phone.png) | [After](../screenshots/product-after-phone.png) |
| Dark desktop result, 1440 px | | [After](../screenshots/product-after-dark.png) |
| Light desktop screenshot preview, 1440 px | | [After](../screenshots/product-after-screenshot.png) |

The result captures use the same synthetic parcel message and mocked verdict. The upload capture uses a synthetic screenshot.
