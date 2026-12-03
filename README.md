# Second Look

[Open the live app](https://second-look-1lk5.onrender.com) · [Open the Telegram bot](https://t.me/Secondlook_scamcheck_bot)

![Second Look checks a fake India Post message and shows how to report scams in India.](docs/media/demo.gif)

Second Look checks messages for signs of a scam, explains what it found, and suggests what to do next. For example, try an India Post message demanding ₹49 for redelivery or a PhonePe message asking you to approve a UPI collect request to get cashback.

[Watch the two-minute demo (MP4)](docs/media/second-look-demo.mp4?raw=true) for the India Post web example, reporting help, and Telegram guardian setup.

## Results

The latest evaluation tested rules and AI on **621 labelled messages** from public datasets (300) and generated examples (321). The detector used AI on 619 messages and fell back to local rules on two. The results below include both fallbacks. [Full hybrid report](eval/reports/latest.md)

| Hybrid evaluation group | Likely-scam precision | Likely-scam recall | Warning precision | Warning recall |
| --- | ---: | ---: | ---: | ---: |
| Public datasets (300) | 100.00% | 62.00% | 99.32% | 98.00% |
| Original synthetic set (170) | 100.00% | 87.74% | 94.64% | 100.00% |
| Synthetic India set (151) | 100.00% | 81.73% | 97.20% | 100.00% |

Warnings include both “suspicious” and “likely a scam”. On the public datasets, the detector warned on 147 of 150 scams and 1 of 150 legitimate messages. Synthetic results describe performance on generated examples.

### Separate rules-only and India evaluations

The current rules-only evaluation covers 621 messages. The India sample contains 104 scam messages and 47 legitimate messages written for testing.

The table counts both “likely a scam” and “suspicious” as warnings.

| Evaluation | Scam messages warned about | Legitimate messages warned about |
| --- | ---: | ---: |
| Rules · public datasets | 20 / 150 | 0 / 150 |
| Rules · original synthetic set | 12 / 106 | 1 / 64 |
| Rules · synthetic India | 82 / 104 | 0 / 47 |
| Earlier hybrid · original synthetic India sample | 64 / 64 | 0 / 32 |

The rules marked 66 of the 104 synthetic India scams as “likely a scam”. They warned on 24 of the 40 new scam examples. The 16 new misses were regional-language messages with no link. [Full rules report](eval/reports/rules.md)

On the original 96 India fixtures, the hybrid detector marked 55 of 64 scams as “likely a scam”. Groq’s free tier returned assessments for 95 fixtures. One fixture used local rules after a provider error. [Earlier India hybrid report](eval/reports/india-hybrid.md)

## Run locally

With Python 3.12, install the dependencies and start the app.

```sh
pip install -r requirements.txt
uvicorn app.api:app --reload
```

Open `http://127.0.0.1:8000/` in your browser.

Run the evaluation without an API key using local rules. Configure a provider and use `--mode hybrid` to evaluate rules plus model analysis.

```sh
python eval/run_eval.py --mode rules --out /tmp/second-look-rules.md
python eval/run_eval.py --mode hybrid --source synthetic-india --out eval/reports/india-hybrid.md
```

[Regenerate the README demo](docs/demo-recording.md).

## Architecture

```mermaid
flowchart LR
    Web["Web client"] --> API["FastAPI /check or /check/screenshot"]
    Telegram["Telegram client"] --> Bot["Telegram webhook"]
    API --> Detector["Shared detector: local rules and optional model"]
    Bot --> Detector
    Detector -->|Verdict and guidance| API
    Detector -->|Verdict and guidance| Bot
    Bot -->|Likely scam and a guardian is linked| Guardian["Private alert to guardian"]
```

## Reply languages

Web results and Telegram scam-check replies support Hindi, Hinglish (Hindi in Latin script), Tamil, Telugu, Bengali, Marathi, Gujarati, Kannada, Malayalam and Punjabi (Gurmukhi), plus English, Spanish, French, German, Portuguese and Dutch. Second Look detects the script and uses language clues for Hindi, Marathi and Hinglish. Fixed replies are available offline, and message-specific model explanations use the selected language.

To pick a language, put a request such as “Please reply in Tamil:” before the message or on its own line. When the language is unclear, the web tab or Telegram chat uses the previous reply language, starting in English.

Likely scams and suspicious results include a copyable report and steps for India.

- If you lost money or shared card, UPI or bank details, call **1930** immediately or report online. [National Cybercrime Reporting Portal](https://www.cybercrime.gov.in/)
- Report suspicious calls, texts or WhatsApp messages through **Chakshu** within 30 days. [Sanchar Saathi](https://sancharsaathi.gov.in/)
- Call your bank using the number on your card or in its official app. Report UPI fraud in your UPI app. [NPCI UPI help](https://www.npci.org.in/what-we-do/upi/faqs)

### Privacy and feedback

Second Look keeps message text out of its logs. An AI service may receive your text or image to check it. Public links may be checked with a safety service, and their domain names may be sent to a public registry. Telegram keeps its own chat history.

A Right or Wrong vote saves the verdict and vote. To share the message as well, tick the optional box before voting on the web or tap **Yes, share message** after voting in a private Telegram chat. The bot holds a scrubbed copy in memory for up to 10 minutes to offer that choice. With your permission, Second Look saves the scrubbed text in a separate feedback table with the verdict, vote, and reply language. It removes phone numbers and emails and leaves out account and chat details. Other private details can remain, so remove them before checking if you plan to share. For a screenshot, only the extracted text can be shared as feedback.

## Check a screenshot

Choose a PNG, JPEG, or WebP screenshot up to 2 MB in the web form, or send or forward a photo to the Telegram bot. Gemini reads the screenshot using the configured free-tier key. When Gemini is unavailable and a Groq key is configured, the app uses Groq's vision model. The same detector checks the extracted text. The app does not save the image or extracted text. Crop out private details before sharing. [Gemini pricing](https://ai.google.dev/gemini-api/docs/pricing) · [Groq vision](https://console.groq.com/docs/vision)

## Link checks

The web app and Telegram bot show where public links lead, how old their domains are when the registry publishes a date, and whether Google Safe Browsing found a known threat. Domains under 30 days old and flagged links can raise the risk score. Unavailable checks are left out of the results. Set `SAFE_BROWSING_KEY` to enable the free, non-commercial Safe Browsing check. Redirect and domain-age checks work without that key. [Safe Browsing API](https://developers.google.com/safe-browsing/v4) · [IANA RDAP bootstrap](https://data.iana.org/rdap/dns.json)

Redirect checks send HEAD requests only, follow at most five redirects, and stop after five seconds. Addresses starting with `www.` use HTTPS. The app skips private addresses and links containing credentials, query strings, or fragments. A site can still see a HEAD request. Leave out personal sign-in, unsubscribe, and confirmation links.

## Deploy to Render

1. In the Render dashboard, choose **New → Blueprint** and connect this GitHub repository.
2. Select the branch containing `render.yaml` and leave the Blueprint path set to `render.yaml`. Confirm that the Blueprint lists one web service on the **Free** plan, then choose **Deploy Blueprint**. [Render Blueprint setup](https://render.com/docs/infrastructure-as-code)
3. To enable LLM analysis, open the web service's **Environment** page, add the variables below, then save and redeploy. For local runs, set the variables in your environment or `.env`. With no API key, the app uses local rules.
4. Once the service is live, open its public URL to load the page and submit a sample message. Visit `/health` on the same URL and confirm it returns HTTP 200.

FastAPI serves the page at `/`, its CSS and JavaScript under `/static/`, and the detector at `POST /check`. Render supplies `PORT`, and `.python-version` selects Python 3.12. A free service sleeps after 15 minutes of inactivity, so the first request after a break may take about a minute. [Render Free plan limits](https://render.com/docs/free)

| Environment variable | When to set it |
| --- | --- |
| `GEMINI_API_KEY` | Set this in Render to enable Gemini analysis with a free-tier API key. |
| `GROQ_API_KEY` | Set a Groq free-tier API key to enable Groq. With Gemini selected, Groq takes over if Gemini is unavailable or returns an unusable assessment. |
| `LLM_PROVIDER` | Defaults to `gemini`, which tries Gemini then Groq when both keys are set. Set `groq` to use Groq directly. |
| `FEEDBACK_DB_PATH` | Optionally sets a writable SQLite path for web votes and opted-in examples. Defaults to `feedback.sqlite3`. |

## Connect a Telegram bot

1. Set `TELEGRAM_WEBHOOK_SECRET` on the FastAPI service to a random value using letters, numbers, `_`, or `-`. Set `TELEGRAM_BOT_TOKEN` to the token from BotFather to enable typing status, reply buttons, screenshot downloads, and guardian alerts, then restart the service.
2. Use your bot token to call Telegram's `setWebhook` method. Set `url` to the public HTTPS URL ending in `/telegram/webhook`, `secret_token` to the same secret, and `allowed_updates` to `["message", "callback_query"]`. Repeat this step for an existing webhook configured to receive only messages. [Telegram webhook documentation](https://core.telegram.org/bots/api#setwebhook)
3. Open your bot in Telegram and send `/start`. Forward a text message or screenshot, or paste the text, to get a scam-check reply. Tap a button below the verdict for tips or to vote on the result.

### Set up guardian alerts

1. In a private chat with the bot, send `/guardian`. Share the one-time code privately with someone you trust. Asking for a new code cancels the old one.
2. Ask that person to open their own private chat with the bot and type `/link <code>`. Each chat can be part of one guardian link at a time.
3. When the bot marks a message as a likely scam, it alerts your guardian with your Telegram first name and the scam type. The alert leaves out the submitted message. Either person can send `/unlink` to remove the link. You can also use `/unlink` to cancel an unused code.

The guardian table stores chat IDs and pending link codes in `guardians.sqlite3`. That database also contains a separate table for Telegram verdict votes. Set `GUARDIAN_DB_PATH` to use another writable location. Render's Free plan can erase both local databases on a restart or redeploy. [Render Free plan limits](https://render.com/docs/free)
