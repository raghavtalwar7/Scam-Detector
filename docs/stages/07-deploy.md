# 07 Deploy — Render and Telegram

## Render free tier

1. In the Render dashboard, choose **New → Blueprint** and connect the GitHub repository.
2. Select the `main` branch and use the root `render.yaml`. Check that the Blueprint creates one web service on the **Free** plan, then deploy it.
3. In the service settings, confirm that the linked branch is `main` and set **Auto-Deploy** to **On Commit**. A merge to `main` then triggers a new deployment.
4. Configure the environment variables you need in the dashboard and redeploy. Keep API keys and tokens in the environment.
5. After deployment, open the public URL and check that `/health` returns HTTP 200. Submit a synthetic message through the web app to verify its verdict and highlighted text. [Render Blueprint setup](https://render.com/docs/infrastructure-as-code) · [Render deploy settings](https://render.com/docs/deploys)

The Blueprint installs `requirements.txt` and starts Uvicorn on the port Render provides. FastAPI serves the web page at `/`, the text detector at `POST /check`, screenshot checks at `POST /check/screenshot`, and the Telegram webhook at `POST /telegram/webhook`.

| Environment variable | Purpose |
| --- | --- |
| `GEMINI_API_KEY` | Enables Gemini analysis. |
| `GROQ_API_KEY` | Enables Groq analysis, including fallback when Gemini is selected and unavailable. |
| `LLM_PROVIDER` | Selects the model provider order. |
| `TELEGRAM_WEBHOOK_SECRET` | Lets the server verify that Telegram sent a webhook request. |
| `TELEGRAM_BOT_TOKEN` | Enables typing status, reply buttons, screenshot downloads, and guardian alerts. |
| `GUARDIAN_DB_PATH` | Optionally chooses a writable path for guardian links and feedback votes. |
| `FEEDBACK_DB_PATH` | Optionally chooses a writable path for web votes and opted-in message text. |
| `SAFE_BROWSING_KEY` | Enables the free Google Safe Browsing link check. |
| `PORT` | Supplied by Render for the web service. |

The default provider order is Gemini followed by Groq when both keys are configured. Selecting Groq uses Groq alone. The detector uses local rules when it has no usable model assessment.

## Telegram webhook

1. Create a bot with BotFather and keep its token private. Add the token and a randomly generated webhook secret to the Render service. Use letters, digits, underscores, or hyphens for the webhook secret.
2. Use the bot token to call Telegram's `setWebhook` method. Pass the service's public HTTPS URL ending in `/telegram/webhook` as `url`. Set `secret_token` to the same webhook secret as the server and set `allowed_updates` to `["message", "callback_query"]`. Update existing webhooks that receive only messages.
3. Check `getWebhookInfo` for the expected URL, update types, and any delivery errors. Open the bot in Telegram, send `/start`, and submit a synthetic message. Tap the advice and feedback buttons to verify that the bot edits its reply. [Telegram Bot API](https://core.telegram.org/bots/api#setwebhook)

To test a guardian alert, send `/guardian` in one private bot chat and use `/link <code>` in the other. Submit a synthetic message that receives a **Likely a scam** verdict. The linked guardian should receive an alert with the submitter's first name and scam type. Either chat can send `/unlink` to end the link.

## Deployment smoke test

On December 2, 2026, the live Render service returned HTTP 200 from `GET /health`. In Chromium, the parcel example produced a **Likely a scam** result, highlighted phrases from the message, and displayed the recovery checklist. A direct `POST /check` returned the same verdict for the synthetic parcel message.

Telegram reported that the bot's active webhook points to the Render service and accepts messages and button callbacks. In a live test with two accounts, the sender received a **Likely a scam** reply for a parcel redelivery message. The linked guardian received a private parcel-delivery alert that omitted the submitted message.

## Link check troubleshooting

A December 1, 2026 check of the Render service reached `https://www.bot.go.tz/`. The explicit `http://` form could not confirm a destination, and a direct HTTP probe timed out. The bank's HTTPS homepage returned HTTP 404 to HEAD and HTTP 200 to GET. The inspector uses HEAD to identify the destination and continues to check domain age and reputation separately. It logs failures by check type without recording the address.

The Tanzania registry lists `bot.go.tz` as registered on July 24, 2009. The inspector sends the full domain to the `tz` registry, even though its public suffix is `go.tz`. Tanzania reserves `go.tz` for government entities. A reference to the real address alone does not establish impersonation or verify the sender. [Bank of Tanzania](https://www.bot.go.tz/) · [Tanzania registry record](https://rdap.tznic.or.tz/domain/bot.go.tz) · [TCRA domain rules](https://tcra.go.tz/faq)

## Known limits

- Render spins down a free web service after 15 minutes without inbound traffic. The first request after a break may take about a minute. Telegram replies can also be delayed while the service starts. [Render free plan limits](https://render.com/docs/free)
- Render's free filesystem is ephemeral. Deploys, restarts, and spin-downs can erase guardian links, pending codes, votes, and opted-in feedback. Users can run the linking flow again after a reset. [Render free plan limits](https://render.com/docs/free)
- Free model quotas can limit availability. The detector falls back to local rules when neither configured provider returns a usable assessment.

Screenshot checks require a configured image-capable provider and accept images up to 2 MB. Telegram photo checks also need the bot token to download the image. When image extraction is unavailable, users can paste the text instead.

## Deployment history

- [PR #28](https://github.com/raghavtalwar7/Scam-Detector/pull/28) added the free Render Blueprint and health check configuration.
- [PR #29](https://github.com/raghavtalwar7/Scam-Detector/pull/29) added the Telegram webhook. [PR #31](https://github.com/raghavtalwar7/Scam-Detector/pull/31) added guardian links and alerts.
- [PR #30](https://github.com/raghavtalwar7/Scam-Detector/pull/30) published the live web link. [PR #44](https://github.com/raghavtalwar7/Scam-Detector/pull/44) added screenshot checks for both clients.
