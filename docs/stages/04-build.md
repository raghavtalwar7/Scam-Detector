# 04 Build — Second Look

## Features built

- The web app checks pasted messages and screenshots. It shows a verdict, highlights the exact wording behind the findings, and offers next steps and recovery guidance. [Web MVP, PR #25](https://github.com/raghavtalwar7/Scam-Detector/pull/25) · [Screenshot checks, PR #44](https://github.com/raghavtalwar7/Scam-Detector/pull/44) · [Web refinement, PR #46](https://github.com/raghavtalwar7/Scam-Detector/pull/46)
- The shared detector checks links and lookalike domains, sender patterns, and scam wording. It combines local evidence with a validated model assessment when available. Model failures fall back to local rules. [Parcel detection, PR #27](https://github.com/raghavtalwar7/Scam-Detector/pull/27) · [Provider reliability, PR #34](https://github.com/raghavtalwar7/Scam-Detector/pull/34) · [Scoring calibration, PR #41](https://github.com/raghavtalwar7/Scam-Detector/pull/41)
- The Telegram bot checks forwarded or pasted text and photos. People can link a guardian with a one-time code and unlink at any time. A likely-scam verdict can trigger an alert that includes the sender's Telegram first name and scam type and omits the original message. [Telegram bot, PR #29](https://github.com/raghavtalwar7/Scam-Detector/pull/29) · [Guardian alerts, PR #31](https://github.com/raghavtalwar7/Scam-Detector/pull/31)

## Current architecture

| Component | Role |
| --- | --- |
| [Web client](../../web/) | Static HTML, CSS, and JavaScript served by FastAPI. It sends text to `POST /check` and images to `POST /check/screenshot`. |
| [Telegram handler](../../app/bot.py) | Receives authenticated updates at `POST /telegram/webhook`, formats replies, and sends guardian alerts through Telegram. |
| [Screenshot reader](../../app/vision.py) | Extracts text from screenshots in memory through a configured image-capable provider and passes it to the same detector used for pasted text. |
| [Shared detector](../../app/detector/) | Validates model responses and merges them with deterministic findings. Both clients use the same verdict and supporting evidence. |
| [Guardian store](../../app/guardians.py) | Uses SQLite to store chat links and pending link codes. |
| [Evaluation runner](../../eval/run_eval.py) | Runs the detector separately from live traffic on labelled public and synthetic examples. [Evaluation runner, PR #32](https://github.com/raghavtalwar7/Scam-Detector/pull/32) · [Dataset, PR #33](https://github.com/raghavtalwar7/Scam-Detector/pull/33) |

See the [deployment guide](07-deploy.md) for hosting, webhook configuration, and storage limits.
