# Second Look evaluation data

`data/eval.csv` contains 621 UTF-8 message fixtures. The header is `text,label,type,source`. `label` is `scam` or `legitimate`. `type` describes the scenario for either label. `advance-fee` covers prize, inheritance, and loan offers. `family` includes hi-mum and hi-dad impersonation, `investment` covers non-crypto investment offers, `otp` covers one-time codes, and `unknown` covers public messages outside these categories. `source` is `public:<dataset>`, `synthetic`, `synthetic-india` or `user-feedback`.

## Sources and licences

All public excerpts are adapted from releases that publish under [Creative Commons Attribution 4.0 International](https://creativecommons.org/licenses/by/4.0/). Credit the authors and keep this notice with redistributed public excerpts.

| Source tag | Pinned release and attribution | Original labels used |
| --- | --- | --- |
| `public:mendeley-sms-phishing` | Sandhya Mishra and Devpriya Soni (2022), *SMS Phishing Dataset for Machine Learning and Pattern Recognition*, v1 (DOI `10.17632/f45bkkt8pr.1`). `Dataset_5971.csv` was fetched from the linked snapshot and its label counts matched the publisher's record. [Mendeley release](https://data.mendeley.com/datasets/f45bkkt8pr/1) · [Pinned CSV mirror](https://github.com/nmbenton/INFO-4360-Project/blob/28aecc2ed382f5905ef555d6b9edc0aa4891ab32/data/Dataset_5971.csv) | `Ham` → `legitimate` and case-insensitive `Smishing` → `scam`. Ambiguous smishing rows and generic `Spam` were excluded. |
| `public:imc25-smishing` | Sharad Agarwal, Antonis Papasavva, Guillermo Suarez-Tangil, and Marie Vasek (2025), *Fishing for Smishing*. `final_dataset_output.csv` at commit `a6175560b57387199871e51fbef6bc523d2516b4`. [Paper](https://doi.org/10.1145/3730567.3764431) · [Pinned release](https://github.com/reportsmishing/Smishing-Dataset-IMC25/tree/a6175560b57387199871e51fbef6bc523d2516b4) | English `banking`, `delivery`, and `hey mum/dad` reports → `scam` with types `bank`, `parcel`, and `family`. |
| `public:zenodo-nazario` | Arifa Islam Champa's *Phishing Email Curated Datasets*, Zenodo record `8339691`, 13 September 2023. `Nazario.csv`. The release cites Champa, Md Fazle Rabbi, and Minhaz F. Zibran (2024). [Zenodo release](https://zenodo.org/records/8339691) · [Curation paper](https://doi.org/10.1109/ICMI60790.2024.10585821) | `1` → `scam`. Selected for visible phishing cues, such as credential or payment requests and account verification lures. |
| `public:zenodo-enron` | The same Zenodo release, `Enron.csv`. [Zenodo release](https://zenodo.org/records/8339691) | `0` → `legitimate`. Selected ordinary workplace mail, including messages about deadlines, account access, and links. |
| `synthetic` | Original fixtures written for this evaluation. They use patterns from public consumer advisories. No third-party dataset licence applies. [Research notes and advisories](../docs/stages/01-understand.md) | Labels follow the written scenario. Fictional but genuine-in-context bank, delivery, OTP, and advance-fee scenarios test false positives. |
| `synthetic-india` | Original fixtures in English, Hindi, Hinglish, Tamil, Telugu, Bengali, Marathi, Gujarati, Kannada, Malayalam and Punjabi based on Indian scam patterns. [NPCI fraud awareness](https://www.npci.org.in/fraud-awareness) · [DoT Chakshu announcement](https://sancharsaathi.gov.in/SancharSaathiDocuments/ImportantDocuments/DoT%20Press%20Release-%20Hon%27ble%20Union%20Minister%20of%20Communications%20Shri%20Ashwini%20Vaishnaw%20launches%20Digital%20Intelligence%20Platform%20%26%20Chakshu%20Module%20on%20Sanchar%20Saathi%20-%2004.03.2024.pdf#page=3) · [MHA digital arrest advisory](https://www.pib.gov.in/PressReleaseIframePage.aspx?PRID=2020570) | Written scenario labels. Bank, UPI, OTP, and delivery examples check false alarms. |

## Counts by source, label, and type

| Source | Label | Type counts | Rows |
| --- | --- | --- | ---: |
| `public:mendeley-sms-phishing` | scam | bank 7, parcel 1, unknown 12 | 20 |
| `public:mendeley-sms-phishing` | legitimate | family 5, unknown 70 | 75 |
| `public:imc25-smishing` | scam | bank 23, family 10, parcel 22 | 55 |
| `public:zenodo-nazario` | scam | bank 24, parcel 2, unknown 49 | 75 |
| `public:zenodo-enron` | legitimate | unknown 75 | 75 |
| `synthetic` | scam | advance-fee 6, bank 17, crypto 16, family 17, investment 16, job 17, parcel 17 | 106 |
| `synthetic` | legitimate | advance-fee 4, bank 20, OTP 20, parcel 20 | 64 |
| `synthetic-india` | scam | bank 20, digital-arrest 15, electricity 11, investment 13, job 15, parcel 17, UPI 13 | 104 |
| `synthetic-india` | legitimate | bank and payment alerts 21, electricity 1, OTP 11, parcel 14 | 47 |
| **Total** | **360 scam, 261 legitimate** | **300 public (150 SMS, 150 email), 170 synthetic, 151 synthetic India** | **621** |

## Selection and limitations

Public examples are a curated sample. Selection excluded conflicting normalized SMS labels, duplicate messages, and highly similar templates. Email rows join the subject and plain message body where the subject adds context. Preparation omits metadata fields, normalizes whitespace and HTML, and replaces live URLs, email addresses, phone numbers, and selected reference numbers with inert values or placeholders. Synthetic URLs use the reserved `.example` domain and OTP codes are fictional.

The public corpora span different collection periods and channels. Several contain only one label in this sample, and sanitized links limit what the set can tell us about URL reputation and real lookalike domains. Family-impersonation openers can look ordinary without later context. Report public and synthetic results separately and report example counts alongside metrics. Neither subset represents real-world message prevalence.

Run `pytest -q tests/test_eval_dataset.py` to validate the CSV with the evaluation runner's parser.

## Run the evaluation

```sh
python eval/run_eval.py --mode rules --out eval/reports/rules.md
python eval/run_eval.py --mode llm --limit 10 --out eval/reports/llm.md
python eval/run_eval.py --mode hybrid --source synthetic-india --out eval/reports/india-hybrid.md
```

`rules` uses the app's local rules. `llm` uses the validated model verdict directly when available. `hybrid` is the default and uses the app's detector to combine rules and model evidence. Both LLM modes try configured providers in the [app's provider order](../README.md#deploy-to-render) and use local rules if none returns a usable assessment. Reports give separate coverage and metrics for LLM-assisted and rules-only rows. They show precision, recall and F1 at both cutoffs, counting either `likely_scam` alone or `suspicious` and `likely_scam` as positive. Groups with only legitimate messages show false-positive rate and specificity at each cutoff. Confusion tables show the counts for each verdict, and the error lists use the stricter cutoff. Compare metrics alongside row counts because provider failures can change which rows were scored in each group.

`--source synthetic-india` selects the exact source tag before any sampling. `--limit N` draws up to N rows without replacement using seed 42 and joint strata for label, type, and source. When the limit can cover every stratum, each gets one row first. The remaining slots are allocated proportionally to each stratum's remaining rows. When the limit is smaller, all slots are allocated proportionally. The runner checks the entire CSV and evaluates selected rows in CSV order. It prints progress and estimated time remaining to stderr. It waits at least `--interval` seconds between calls to each provider (15 by default). A 503 or timeout gets up to three attempts per provider, including the initial call, with exponentially longer delays between attempts. Rate limits trigger a provider cooldown. If every configured provider is cooling down, the runner waits for one to become available before checking the next uncached row.

Every finished prediction, including a rules fallback, is committed to `eval/.cache/predictions.sqlite3`. Rerun with the same cache to resume. The cache is scoped by scoring mode, detector code, and configured models. It holds input hashes, verdicts, scores, and provider status. Use a fresh `--cache` path to rescore rows after a provider outage or quota reset.

## Public record locators

The numbers below are one-based CSV record numbers after the upstream header, in the order the public rows appear in `eval.csv`. Each number identifies a CSV record even when a source field spans several physical lines.

**Mendeley SMS, `Smishing` (20)**

```text
2033, 2518, 2115, 4673, 5316, 5070, 122, 1536, 2622, 3970, 737, 372, 3411, 1444, 1526, 4974,
1308, 5792, 1721, 2074
```

**Mendeley SMS, `ham` (75)**

```text
1475, 2546, 2704, 128, 3132, 2536, 925, 4279, 5464, 2060, 964, 1167, 2101, 1639, 348, 4561,
1727, 3149, 318, 1900, 4278, 4000, 5469, 894, 2650, 1034, 558, 604, 3763, 4089, 3660, 339,
2930, 2503, 1305, 2478, 650, 230, 5719, 4175, 5915, 82, 629, 469, 5008, 5511, 3807, 4989,
4360, 4171, 2684, 2318, 453, 1891, 4410, 486, 1623, 2714, 1398, 1447, 3791, 2556, 5757,
1054, 2379, 222, 1491, 4170, 522, 787, 315, 3365, 5140, 2306, 5172
```

**IMC 2025, `banking` (23)**

```text
12425, 12919, 15880, 42, 18271, 16931, 17732, 3592, 19003, 2631, 14554, 8535, 14499, 11899,
14773, 15286, 6477, 20141, 13356, 20113, 15572, 21511, 9725
```

**IMC 2025, `delivery` (22)**

```text
2915, 23654, 6337, 23738, 23863, 638, 9476, 23025, 431, 22312, 2986, 5917, 23122, 892,
22708, 1814, 33819, 8702, 23420, 22516, 4643, 7884
```

**IMC 2025, `hey mum/dad` (10)**

```text
5532, 14, 7023, 10782, 26261, 9341, 9868, 5433, 5774, 26259
```

**Zenodo Nazario, `1` (75)**

```text
774, 1455, 461, 1078, 931, 1167, 1121, 1412, 272, 38, 1113, 1161, 655, 507, 519, 607, 821,
384, 511, 1233, 624, 1537, 1382, 767, 734, 1281, 463, 207, 358, 723, 550, 1414, 373, 621,
348, 646, 659, 412, 676, 1448, 176, 320, 287, 713, 374, 809, 577, 16, 715, 364, 1114, 1259,
327, 725, 1330, 1141, 1270, 178, 875, 123, 484, 993, 946, 1550, 959, 58, 341, 526, 473, 804,
1525, 529, 679, 292, 601
```

**Zenodo Enron, `0` (65 without URLs, then 10 with URLs)**

```text
6250, 362, 13303, 12396, 2084, 1869, 12740, 11931, 10791, 21968, 2490, 6315, 24726, 13223,
12394, 16450, 10786, 11422, 5401, 13692, 8225, 14239, 13406, 13540, 21420, 10821, 14252,
21507, 12909, 21816, 6224, 6264, 1641, 1958, 21253, 1765, 6371, 12368, 22437, 8912, 13749,
7929, 21319, 21709, 13629, 12489, 7614, 22377, 11322, 21519, 1352, 22037, 7631, 12483,
21410, 5824, 8849, 5127, 24706, 11348, 13267, 21695, 16532, 21215, 6999, 3381, 22362, 21401,
1699, 24643, 3352, 13929, 12809, 25676, 11916
```

## Opt-in feedback

Run `python scripts/export_feedback_to_eval.py` from the repository root to write `eval/private/feedback-review.csv`. Use `--db` and `--out` for custom paths. The export only reads the opted-in table. It marks every row `source=user-feedback` and `label=needs_review` and includes the original verdict, vote, and reply language for review.

Keep the database and CSV private. Review each example for remaining personal details and assign a verified `scam` or `legitimate` label before using it. The evaluator rejects unreviewed labels and reports reviewed feedback separately from public and synthetic sources. Use rules-only mode when working with private feedback to keep the text local.
