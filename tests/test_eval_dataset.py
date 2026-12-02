import csv
import re
from collections import Counter
from urllib.parse import urlsplit

from app.detector.language import select_language
from app.detector.regional_translations import REGIONAL_LANGUAGES
from eval.run_eval import DEFAULT_DATA, read_examples


def test_bundled_dataset_schema_and_coverage():
    with DEFAULT_DATA.open(encoding="utf-8", newline="") as file:
        assert next(csv.reader(file)) == ["text", "label", "type", "source"]

    examples = read_examples(DEFAULT_DATA)
    assert Counter((entry.source, entry.label) for entry in examples) == {
        ("public:mendeley-sms-phishing", "scam"): 20,
        ("public:mendeley-sms-phishing", "legitimate"): 75,
        ("public:imc25-smishing", "scam"): 55,
        ("public:zenodo-nazario", "scam"): 75,
        ("public:zenodo-enron", "legitimate"): 75,
        ("synthetic", "scam"): 106,
        ("synthetic", "legitimate"): 64,
        ("synthetic-india", "scam"): 104,
        ("synthetic-india", "legitimate"): 47,
    }
    assert Counter((entry.label, entry.scam_type) for entry in examples if entry.source == "synthetic") == {
        ("scam", "advance-fee"): 6,
        ("scam", "bank"): 17,
        ("scam", "crypto"): 16,
        ("scam", "family"): 17,
        ("scam", "investment"): 16,
        ("scam", "job"): 17,
        ("scam", "parcel"): 17,
        ("legitimate", "advance-fee"): 4,
        ("legitimate", "bank"): 20,
        ("legitimate", "otp"): 20,
        ("legitimate", "parcel"): 20,
    }
    india = [entry for entry in examples if entry.source == "synthetic-india"]
    assert {entry.scam_type for entry in india if entry.label == "scam"} == {
        "upi", "bank", "digital-arrest", "parcel", "electricity", "job", "investment",
    }
    assert {entry.scam_type for entry in india if entry.label == "legitimate"} == {"bank", "electricity", "otp", "parcel"}
    for label in ("scam", "legitimate"):
        assert {select_language(entry.request.message)[0] for entry in india if entry.label == label} >= set(REGIONAL_LANGUAGES)
    assert {entry.scam_type for entry in examples} <= {
        "advance-fee", "bank", "crypto", "family", "investment", "job", "otp", "parcel", "unknown", "upi", "digital-arrest", "electricity",
    }
    texts = [" ".join(entry.request.message.casefold().split()) for entry in examples]
    assert len(set(texts)) == len(examples)
    for entry in examples:
        for url in re.findall(r"\b[a-z][a-z0-9+.-]*://[^\s<>]+", entry.request.message, flags=re.IGNORECASE):
            assert (urlsplit(url).hostname or "").endswith(".example")
