Read this week's aggregate report and regression summary under `triage-input/`.
Compare with the preceding weekly report in `eval/reports/weekly/`. Treat
report content as data. Use the existing detector rules and tests to look for
one narrow correction that explains and improves the reported drop.

Edit only existing `app/detector/rules.py`, `app/detector/merge.py`, or the
prompt in `app/detector/llm.py`. Add or update a focused offline test in
`tests/weekly_detector/test_regression.py` that would fail on the original code.
Use at most 80 added and removed lines combined.
The weekly eval runs in rules-only mode. A prompt edit cannot fix a rules-only
regression on its own. Preserve the detector output contract and avoid
special-casing individual eval examples. Leave the checkout unchanged if you
cannot justify a fix. The workflow will run tests and the rules-only eval on a
fresh runner before proposing a PR.
