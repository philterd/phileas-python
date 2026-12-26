# AGENTS.md

Instructions for AI coding agents working in this repository. The [Philterd contributing guide](https://github.com/philterd/.github/blob/main/CONTRIBUTING.md) also applies, and it wins where the two differ.

Phileas for Python finds and redacts PII and PHI in text. People run it on real records, so a small change to what is detected can leave private information visible. Treat every change to output as significant.

## Build and test

The package supports Python 3.11 and later. It is published as `phileas-redact` and imported as `phileas`. `phileas` on PyPI is an unrelated package, so never write `pip install phileas`.

```sh
pip install -e ".[dev]"

# All tests, as CI runs them
pytest tests/

# One filter's tests
pytest tests/test_ssn_detection.py

# The documentation, with strict link checks
pip install -r docs/requirements.txt && mkdocs build --strict
```

Tests that need a name detection model are skipped by default. If you change `ph_eye_filter.py`, run them with `pip install -e ".[dev,gliner]"` and `PHILEAS_DOWNLOAD_MODEL=1 pytest tests/test_ph_eye_filter_download_e2e.py`, which downloads a model.

## Matching Phileas for Java and .NET

- [Phileas (Java)](https://github.com/philterd/phileas) is the reference. The same policy and text are meant to give the same result in Python, Java, and [.NET](https://github.com/philterd/phileas-dotnet). Before changing a filter or strategy, read the Java version, and match its patterns, span boundaries, and confidences.
- Do not assume a Java feature exists here. Check this code before documenting it or using it in an example.
- If the Java behavior looks wrong, do not fix it only here. Say so in the pull request or an issue.
- A change to a filter all three share needs a case in [phileas-conformance](https://github.com/philterd/phileas-conformance), or an issue for one. CI here does not run that corpus.

## Policies, filters, and patterns

- Policy field names, entity types, and strategy names come from the [phisql](https://github.com/philterd/phisql) package through `phileas/catalog.py`. Do not hard-code them. A new one is added in phisql first, then the pinned version in `pyproject.toml` is raised.
- A new filter needs a class in `phileas/filters/`, a `FilterType`, an entry in `_BUILTIN_FILTERS` in `filter_service.py`, an anonymization service, tests, and a section in `docs/filters.md`.
- A new option defaults to what the library does today, so existing policies give the same output.
- Python's `re` has no time limit, so a slow pattern can hang the caller. Avoid nested repeats, and test a new or changed pattern on long, repetitive text.
- The base install has few dependencies on purpose. Put anything large in an optional extra, and import it only where it is used.

## Changing detection or redaction

- Do not change or delete an existing test to make the suite pass. Add new tests. If an existing test has to change, explain why in the pull request.
- For a missed or wrong redaction, add the input that failed as a test. Also test text that looks similar and should be left alone.
- When a strategy cannot be applied, redact the value. Never leave it in the output.
- List every change in output in `RELEASE_NOTES.md` under **Unreleased**, with an example before and after.
- Update `docs/` in the same change when behavior or options change.

## Data and wording

- Never put real personal information in code, tests, documentation, issues, or logs. Use invented values.
- Do not log or put in an exception message the text being redacted or a detected value.
- Do not write that Phileas catches all PII or makes anyone compliant. Detection is probabilistic, and users validate the output on their own data.

## Pull requests

- Sign off every commit with `git commit -s`. A required check enforces it.
- State every change in output in the description, or say there is none after checking.
- Keep each pull request to one change.
