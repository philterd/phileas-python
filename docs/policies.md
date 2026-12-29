# Policies

A **policy** is the configuration object that tells phileas-python what to detect and what to do with each match. Policies are expressed as Python dicts, JSON strings, or YAML strings and are loaded into a `Policy` object before being passed to `FilterService`.

## Policy structure

```yaml
name: my-policy
identifiers:
  emailAddress:
    enabled: true
    emailAddressFilterStrategies:
      - strategy: REDACT
        redactionFormat: "{{{REDACTED-%t}}}"
    ignored:
      - value-to-skip
ignored:
  - global-term-to-skip
ignoredPatterns:
  - "\\d{3}-555-\\d{4}"
```

| Field | Type | Description |
|---|---|---|
| `name` | string | A human-readable name for the policy |
| `identifiers` | object | Map of filter keys to their configuration |
| `ignored` | array of strings | Terms that are never replaced, regardless of the filter that matched them |
| `ignoredPatterns` | array of regex strings | Regex patterns whose full matches are never replaced |
| `config` | object | Policy-wide settings. Preserved on load and save; see [Analysis settings](#analysis-settings) and [Review sampling](#review-sampling) |
| `crypto` | object | The key for `CRYPTO_REPLACE`; see [Encryption](#encryption) |
| `fpe` | object | The key and tweak for `FPE_ENCRYPT_REPLACE`; see [Encryption](#encryption) |
| `generators` | object | Named replacement generators used by `MAP_REPLACE` |

!!! note "Catalog-derived field names"
    Because policy field names come from the PhiSQL catalog, a few are non-obvious. ZIP codes use the **singular** `zipCodeFilterStrategy`, and Bitcoin addresses use `bitcoinFilterStrategies`. Policies emitted by the PhiSQL compiler already use the correct names.

### Analysis settings

`config.analysis` carries two booleans, both defaulting to `true`.

```yaml
config:
  analysis:
    identification: true
    spanDisambiguation: false
```

`spanDisambiguation` controls the context-vector step that decides which type an ambiguously
typed span is — an SSN or a phone number, say. A policy may turn it off but cannot force it on
where it is disabled globally.

!!! note "Not yet acted on"
    This engine has no disambiguation step, so neither flag changes what it produces today.
    Both are parsed, exposed as `policy.span_disambiguation` and `policy.identification`, and
    written back out unchanged, so a policy shared with the Java engine keeps its meaning.

### Review sampling

A policy can select a share of filter requests for human spot review, so a person can check
whole documents for values that were not detected:

```yaml
config:
  review:
    samplingRate: 0.10
```

`samplingRate` is the probability, from `0.0` to `1.0`, that a request is selected. The default
is `0.0`, which selects none; `1.0` selects every request. A request is selected when a value
drawn uniformly from [0, 1) is below the rate. The draw is made once per call to
`FilterService.filter()`, and no count is kept between calls, so the share selected converges on
the rate but is not exact over a small number of requests. A rate outside `0.0` to `1.0`, or one
that is not a number, raises `ValueError` when the policy is loaded. The rate is available as
`policy.review_sampling_rate`. In PhiSQL, `CONFIGURE REVIEW (samplingRate = 0.10);` compiles to
this setting.

Selection does not change the redacted output. It is reported as `FilterResult.review_sampled`
(`reviewSampled` in Phileas (Java)). What to do with a selected request, such as queuing it for a
reviewer, is up to the application.

The rest of `config` (`splitting`, `pdf`, `postFilters`) is likewise preserved verbatim
rather than dropped, though this engine does not read it.

## Loading a policy

```python
from phileas.policy.policy import Policy

# From a Python dict
policy = Policy.from_dict({...})

# From a JSON string
policy = Policy.from_json('{"name": "p", "identifiers": {...}}')

# From a YAML string
policy = Policy.from_yaml("name: p\nidentifiers:\n  ...")

# Serialise back
json_str = policy.to_json()
yaml_str = policy.to_yaml()
d = policy.to_dict()
```

## Enabling and disabling filters

Every filter is **disabled by default**. To enable a filter, include its key in `identifiers`. To explicitly disable a filter that would otherwise be enabled, set `"enabled": false`:

```python
policy = Policy.from_dict({
    "name": "selective",
    "identifiers": {
        "emailAddress": {
            "emailAddressFilterStrategies": [{"strategy": "REDACT"}]
        },
        "url": {"enabled": False}   # explicitly disabled
    }
})
```

## Filter strategies

A filter's strategies array (`*FilterStrategies`, or `zipCodeFilterStrategy` for ZIP codes) is evaluated in order for each match. The first strategy that has no `condition`, or whose `condition` is satisfied, is applied. See [Conditions](#conditions).

If every strategy has a `condition` and none is satisfied, the value is left unchanged and no span is reported for it. To transform every detected value, end the array with a strategy that has no `condition`.

A filter with no strategies (an empty or omitted array) applies `REDACT`.

### Available strategies

The set of valid strategies comes from the PhiSQL catalog. The `strategy` value in a policy is the catalog's `phileas_enum`; the matching PhiSQL keyword is shown for reference.

| Strategy | PhiSQL keyword | Description | Example output |
|---|---|---|---|
| `REDACT` | `REDACT` | Replace with a redaction tag | `{{{REDACTED-email-address}}}` |
| `MASK` | `MASK` | Replace every character with `maskCharacter` (default `*`) | `***@*******.***` |
| `RANDOM_REPLACE` | `RANDOM_REPLACE` | Replace with a randomly generated value of the same type | `jane@domain.org` |
| `STATIC_REPLACE` | `STATIC_REPLACE` | Replace with a fixed string | `[REMOVED]` |
| `CRYPTO_REPLACE` | `ENCRYPT` | Replace with the AES-GCM encrypted value; see [Encryption](#encryption) | `{{q83v...}}` |
| `FPE_ENCRYPT_REPLACE` | `FPE_ENCRYPT` | Replace with an encrypted value in the same format; see [Encryption](#encryption) | `062-69-7496` |
| `HASH_SHA256_REPLACE` | `HASH_SHA256` | Replace with the SHA-256 hex digest of the matched value | `a665a4592...` |
| `LAST_4` | `LAST_4` | Mask all but the last 4 characters | `****6789` |
| `TRUNCATE` | `TRUNCATE` | Keep `truncateLeaveCharacters` characters (default 4) at one end and replace the rest with `truncateCharacter` | `john****` |
| `TRUNCATE_TO_YEAR` | `TRUNCATE_TO_YEAR` | Reduce a detected date to just its year | `1990` |
| `SHIFT` | `SHIFT` | Shift a detected date by a configurable number of years/months/days, or by a random amount with `shiftRandom` | `01/20/1995` |
| `RELATIVE` | `RELATIVE` | Express a detected date relative to the current date; future dates are redacted unless `futureDates` is `true` | `3 years 2 months ago` |
| `ABBREVIATE` | `ABBREVIATE` | Replace with the initials of each word | `J. S.` |
| `MAP_REPLACE` | `MAP_REPLACE` | Replace from a lookup table, falling back to a generator and then to `fallbackStrategy` | `Joe's Ice Cream Shop` |

`CRYPTO_REPLACE` and `FPE_ENCRYPT_REPLACE` need a key in the policy; see [Encryption](#encryption). A strategy never leaves the detected value in place: when it cannot be applied (an unrecognized or future date under `RELATIVE`, an unrecognized date under `SHIFT` or `TRUNCATE_TO_YEAR`, a value of 4 characters or fewer under `LAST_4`, a value `FPE_ENCRYPT_REPLACE` does not support, or a filter type with no random generator under `RANDOM_REPLACE`), the value is redacted using the strategy's `redactionFormat`.

### Strategy options

```yaml
strategy: REDACT
redactionFormat: "{{{REDACTED-%t}}}"
staticReplacement: "[REMOVED]"
maskCharacter: "*"
truncateLeaveCharacters: 4
truncateDirection: LEADING
truncateCharacter: "*"
condition: ""
shiftYears: 0
shiftMonths: 0
shiftDays: 0
shiftRandom: false
replacementScope: DOCUMENT
futureDates: false
color: black
```

- **`redactionFormat`** — used by `REDACT`, and by any strategy that falls back to redaction. The placeholder `%t` is replaced with the filter type name (e.g. `email-address`).
- **`staticReplacement`** — used by `STATIC_REPLACE`.
- **`maskCharacter`** — character used by `MASK` (default: `*`).
- **`truncateLeaveCharacters` / `truncateDirection` / `truncateCharacter`** — used by `TRUNCATE`. It keeps `truncateLeaveCharacters` characters (default: `4`; below `1` counts as `1`) at the start of the value for `LEADING` (the default) or at the end for `TRAILING`, and puts `truncateCharacter` (default: `*`) in place of each other character, so `abcdefgh` becomes `abcd****`. At most all but one character is kept, so a value is never left whole: `abcd` becomes `abc*`. A ZIP code is truncated to its five digits and keeps 1 to 4 of them, so `90210-0110` with `truncateLeaveCharacters` of `2` becomes `90***`.
- **`shiftYears` / `shiftMonths` / `shiftDays`** — offsets used by `SHIFT`.
- **`shiftRandom`** — used by `SHIFT`. When `true`, `shiftYears`, `shiftMonths`, and `shiftDays` are ignored and a date is moved forward by 1 to 29 days and 1 to 11 months and back by 1 or 2 years, each amount chosen at random, as in Phileas (Java). A draw that would move the date by fewer than 30 days is drawn again, so a date is never left unchanged (default: `false`).
- **`replacementScope`** — used by `SHIFT` with `shiftRandom`. The random shift is drawn for the first date the scope sees and kept as a number of days, and every date in the scope moves by that same number, so dates keep their order and the days between them. With `DOCUMENT` (the default), the scope is one `FilterService.filter()` call, and each call gets its own shift. With `CONTEXT`, it is every call in the same context, and the shift is kept in the context service. Because the shift is shared, anyone who knows the real value of one shifted date, such as a date of birth, can work out every other date the shift covers; when that matters more than keeping the intervals between dates, use a strategy that does not keep them, such as `REDACT` or `TRUNCATE_TO_YEAR`. This engine reads `replacementScope` only for this.
- **`futureDates`** — used by `RELATIVE`. When `true`, a future date is written as `in 3 months`; otherwise it is redacted (default: `false`).
- **`condition`** — optional expression that must evaluate to `true` for this strategy to be applied. See [Conditions](#conditions) below.
- **`mappings` / `mappingFiles` / `caseSensitive` / `generator` / `fallbackStrategy`** — used by `MAP_REPLACE`. See [MAP_REPLACE](#map_replace) below.
- **`color`** — colour of the bar drawn over a redacted span when a policy is used to render a PDF or image. Accepted and ignored here: phileas-python redacts text, so `color` never changes its output. It is kept so one policy can be shared with the PDF-capable Java engine.

## Encryption

`CRYPTO_REPLACE` and `FPE_ENCRYPT_REPLACE` replace a value with an encrypted one, which can be decrypted with the same key. Both match Phileas (Java), so a value encrypted by one can be decrypted by the other. They need the `crypto` extra:

```bash
pip install "phileas-redact[crypto]"
```

```yaml
name: encrypted
crypto:
  key: env:PHILEAS_CRYPTO_KEY
fpe:
  key: env:PHILEAS_FPE_KEY
  tweak: env:PHILEAS_FPE_TWEAK
identifiers:
  emailAddress:
    emailAddressFilterStrategies:
      - strategy: CRYPTO_REPLACE
  ssn:
    ssnFilterStrategies:
      - strategy: FPE_ENCRYPT_REPLACE
```

| Setting | Value |
|---|---|
| `crypto.key`, `fpe.key` | A 128-, 192-, or 256-bit key in hexadecimal |
| `fpe.tweak` | 56 or 64 bits in hexadecimal (14 or 16 characters) |

`env:NAME` reads the value from the environment variable `NAME` when a filter uses it, which keeps the key out of the policy. Put a key written in a YAML policy in quotes. A `crypto.iv` is accepted and not used. If the key or tweak is missing, its variable is not set, or it is not valid, `filter` raises `ValueError`, even when the text has nothing to encrypt.

`CRYPTO_REPLACE` uses AES-GCM and writes `{{`, the Base64 of the nonce, ciphertext, and tag, and `}}`. The nonce is random, so the same value encrypts differently each time. Within a context, `FilterService` reuses a value's first replacement, so a repeated value has the same replacement there.

`FPE_ENCRYPT_REPLACE` uses FF3. Digits stay digits, letters stay letters in the same case, and other characters are kept, so `123-45-6789` becomes another value of that shape. The same value always encrypts to the same result, which shows that two values are equal. A value with a letter or digit outside ASCII, or whose letters and digits allow fewer than a million values (such as a five-digit ZIP code) or more than 10^56, is redacted instead and cannot be recovered.

A context also keeps replacements made with an earlier key. After changing a key, use a new context, and keep the old key for as long as you need to decrypt values made with it.

To decrypt a value:

```python
from phileas import encryption

encryption.decrypt(replacement, key)
encryption.format_preserving_decrypt(replacement, key, tweak)
```

`decrypt` raises `ValueError` if the key is wrong or the value was changed. `format_preserving_decrypt` cannot detect either, and returns a wrong value.

## MAP_REPLACE

`MAP_REPLACE` replaces a detected value with one you supply, from a lookup table. For a value
that is not in the table it can call a **generator** — a local model that produces a
structure-preserving replacement — and if that produces nothing usable it applies
`fallbackStrategy`. A detected value is never left in the clear.

```python
"identifiers": {
    "dictionaries": [{
        "classification": "business",
        "terms": ["Jon's Ice Cream Shop"],
        "customFilterStrategies": [{
            "strategy": "MAP_REPLACE",
            "mappings": {"jon's ice cream shop": "Joe's Ice Cream Shop"},
            "mappingFiles": ["/etc/phileas/businesses.tsv"],
            "caseSensitive": False,
            "generator": "local",
            "fallbackStrategy": "REDACT"
        }]
    }]
}
```

Resolution order for each detected value:

1. **Lookup table** — the value's replacement, if it is present.
2. **Generator** — when `generator` names one, and its output passes validation.
3. **`fallbackStrategy`** — anything else. Defaults to `REDACT`.

### The lookup table

`mappings` is an inline object. `mappingFiles` is a list of local TSV paths, one tab-delimited
key and value per row; a row without a tab is skipped, and everything after the first tab is
the value. Files are read once at first use and merged in order, so a later file wins a
duplicate key, and inline `mappings` win over every file.

`caseSensitive` (default `false`) applies to both sides of the lookup: keys are folded when
the table is built and the detected value is folded the same way when it is looked up.

### Generators

A generator is declared once in the top-level `generators` block and referenced by name.

```python
"generators": {
    "local": {
        "type": "ollama",
        "endpoint": "http://localhost:11434",
        "model": "llama3.1",
        "prompt": "Rewrite {{token}} as a different {{label}}. Reply with the value only.",
        "timeoutMs": 2000
    }
}
```

`{{token}}` is replaced with the detected value and `{{label}}` with its entity label. The
endpoint should be local: the detected value is sent to it. No credential is read from the
policy — configure any auth on the server or in the environment.

`timeoutMs` is required, so a generator can never block the pipeline. Generated output is
rejected — and the fallback applied — when it is blank, when it repeats the original value
ignoring case, or when re-scanning it finds PII the generator introduced.

A resolved value is cached per context, so a repeated value gets the same replacement and the
generator runs at most once for it.

---

### Examples

```python
# Redact with a custom format
{"strategy": "REDACT", "redactionFormat": "[PII-%t]"}

# Mask with a custom character
{"strategy": "MASK", "maskCharacter": "X"}

# Replace with a fixed string
{"strategy": "STATIC_REPLACE", "staticReplacement": "[REMOVED]"}

# Shift a date forward by 2 years and 3 days
{"strategy": "SHIFT", "shiftYears": 2, "shiftDays": 3}

# Shift every date in a context by the same random number of days
{"strategy": "SHIFT", "shiftRandom": True, "replacementScope": "CONTEXT"}
```

## Conditions

A `condition` expression is an optional string attached to a strategy that gates its application. The strategy is only applied when the condition evaluates to `true`. When multiple strategies are listed, the first one with no condition or a satisfied condition is used. If none applies, the value is left unchanged and no span is reported; see [Filter strategies](#filter-strategies).

> The key is `condition` (singular), matching the redaction policy schema and the Java and .NET Phileas runtimes. The plural `conditions` is accepted as a deprecated alias for backward compatibility and may be removed in a future release; prefer `condition`.

Sub-expressions may be combined with `and` and `or`, and grouped with parentheses. Conditions can test `confidence`, `token`, `context`, and `population`:

```python
{"strategy": "REDACT", "condition": 'token startswith "4" and confidence >= 0.9'}
```

```python
{"strategy": "REDACT", "condition": '(token startswith "4" or token startswith "5") and confidence >= 0.9'}
```

### Supported condition expressions

| Expression | Description |
|---|---|
| `token == "value"` | Matched text equals `value` (case-sensitive) |
| `token != "value"` | Matched text does not equal `value` |
| `token startswith "prefix"` | Matched text starts with `prefix` |
| `token endswith "suffix"` | Matched text ends with `suffix` |
| `token contains "substring"` | Matched text contains `substring` |
| `context == "value"` | Current context equals `value` |
| `context != "value"` | Current context does not equal `value` |
| `confidence <op> 0.9` | Match confidence compared to a threshold (`>`, `<`, `>=`, `<=`, `==`, `!=`) |
| `population <op> 20000` | ZIP code population compared to a threshold — see [Population condition](#population-condition) |

### Population condition

The `population` condition is specific to the `zipCode` filter. It evaluates to `true` when the 2020 US Census population of the matched ZIP code satisfies the given comparison. ZIP codes not found in the dataset evaluate to `false`.

Supported operators: `<`, `>`, `<=`, `>=`, `==`, `!=`.

```python
# Only redact ZIP codes with a population below 20,000
{
    "zipCode": {
        "zipCodeFilterStrategy": [
            {"strategy": "REDACT", "condition": "population < 20000"}
        ]
    }
}
```

```python
# Redact small ZIP codes; statically replace large ones
s_small = {"strategy": "REDACT",         "condition": "population < 20000"}
s_large = {"strategy": "STATIC_REPLACE", "staticReplacement": "[LARGE-ZIP]",
           "condition": "population >= 20000"}

{
    "zipCode": {
        "zipCodeFilterStrategy": [s_small, s_large]
    }
}
```

The condition can also be combined with other expressions using `and` or `or`:

```python
{"strategy": "REDACT", "condition": 'population < 20000 and context == "medical"'}
```

## Ignored terms

Use `ignored` on an individual filter to skip specific values:

```python
{
    "emailAddress": {
        "emailAddressFilterStrategies": [{"strategy": "REDACT"}],
        "ignored": ["noreply@internal.com", "admin@internal.com"]
    }
}
```

Use the top-level `ignored` list to skip terms regardless of which filter matched them, and `ignoredPatterns` for regex-based exclusions:

```python
policy = Policy.from_dict({
    "name": "allow-list",
    "identifiers": {
        "phoneNumber": {
            "phoneNumberFilterStrategies": [{"strategy": "REDACT"}]
        }
    },
    "ignored": ["555-000-0000"],
    "ignoredPatterns": ["\\d{3}-555-\\d{4}"]   # ignore 555-xxx numbers
})
```

An ignored value is left in the text, but a value another filter finds inside it, or partly overlapping it, is still replaced. With `https://intranet.example.com/.*` in `ignoredPatterns` and the `url` and `ssn` filters enabled, `https://intranet.example.com/?ssn=123-45-6789` becomes `https://intranet.example.com/?ssn={{{REDACTED-ssn}}}`. To keep the inner value too, ignore it as well.

## Overlapping matches

When matches of different filters overlap in part, the earlier one stays whole and the later one covers the text that is left, so no part of either stays in the output. With the `ssn` and `creditCard` filters, `412-34-5678 1234 5678 9` becomes `{{{REDACTED-ssn}}} {{{REDACTED-credit-card}}}`. The later match's strategy is chosen by its whole match, and its replacement is made from the text it still covers. The policy-level `ignored` and `ignoredPatterns` are compared with both.

When one match is inside another, or both come from the same filter, one is kept: the longest, then the one with the highest confidence, then the one that starts first. All custom `identifiers` count as one filter here, and so do all `dictionaries`, so where two of them overlap in part, **the text only the other one covers stays in the output**.

## ph-eye integration

[ph-eye](https://github.com/philterd/ph-eye) is a standalone NER service that phileas-python can call to detect named entities such as person names. Alternatively, phileas-python can perform local on-device inference using [GLiNER](https://github.com/urchade/GLiNER) when `modelPath` points at a local model directory. When `modelPath` is set, detection runs on-device and no remote endpoint is called.

### Remote Inference (HTTP)

To use a remote ph-eye service, provide the `endpoint` URL:

```python
policy = Policy.from_dict({
    "name": "ner-policy",
    "identifiers": {
        "phEye": [
            {
                "endpoint": "http://localhost:8080",
                "bearerToken": "secret",
                "labels": ["PERSON", "LOCATION"],
                "thresholds": {"PERSON": 0.8},
                "phEyeFilterStrategies": [{"strategy": "REDACT"}]
            }
        ]
    }
})
```

### Local Inference (GLiNER)

To use local on-device inference, set `modelPath` to a local GLiNER model **directory**: a folder containing the exported ONNX model (`model.onnx`), its tokenizer, and the GLiNER config (the layout produced for the `pheye-local-model` example). When `modelPath` is set, detection runs on-device and no remote endpoint is called, even if one is configured. `labels` is the GLiNER detection prompt, and `threshold` (default `0.5`) is the minimum span confidence. This is what the PhiSQL `DETECT PHEYE ... MODEL '<path>'` clause compiles to.

```python
policy = Policy.from_dict({
    "name": "local-ner-policy",
    "identifiers": {
        "phEye": [
            {
                "modelPath": "/path/to/ph-eye-model",
                "labels": ["PERSON"],
                "threshold": 0.5,
                "phEyeFilterStrategies": [{"strategy": "REDACT"}]
            }
        ]
    }
})
```

| Option | Type | Default | Description |
|---|---|---|---|
| `endpoint` | string | `""` | Base URL of the ph-eye service (for remote inference) |
| `bearerToken` | string | `""` | Optional Bearer token for authentication (for remote inference) |
| `modelPath` | string | `""` | Path to a local GLiNER model directory (ONNX model, tokenizer, and GLiNER config). When set, detection runs on-device and takes precedence over `endpoint`. |
| `threshold` | number | `0.5` | Minimum span confidence for the local model to return a detection |
| `timeout` | int | `30` | Request timeout in seconds (for remote inference) |
| `labels` | list of strings | `["PERSON"]` | NER label types to process |
| `thresholds` | object | `{}` | Minimum confidence per label, e.g. `{"PERSON": 0.9}` |
| `removePunctuation` | bool | `false` | Strip punctuation from entity text before replacement |

## Dictionary filter

The `dictionaries` filter matches terms from a user-supplied list anywhere in the text. It is useful for redacting known names, keywords, or any other fixed vocabulary.

```python
from phileas.policy.policy import Policy
from phileas.services.filter_service import FilterService

policy = Policy.from_dict({
    "name": "dictionary-policy",
    "identifiers": {
        "dictionaries": [
            {
                "terms": ["John", "Jane Smith", "classified"],
                "customFilterStrategies": [{"strategy": "REDACT"}]
            }
        ]
    }
})

service = FilterService()
result = service.filter(
    policy, "app", "doc-1",
    "John called Jane Smith about the classified project."
)
print(result.filtered_text)
# {{{REDACTED-dictionary}}} called {{{REDACTED-dictionary}}} about the {{{REDACTED-dictionary}}} project.
```

Like `phEye`, `dictionaries` is a list — you can include multiple independent dictionaries in a single policy:

```python
from phileas.policy.policy import Policy
from phileas.services.filter_service import FilterService

policy = Policy.from_dict({
    "name": "multi-dict-policy",
    "identifiers": {
        "dictionaries": [
            {
                "terms": ["Alice", "Bob"],
                "customFilterStrategies": [
                    {"strategy": "STATIC_REPLACE", "staticReplacement": "[PERSON]"}
                ]
            },
            {
                "terms": ["secret", "classified"],
                "customFilterStrategies": [{"strategy": "REDACT"}]
            }
        ]
    }
})

service = FilterService()
result = service.filter(
    policy, "app", "doc-2",
    "Alice told Bob about the secret project marked classified."
)
print(result.filtered_text)
# [PERSON] told [PERSON] about the {{{REDACTED-dictionary}}} project marked {{{REDACTED-dictionary}}}.
```

| Option | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `true` | Whether this dictionary is active |
| `terms` | array of strings | `[]` | The list of terms to detect (case-insensitive, whole-word) |
| `customFilterStrategies` | array | `[{"strategy": "REDACT"}]` | Replacement strategies |
| `ignored` | array of strings | `[]` | Terms to skip even if present in `terms` |
