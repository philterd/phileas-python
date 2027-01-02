# Filters

Each filter detects a specific type of sensitive information. Filters are enabled by including their key in the `identifiers` section of a policy and are disabled by default.

The table below lists every supported filter, the policy key used to enable it, the internal filter type name returned in `Span.filter_type`, and example matching values.

| Policy key | Filter type | Example matches |
|---|---|---|
| `age` | `age` | `35 years old`, `aged 25`, `12-year-old`, `thirty-five years old` |
| `emailAddress` | `email-address` | `user@example.com` |
| `creditCard` | `credit-card` | `4111 1111 1111 1111`, `5500-0000-0000-0004` |
| `ssn` | `ssn` | `123-45-6789`, `123 45 6789` |
| `ein` | `ein` | `12-3456789` |
| `phoneNumber` | `phone-number` | `(555) 867-5309`, `555.867.5309`, `+44 20 7946 0958` |
| `ipAddress` | `ip-address` | `192.168.1.1`, `2001:db8::1` |
| `url` | `url` | `https://www.example.com/path?q=1` |
| `zipCode` | `zip-code` | `90210`, `10001-1234` |
| `vin` | `vin` | `1HGBH41JXMN109186` |
| `bitcoinAddress` | `bitcoin-address` | `1A1zP1eP5QGefi2DMPTfTL5SLmv7Divf…` |
| `bankRoutingNumber` | `bank-routing-number` | `021000021` |
| `financialAccount` | `financial-account` | `884122107` in `Account 884122107`, `8841 22107` in `Loan No. 8841 22107` |
| `date` | `date` | `01/15/1990`, `January 15, 1990`, `Sep 10, 1950`, `1990-01-15` |
| `macAddress` | `mac-address` | `00:1A:2B:3C:4D:5E`, `00-1A-2B-3C-4D-5E` |
| `currency` | `currency` | `$1,234.56`, `$99.99` |
| `streetAddress` | `street-address` | `123 Main St Apt 4B`, `456 Elm Avenue`, `PO Box 1234` |
| `trackingNumber` | `tracking-number` | UPS, FedEx, and USPS tracking numbers |
| `driversLicense` | `drivers-license` | US state driver's license numbers |
| `ibanCode` | `iban-code` | `GB82 WEST 1234 5698 7654 32` |
| `passportNumber` | `passport-number` | US passport numbers (e.g. `A12345678`) |
| `phEye` | `person`, `location`, etc. | Any NER entity returned by [ph-eye](https://github.com/philterd/ph-eye) |
| `dictionaries` | `dictionary` | Any term from a user-supplied list (e.g. `John`, `classified`) |

!!! note "Catalog-derived field names"
    Policy field names come from the PhiSQL catalog, so a few are non-obvious. ZIP codes use the **singular** `zipCodeFilterStrategy`, and Bitcoin addresses use `bitcoinFilterStrategies`. Policies emitted by the PhiSQL compiler already use the correct names.

Each span carries a confidence, which a strategy `condition` can test (`confidence >= 0.9`). The rules-based filters use the same values as Phileas (Java) and phileas-dotnet ([philterd/phileas-conformance#7](https://github.com/philterd/phileas-conformance/issues/7)):

| Confidence | Filters |
|---|---|
| `1.0` | `dictionaries` |
| `0.95` | `bankRoutingNumber`, `ein` |
| `0.9` | `age`, `bitcoinAddress`, `creditCard`, `emailAddress`, `financialAccount`, `ibanCode`, custom `identifiers`, `ipAddress`, `macAddress`, `ssn` (lower when written [one digit to a box](#one-digit-to-a-box)), `vin`, and UPS and USPS `trackingNumber` |
| `0.85` | `streetAddress` |
| `0.8` | `currency`, `url` |
| `0.75` | `date`, FedEx `trackingNumber`, and a `passportNumber` of a letter and 8 digits |
| `0.55` | a `passportNumber` of 9 digits |
| `0.5` | `driversLicense`, `zipCode` |

A credit card number with a hyphen right before or after it gets `0.6`, and `0.5` with one on both sides, since the hyphen suggests the digits belong to a longer reference. `phoneNumber` confidences are described under [phoneNumber](#phonenumber), and `phEye` spans carry the model's score.

---

## age

Detects age references in text such as "35 years old", "aged 25", or "a 12-year-old child".
An `age` or `aged` keyword may be separated from its value by a colon, an equals sign, or a
hyphen, with or without surrounding whitespace, so `Age: 47`, `Age = 47`, `Age - 47`, and
`Age 47` are all detected.

Ages spelled out as words are detected too, from `zero` to `one hundred ninety-nine`:
`thirty-five years old`, `a thirty-five-year-old patient`, `aged forty-two`. A compound
number may be hyphenated or spaced (`forty-two`, `forty two`). Elapsed time is not an age,
so `she left five years ago` is left alone.

```python
"identifiers": {
    "age": {
        "ageFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## emailAddress

Detects standard email addresses (`local@domain.tld`).

```python
"identifiers": {
    "emailAddress": {
        "emailAddressFilterStrategies": [{"strategy": "REDACT"}],
        "ignored": ["noreply@example.com"]
    }
}
```

---

## creditCard

Detects major credit card number formats (Visa, Mastercard, American Express, Discover, and others), with or without spaces/hyphens.

```python
"identifiers": {
    "creditCard": {
        "creditCardFilterStrategies": [{"strategy": "LAST_4"}]
    }
}
```

### luhnCheck

`luhnCheck` (default `false`) keeps only numbers that pass the Luhn checksum, so a card-shaped value that could not be a real card — a mistyped digit, or a test fixture such as `4111111111111112` — is left alone.

```python
"identifiers": {
    "creditCard": {
        "luhnCheck": True,
        "creditCardFilterStrategies": [{"strategy": "LAST_4"}]
    }
}
```

---

## ssn

Detects US Social Security Numbers in `NNN-NN-NNNN`, `NNN NN NNNN`, and `NNNNNNNNN` formats, and [one digit to a box](#one-digit-to-a-box).

The `NN-NNNNNNN` form is an EIN, not an SSN. Enable the [`ein`](#ein) filter to detect it. A policy that enables only `ssn` does not detect that shape.

```python
"identifiers": {
    "ssn": {
        "ssnFilterStrategies": [{"strategy": "HASH_SHA256_REPLACE"}]
    }
}
```

### One digit to a box

An SSN written one digit to a box, as in the SSN fields on Form 1040, comes out of a PDF with a space between every digit: `5 1 2 4 8 7 3 2 9`. These forms are detected, with the same exclusions as the others:

| Form | Example | Confidence |
|---|---|---|
| One space between every digit | `5 1 2 4 8 7 3 2 9` | `0.75` |
| Two or three spaces between the groups of boxes | `5 1 2  4 8  7 3 2 9` | `0.75` |
| A hyphen between the groups, with an optional space on each side | `5 1 2 - 4 8 - 7 3 2 9` | `0.75` |
| Two to four SSNs side by side, as in the dependents table on Form 1040 | `5 1 2 4 8 7 3 2 9 2 1 7 4 5 6 8 0 3` | `0.7` |

The hyphen can be any of its Unicode substitutes, including the en dash. Both gaps between the groups must be the same.

Each SSN written side by side gets its own span. Every nine digits in the run must be a valid SSN or an ITIN. An ITIN is not reported, because there is no ITIN filter, so **it stays in the output**. A run of any other length, or with a value that fails the checks, is not detected.

Any row of nine single digits, such as scores in a table, can match these forms, and so can most rows of exactly 18, 27, or 36. The confidence is lower than `0.9` for this reason, so a strategy `condition` on `confidence` can leave them out.

---

## ein

Detects US Employer Identification Numbers (EINs, the federal tax ID) in the canonical `NN-NNNNNNN` form.

```python
"identifiers": {
    "ein": {
        "einFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

Only the hyphenated form is matched. A bare nine-digit run is left to the `ssn` filter, since the two are indistinguishable without the hyphen; the hyphen position is what separates them (an EIN hyphenates after the second digit, an SSN after the third and fifth). Both filters can be enabled together — each claims its own form.

### onlyValidPrefixes

`onlyValidPrefixes` (default `false`) restricts matches to values whose two-digit prefix is one the IRS issues, so an EIN-shaped number with an unissued prefix such as `07-1234567` is left alone.

```python
"identifiers": {
    "ein": {
        "onlyValidPrefixes": True,
        "einFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## phoneNumber

Detects phone numbers with [libphonenumber](https://github.com/daviddrysdale/python-phonenumbers). A `+`-prefixed international number is detected whatever its country (`+44 20 7946 0958`); a number without one is read as US (`(555) 867-5309`, `555-867-5309`, `555.867.5309`).

A number is detected when libphonenumber considers it possible, which is mostly a matter of its length. When a configured region uses country code 1 (such as `US`), a bare `1` country code followed by a separator is also read as `+1`, so `1-112-997-5633`, `1 112 997 5633` and `1.112.997.5633` are found like `+1 112-997-5633`. A number with no separators, such as `11129975633`, is not found.

Span confidence reflects how the number is written: `0.95` for plain NANP formatting, `0.75` for longer forms, `0.60` otherwise. A `confidence` condition sees those values.

```python
"identifiers": {
    "phoneNumber": {
        "phoneNumberFilterStrategies": [{"strategy": "MASK"}]
    }
}
```

### region

`region` sets which country's national-format numbers are detected — the ones written without a `+` country code. It takes one ISO 3166-1 alpha-2 code or a list of them, and defaults to `US`. A `+`-prefixed number is detected whatever this is set to.

```python
"identifiers": {
    "phoneNumber": {
        "region": ["US", "GB", "FR"],
        "phoneNumberFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

Each region is scanned separately and the results merged, so a number matching under several regions still yields one span. In PhiSQL, write it as `REDACT PHONE_NUMBER WITH REDACT OPTIONS(region='GB')`.

---

## ipAddress

Detects IPv4 addresses (e.g. `192.168.1.1`) and IPv6 addresses (e.g. `2001:db8::1`).
IPv6 detection covers the expanded form (`2001:0db8:85a3:0000:0000:8a2e:0370:7334`), the
compressed form (`FE80::1`, `::1`), the mixed form (`1:2:3:4:5:6:1.2.3.4`), IPv4-mapped
addresses (`::ffff:192.0.2.128`), and a zone identifier when one is present
(`fe80::1%eth0`). Each address produces a single span covering the whole address.

```python
"identifiers": {
    "ipAddress": {
        "ipAddressFilterStrategies": [{"strategy": "STATIC_REPLACE", "staticReplacement": "0.0.0.0"}]
    }
}
```

---

## url

Detects HTTP and HTTPS URLs. A port number is part of the URL, so
`https://example.com:8443/patient/12345` is matched in full rather than stopping at the port.
Punctuation that ends a sentence is not: a trailing period, comma, semicolon, colon,
exclamation mark, question mark, or closing quote or bracket is left out of the span, while
punctuation inside a path, query, or fragment is kept.

```python
"identifiers": {
    "url": {
        "urlFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## zipCode

Detects 5-digit ZIP codes (`90210`) and ZIP+4 codes (`90210-1234`).

```python
"identifiers": {
    "zipCode": {
        "zipCodeFilterStrategy": [{"strategy": "REDACT"}]
    }
}
```

### Population condition

The `zipCode` filter supports a `population` condition that limits redaction to ZIP codes whose 2020 US Census population satisfies a numeric threshold. ZIP codes not present in the dataset are treated as non-matching.

```python
# Redact only ZIP codes with a population below 20,000
"identifiers": {
    "zipCode": {
        "zipCodeFilterStrategy": [
            {"strategy": "REDACT", "condition": "population < 20000"}
        ]
    }
}
```

Supported operators: `<`, `>`, `<=`, `>=`, `==`, `!=`. The condition also works with ZIP+4 codes — the 5-digit prefix is used for the lookup (`90210-1234` → `90210`).

See [Conditions](policies.md#conditions) for details on combining conditions with `and`, `or`, and parentheses, and using other condition types.

---

## vin

Detects 17-character Vehicle Identification Numbers.

```python
"identifiers": {
    "vin": {
        "vinFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## bitcoinAddress

Detects Bitcoin addresses (P2PKH addresses starting with `1`, P2SH addresses starting with `3`, and bech32 addresses starting with `bc1`).

```python
"identifiers": {
    "bitcoinAddress": {
        "bitcoinFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## bankRoutingNumber

Detects US ABA bank routing numbers (9-digit numbers).

```python
"identifiers": {
    "bankRoutingNumber": {
        "bankRoutingNumberFilterStrategies": [{"strategy": "MASK"}]
    }
}
```

---

## financialAccount

Detects bank, brokerage, and loan account numbers. They have no common format, so a number is detected only when it follows a cue word. By default a number is 6 to 17 digits, with at most one space or hyphen between two digits, such as `884122107`, `8841-22107`, or `8841 22107`.

```python
"identifiers": {
    "financialAccount": {
        "cueWords": ["Escrow"],
        "financialAccountFilterStrategies": [{"strategy": "LAST_4"}]
    }
}
```

An account number with letters in it, or with no cue word before it, is not detected by default. The filter cannot tell a bank account from another kind, so a utility account number after `Account` is detected too.

| Option | Type | Default | Description |
|---|---|---|---|
| `cueWords` | array of strings | `[]` | Cue words, added to the default ones |
| `defaultCueWords` | bool | `true` | Whether the default cue words are used. `false` requires at least one entry in `cueWords`, or a `ValueError` is raised |
| `windowSize` | int | `5` | The number of tokens before a number in which a cue word must appear |
| `patterns` | array of strings | `[]` | Regular expressions for the number. When set, they replace the default pattern |

The default cue words are `account`, `acct`, `a/c`, `loan no.`, `loan number`, and `loan #`. Cue words match case-insensitively as whole words, and one of several words matches as a phrase. Punctuation may follow a cue word, as in `Account:` or `Acct#`, and punctuation that ends one is optional in the text. `Account No.` and `Acct. #` need no entry of their own.

### Several numbers in a row

Digits joined by single spaces or hyphens after a cue word can be more than one number. The default pattern divides them, and matches of `patterns` are not divided:

- A credit card number, IBAN, or bank routing number is set apart when its filter is enabled. With `bankRoutingNumber`, `Account 111000025 884122107` is a routing number and an account number. A number is not set apart when that would leave 1 to 5 digits beside it, so `account 111000025-01` is one account number.
- When the other digits add up to more than 17, each account number is as many whole groups of digits as fit, so `account 884122107 5551234567` is two account numbers.
- Fewer than 6 digits left at the end are part of the number before them, even past 17 digits, so `account 884122107 555-123-4567` is one value. Fewer than 6 digits at the start are part of the number after them.
- A single group of more than 17 digits is not detected.
- A first or last group is left out when it is part of an amount of money or a value with letters in it, or, when it has fewer than 6 digits, of a date, time, or decimal. In `account 884122107 12/27`, the value is `884122107`.

A number right after an account number, such as a house number, can become part of it, and `LAST_4` then keeps the last four characters of the whole value.

### Overlaps with other filters

A credit card number, IBAN, or bank routing number that covers the whole account number takes priority over it. So does an SSN, EIN, phone number, date, or ZIP+4 code written with its usual groups of digits, so in `Account holder SSN 123-45-6789` the value is an SSN. Written any other way, a value after a cue word is an account number, even when one of those filters also finds it, as in `ACCOUNT 884122107` or `Account 8032 0559 10`. A value that is ignored does not take priority.

!!! warning "An SSN can be redacted as an account number"
    An SSN after an account cue word can get the account number's strategy instead of the SSN's. With `LAST_4`, its last four digits then stay in the text. This happens when:

    - the SSN has no separators or is written one digit to a box, even with its own label, as in `Account holder SSN 123456789`
    - the SSN is joined to an account number by one space or hyphen, as in `Account 884122107 123-45-6789`

    A phone number or date joined to an account number is treated the same way. If your text can have these forms, use a strategy that keeps no digits, such as `REDACT`, for `financialAccount`.

---

## date

Detects dates in several common formats:

- `MM/DD/YYYY` and `MM-DD-YYYY`
- `YYYY-MM-DD` (ISO 8601)
- `Month DD, YYYY` (e.g. `January 15, 1990`)
- `DD Month YYYY` (e.g. `15 January 1990`)

A month may be spelled out or abbreviated to its first three letters (`Jan`, `Feb`, `Mar`, `Apr`, `May`, `Jun`, `Jul`, `Aug`, `Sep`, `Oct`, `Nov`, `Dec`), and September also to `Sept`, with or without a period and in any case: `Sep 10, 1950`, `Sept. 10 1950`, `10 Sep 1950`. A word that only begins with a month, such as `Marble` or `Septic`, is not read as one. `SHIFT` writes a shifted date's month the way the original was written, as in Phileas (Java): abbreviated if it was (`Sep. 30, 2020` shifted by one month is `Oct. 30, 2020`), and in upper or lower case if it was (`MARCH 5, 2020` becomes `APRIL 5, 2020`).

A month and year with no day, such as `Sep 2020` or `September 2020`, is not detected yet. That is tracked in [#110](https://github.com/philterd/phileas-python/issues/110).

```python
"identifiers": {
    "date": {
        "dateFilterStrategies": [{"strategy": "SHIFT", "shiftYears": 1}]
    }
}
```

---

## macAddress

Detects network MAC addresses in colon-separated (`AA:BB:CC:DD:EE:FF`) and hyphen-separated (`AA-BB-CC-DD-EE-FF`) formats.

```python
"identifiers": {
    "macAddress": {
        "macAddressFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## currency

Detects US dollar amounts such as `$1,234.56` and `$99.99`.

```python
"identifiers": {
    "currency": {
        "currencyFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## streetAddress

Detects US street addresses and PO boxes, with the same patterns as Phileas (Java):

- a house number of 1 to 6 digits, optionally a range (`100-102`) or with a trailing letter (`123A`)
- an optional leading or trailing directional (`123 N Main St`, `123 Main St NW`)
- one to five street name words, which may contain apostrophes and periods (`12 O'Connor Way`, `100 St. Charles Avenue`)
- a street type, from `Street`/`St` and `Avenue`/`Ave` to `Highway`/`Hwy`, `Parkway`/`Pkwy`, `Plaza`/`Plz`, `Loop`, and `Mews`, with a following period included (`St.`)
- an optional unit, which is part of the span (`123 Main St Apt 4B`, `445 Minnesota Street, Suite 175`, `12 Pine Rd #5`)
- PO boxes: `PO Box 1234`, `P.O. Box 56`, and `Post Office Box 789`

A match stays on one line, so the street line of a multi-line address block is found on its own. Spans have a confidence of 0.85.

```python
"identifiers": {
    "streetAddress": {
        "streetAddressFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## trackingNumber

Detects UPS, FedEx, and USPS package tracking numbers.

```python
"identifiers": {
    "trackingNumber": {
        "trackingNumberFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## driversLicense

Detects US driver's license numbers (pattern varies by state).

```python
"identifiers": {
    "driversLicense": {
        "driversLicenseFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## ibanCode

Detects International Bank Account Numbers (IBANs) for all supported country codes, both as transmitted (`GB29NWBK60161331926819`) and as printed in groups of four (`GB82 WEST 1234 5698 7654 32`).

```python
"identifiers": {
    "ibanCode": {
        "ibanCodeFilterStrategies": [{"strategy": "MASK"}]
    }
}
```

### allowSpaces

`allowSpaces` (default `true`) is what accepts the printed grouping. Set it to `false` to detect only the unbroken form.

```python
"identifiers": {
    "ibanCode": {
        "allowSpaces": False,
        "ibanCodeFilterStrategies": [{"strategy": "MASK"}]
    }
}
```

---

## passportNumber

Detects US passport numbers in the format `A12345678` (one letter followed by eight digits).

```python
"identifiers": {
    "passportNumber": {
        "passportNumberFilterStrategies": [{"strategy": "REDACT"}]
    }
}
```

---

## phEye (NER via ph-eye)

The `phEye` filter delegates named entity recognition to the [ph-eye](https://github.com/philterd/ph-eye) service over HTTP. Unlike the regex-based filters above, ph-eye uses a machine-learning NER model and can detect entities such as person names, locations, and organisations.

Alternatively, `phEye` can perform **local on-device inference** using [GLiNER](https://github.com/urchade/GLiNER) when `modelPath` points at a local model directory. When `modelPath` is set, detection runs on-device and no remote endpoint is called.

### Remote Inference (HTTP)

Multiple `phEye` configurations can be listed in an array (for example, to call different ph-eye instances with different label sets).

```python
"identifiers": {
    "phEye": [
        {
            "endpoint": "http://localhost:8080",
            "bearerToken": "my-token",
            "labels": ["PERSON"],
            "thresholds": {"PERSON": 0.85},
            "phEyeFilterStrategies": [{"strategy": "REDACT"}]
        }
    ]
}
```

### Local Inference (GLiNER)

To use local inference, install the `gliner` extra:

```bash
pip install "phileas-redact[gliner]"
```

Then set `modelPath` to a local GLiNER model **directory**: a folder containing the exported ONNX model (`model.onnx`), its tokenizer, and the GLiNER config (the layout produced for the `pheye-local-model` example). When `modelPath` is set, detection runs on-device and no remote endpoint is called. `labels` is the GLiNER detection prompt, and `threshold` (default `0.5`) is the minimum span confidence. This matches what the PhiSQL `DETECT PHEYE ... MODEL '<path>'` clause compiles to.

```python
"identifiers": {
    "phEye": [
        {
            "modelPath": "/path/to/ph-eye-model",
            "labels": ["PERSON", "ORGANIZATION"],
            "threshold": 0.5,
            "phEyeFilterStrategies": [{"strategy": "REDACT"}]
        }
    ]
}
```

See [Policies – ph-eye integration](policies.md#ph-eye-integration) for all configuration options.

---

## dictionaries

The `dictionaries` filter lets you supply a list of terms that should be detected and replaced in text. Matching is case-insensitive and is constrained to whole-word boundaries so that a term like `John` does not match inside `Johnson`.

Internally the filter uses a **Bloom filter** for fast O(1) rejection of tokens that are definitely not in the dictionary, followed by an exact-set lookup to eliminate any Bloom false-positives. This makes the filter efficient even for large term lists.

Multiple independent dictionaries can be listed in an array. Each entry may have its own term list, strategy, and ignored terms.

```python
"identifiers": {
    "dictionaries": [
        {
            "enabled": true,
            "terms": ["John", "Jane Smith", "classified"],
            "customFilterStrategies": [{"strategy": "REDACT"}],
            "ignored": []
        }
    ]
}
```

| Option | Type | Default | Description |
|---|---|---|---|
| `enabled` | bool | `true` | Whether this dictionary is active |
| `terms` | array of strings | `[]` | The list of terms to detect |
| `customFilterStrategies` | array | `[{"strategy": "REDACT"}]` | Replacement strategies (same as other filters) |
| `ignored` | array of strings | `[]` | Terms to skip even if found in the `terms` list |

### Multiple dictionaries

You can define several dictionaries in the same policy — for example, one for person names and another for sensitive keywords:

```python
"identifiers": {
    "dictionaries": [
        {
            "terms": ["Alice", "Bob", "Charlie"],
            "customFilterStrategies": [{"strategy": "STATIC_REPLACE", "staticReplacement": "[PERSON]"}]
        },
        {
            "terms": ["secret", "classified", "top-secret"],
            "customFilterStrategies": [{"strategy": "REDACT"}]
        }
    ]
}
```

## identifiers (custom)

The custom `identifiers` filter detects sensitive values with a user-supplied regular expression. Like dictionaries, it is a list, so a policy may define several custom identifiers.

```python
"identifiers": {
    "identifiers": [
        {
            "classification": "account-number",
            "pattern": "\\bACC-\\d{8}\\b",
            "caseSensitive": false,
            "identifierFilterStrategies": [{"strategy": "REDACT"}]
        }
    ]
}
```

| Option | Type | Default | Description |
|---|---|---|---|
| `classification` | string | `pattern` | Label applied to matches (used as the filter type) |
| `pattern` | string | none | The regular expression to match. Backslashes must be escaped for valid JSON |
| `caseSensitive` | bool | `true` | Whether matching is case-sensitive |
| `groupNumber` | int | `0` | The capture group to extract as the matched value (`0` is the whole match) |
| `validator` | string or object | none | An optional named, post-match validator (see below) |

### Validators

A regular expression matches a *format*, not a valid value. The optional `validator` runs a named, built-in check on each match and keeps the match only if the check passes, so a generic identifier can reject format-valid but checksum-invalid values without embedding executable code in the policy.

The validator may be written as a string, or as an object when it takes parameters:

```python
"validator": "luhn"
```

```python
"validator": {"name": "mod11", "params": {"variant": "cpf"}}
```

An unknown or not-yet-implemented validator name is a policy error and the filter raises rather than silently skipping the check. The validators match the Phileas (Java) implementation for the same input.

| Validator | Parameters | Description |
|---|---|---|
| `luhn` | none | Standard mod-10 Luhn checksum over the digits of the match (separators ignored). |
| `mod11` | `variant`: `cpf` or `cnpj` | Weighted-sum mod-11 check digits for the Brazilian CPF and CNPJ. |
| `mod97` | `variant`: `nir` or `iban`; `substitutions` (nir) | Control from a value mod 97: the French INSEE/NIR (with Corsica substitutions) or an IBAN (MOD-97-10). |
| `mod23-letter` | `substitutions` | Control letter from a 23-entry table, for the Spanish DNI and NIE (leading X/Y/Z substitution). |
| `es-cif` | none | Spanish CIF control character (digit or letter). |
| `de-steuerid` | none | German tax ID (Steuer-ID): digit-repetition rule plus ISO/IEC 7064 MOD 11,10 check digit. |
| `de-personalausweis` | none | German ID card number: ICAO 9303 7-3-1 check digit. |
| `bic-structural` | none | SWIFT/BIC structure (ISO 9362) with a valid ISO 3166 country segment. |
