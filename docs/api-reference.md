# API Reference

## FilterService

`phileas.services.filter_service.FilterService`

The main entry point for filtering text. `FilterService` is stateless; a single instance can be reused across multiple calls.

```python
from phileas.services.filter_service import FilterService
from phileas.policy.policy import Policy

# Create with default in-memory context service
service = FilterService()

# Or provide a custom context service
from phileas.services.context import InMemoryContextService
ctx_svc = InMemoryContextService()
service = FilterService(context_service=ctx_svc)
```

### Constructor

```python
FilterService(context_service=None)
```

**Parameters**

| Parameter | Type | Default | Description |
|---|---|---|
| `context_service` | `AbstractContextService` or `None` | `None` | Context service implementation for managing referential integrity. If `None`, an `InMemoryContextService` is created automatically. |

### `filter(policy, context, document_id, text)`

Apply the policy to the given text and return a `FilterResult`.

```python
from phileas.services.filter_service import FilterService
from phileas.policy.policy import Policy

policy = Policy.from_dict({
    "name": "example",
    "identifiers": {
        "emailAddress": {
            "emailAddressFilterStrategies": [{"strategy": "REDACT"}]
        }
    }
})

service = FilterService()
result = service.filter(
    policy=policy,
    context="my-app",
    document_id="doc-001",
    text="Contact john@example.com.",
)

print(result.filtered_text)
# Contact {{{REDACTED-email-address}}}.
```

**Parameters**

| Parameter | Type | Description |
|---|---|---|
| `policy` | `Policy` | The policy to apply |
| `context` | `str` | An arbitrary string identifying the caller or application (e.g. user name, service name). Stored in each returned `Span`. |
| `document_id` | `str` | A unique identifier for the document being filtered. Stored in the returned `FilterResult`. |
| `text` | `str` | The text to filter |

**Returns** — `FilterResult`

---

## Policy

`phileas.policy.policy.Policy`

Represents a de-identification policy.

```python
from phileas.policy.policy import Policy
```

### Constructors

#### `Policy.from_dict(data)`

Create a `Policy` from a Python dictionary.

```python
policy = Policy.from_dict({
    "name": "my-policy",
    "identifiers": {
        "emailAddress": {
            "emailAddressFilterStrategies": [{"strategy": "REDACT"}]
        }
    }
})
```

#### `Policy.from_json(json_str)`

Create a `Policy` from a JSON string.

```python
policy = Policy.from_json('{"name": "p", "identifiers": {...}}')
```

#### `Policy.from_yaml(yaml_str)`

Create a `Policy` from a YAML string.

```python
policy = Policy.from_yaml("name: p\nidentifiers:\n  ...")
```

### Methods

#### `to_dict()`

Serialise the policy to a Python dict.

#### `to_json()`

Serialise the policy to a JSON string (pretty-printed).

#### `to_yaml()`

Serialise the policy to a YAML string.

### Attributes

| Attribute | Type | Description |
|---|---|---|
| `name` | `str` | Policy name |
| `identifiers` | `dict` | Raw Phileas-JSON `identifiers` object — a plain `dict` mapping each entity field name to its filter node |
| `ignored` | `list[str]` | Global ignore list — a flat list of strings, parsed from the PhiSQL `ignored` shape (a list of `{"terms": [...]}` objects) |
| `ignored_patterns` | `list[str]` | Global ignore patterns — a flat list of regex strings, parsed from the PhiSQL `ignoredPatterns` shape (a list of `{"pattern": "..."}` objects) |
| `crypto` | `dict` or `None` | Raw `crypto` object, with the key for `CRYPTO_REPLACE`. An `env:NAME` value is kept as written. See [Encryption](policies.md#encryption) |
| `fpe` | `dict` or `None` | Raw `fpe` object, with the key and tweak for `FPE_ENCRYPT_REPLACE` |
| `review_sampling_rate` | `float` | Read-only. `config.review.samplingRate`, or `0.0` when absent. A value that is not a number from `0.0` to `1.0` raises `ValueError` when the policy is constructed or loaded. See [Review sampling](policies.md#review-sampling) |

`Policy.identifiers` is a plain `dict` holding the raw Phileas-JSON `identifiers` object (entity field name → filter node); there is no `Identifiers` class.

---

## FilterResult

`phileas.models.filter_result.FilterResult`

Returned by `FilterService.filter()`. Contains the filtered text and metadata for every match.

```python
from phileas.models.filter_result import FilterResult
```

### Attributes

| Attribute | Type | Description |
|---|---|---|
| `filtered_text` | `str` | The input text with sensitive values replaced |
| `spans` | `list[Span]` | One `Span` per detected piece of sensitive information |
| `context` | `str` | The `context` value passed to `filter()` |
| `document_id` | `str` | The `document_id` value passed to `filter()` |
| `review_sampled` | `bool` | Whether the request was selected for human spot review by the policy's `config.review.samplingRate`. Always `False` when the rate is `0.0` (the default) and always `True` when it is `1.0`. Selection does not change `filtered_text` or `spans`. See [Review sampling](policies.md#review-sampling) |

---

## Span

`phileas.models.span.Span`

Describes a single detected piece of sensitive information.

```python
from phileas.models.span import Span
```

### Attributes

| Attribute | Type | Description |
|---|---|---|
| `character_start` | `int` | Start index (inclusive) of the match in the original text |
| `character_end` | `int` | End index (exclusive) of the match in the original text |
| `filter_type` | `str` | The type of PII detected (e.g. `"email-address"`, `"ssn"`) |
| `text` | `str` | The original matched text |
| `replacement` | `str` | The replacement value applied to the text |
| `confidence` | `float` | Confidence score in the range 0.0–1.0 |
| `ignored` | `bool` | `True` if the span was matched but not replaced (because it appeared in an ignore list or matched an ignored pattern) |
| `context` | `str` | The `context` value from the `filter()` call |
| `applied` | `bool` | `True` when a strategy produced this span's replacement. Defaults to `True` |
| `salt` | `str` | Salt used by a strategy that needs one. Empty by default |
| `classification` | `str` | The label of the pattern that matched, or of the filter, used for `%l` in a redaction format. Empty when there is none |

### Methods

#### `overlaps(other)`

Return `True` if this span overlaps with `other`.

#### `Span.drop_overlapping_spans(spans)` *(static)*

Given a list of spans, remove overlapping ones, as Phileas (Java) does: the longest span is kept, then the one with the highest confidence, then the one that starts first. Returns a new list sorted by `character_start`.

#### `Span.resolve_overlapping_spans(spans_by_filter, text, kinds=None)` *(static)*

Given one list of spans for each filter and the text their offsets refer to, remove overlapping spans as `drop_overlapping_spans` does, with two differences, as in Phileas (Java). `FilterService` uses this.

- An ignored span does not hide a span of another filter. It still hides a lower-ranked span of its own filter, and is returned only where it overlaps no span that is replaced.
- Where spans of different filters overlap in part, the earlier one stays whole and the later one is trimmed to the text the earlier does not cover. A trimmed span is a copy whose `trimmed_from` is the original.

`kinds` gives the kind of each filter. Filters of the same kind do not trim each other's spans.

---

## Strategy

`phileas.policy.strategy.Strategy`

Wraps a single strategy JSON object (one entry from a filter's `*FilterStrategies` array), for example:

```python
{"strategy": "MASK", "maskCharacter": "X", "condition": "confidence > 0.9"}
```

### Valid strategies

The valid `strategy` values come from the PhiSQL catalog (the `strategy` value is the catalog's `phileas_enum`):

`REDACT`, `MASK`, `RANDOM_REPLACE`, `STATIC_REPLACE`, `CRYPTO_REPLACE`, `FPE_ENCRYPT_REPLACE`, `HASH_SHA256_REPLACE`, `LAST_4`, `TRUNCATE`, `TRUNCATE_TO_YEAR`, `SHIFT`, `RELATIVE`, `ABBREVIATE`.

`CRYPTO_REPLACE` and `FPE_ENCRYPT_REPLACE` need a key in the policy; see [Encryption](policies.md#encryption). `RELATIVE` expresses a date relative to the current date. A strategy that cannot be applied to a value redacts it rather than leaving it in place.

### Constructor

```python
Strategy(config: dict)
```

Build a `Strategy` from a single strategy JSON object.

### Class methods

#### `Strategy.from_dict(d)`

Create a `Strategy` from a dict such as `{"strategy": "REDACT", "redactionFormat": "..."}`.

#### `Strategy.default()`

Return a default `Strategy` (the `REDACT` strategy).

### Attributes

| Attribute | Type | Description |
|---|---|---|
| `strategy` | `str` | The strategy enum string (e.g. `"REDACT"`, `"MASK"`) |
| `condition` | `str` | The optional condition expression that gates this strategy |

### Methods

#### `evaluate_condition(token, context, confidence) -> bool`

Return `True` if this strategy's `condition` expression is satisfied for the given `token`, `context`, and `confidence` (a strategy with no condition always returns `True`).

#### `get_replacement(filter_type, token, context="", classification="", context_service=None, document=None) -> str`

Return the replacement string for `token` based on the configured strategy. `classification` is the span's label, used for `%l` in a redaction format. `context_service` holds values kept per context: `SHIFT` with `shiftRandom` and the `CONTEXT` scope keeps the context's random date shift there. `document`, a `phileas.actions.DocumentState`, holds values kept for one filter call: `SHIFT` with `shiftRandom` and the `DOCUMENT` scope keeps the call's random date shift there. `FilterService.filter()` makes one for each call. Without the one the scope needs, each date gets its own shift.

---

## AbstractContextService

`phileas.services.context.AbstractContextService`

Abstract base class for context service implementations. Subclass this to provide a custom backend (e.g., Redis, database, etc.).

```python
from phileas.services.context import AbstractContextService
from phileas.services.filter_service import FilterService
from phileas.policy.policy import Policy

class RedisContextService(AbstractContextService):
    """Example custom context service using Redis."""

    def __init__(self, redis_client):
        self.redis = redis_client

    def put(self, context: str, token: str, replacement: str) -> None:
        """Store token -> replacement mapping in Redis."""
        key = f"phileas:{context}:{token}"
        self.redis.set(key, replacement)

    def get(self, context: str, token: str) -> str | None:
        """Retrieve replacement from Redis, or None if not found."""
        key = f"phileas:{context}:{token}"
        value = self.redis.get(key)
        return value.decode('utf-8') if value else None

    def contains(self, context: str, token: str) -> bool:
        """Check if token exists in Redis."""
        key = f"phileas:{context}:{token}"
        return self.redis.exists(key) > 0

# Usage example (requires redis package)
# import redis
# redis_client = redis.Redis(host='localhost', port=6379, db=0)
# ctx_svc = RedisContextService(redis_client)
# service = FilterService(context_service=ctx_svc)
```

### Methods

| Method | Signature | Description |
|---|---|---|
| `put` | `(context, token, replacement) -> None` | Store a replacement value for a token under the given context |
| `get` | `(context, token) -> str \| None` | Return the stored replacement, or `None` if not found |
| `contains` | `(context, token) -> bool` | Return `True` if a replacement exists for the token in the given context |
| `compute_value_if_absent` | `(context, key, supplier) -> str` | Return the context's value for `key`, storing `supplier()` first if it has none. `SHIFT` with `shiftRandom` and the `CONTEXT` scope keeps a context's random date shift this way, under a key containing a NUL character. The default calls `get` and then `put`, so two calls for the same new key at the same time can each store a value; override it to make the check and the store one atomic step |

---

## InMemoryContextService

`phileas.services.context.InMemoryContextService`

Default implementation of `AbstractContextService` backed by a `dict[str, dict[str, str]]`. Suitable for single-process, in-memory use. Its `compute_value_if_absent` is atomic.

```python
from phileas.services.context import InMemoryContextService
from phileas.services.filter_service import FilterService
from phileas.policy.policy import Policy

# Create and pre-populate the context service
ctx_svc = InMemoryContextService()
ctx_svc.put("patient-123", "john@example.com", "EMAIL-001")
ctx_svc.put("patient-123", "555-867-5309", "PHONE-001")

# Use it with FilterService
policy = Policy.from_dict({
    "name": "medical",
    "identifiers": {
        "emailAddress": {
            "emailAddressFilterStrategies": [{"strategy": "REDACT"}]
        },
        "phoneNumber": {
            "phoneNumberFilterStrategies": [{"strategy": "REDACT"}]
        }
    }
})

service = FilterService(context_service=ctx_svc)

# The pre-populated replacements will be used
result1 = service.filter(
    policy, "patient-123", "doc-1",
    "Contact john@example.com or 555-867-5309."
)
print(result1.filtered_text)
# Contact EMAIL-001 or PHONE-001.

# The same replacements persist across documents in the same context
result2 = service.filter(
    policy, "patient-123", "doc-2",
    "Patient called 555-867-5309 from john@example.com."
)
print(result2.filtered_text)
# Patient called PHONE-001 from EMAIL-001.

# Check what's stored
print(ctx_svc.get("patient-123", "john@example.com"))      # EMAIL-001
print(ctx_svc.contains("patient-123", "555-867-5309"))     # True
print(ctx_svc.get("patient-123", "unknown@example.com"))   # None
```

### Methods

| Method | Signature | Description |
|---|---|---|
| `put` | `(context, token, replacement) -> None` | Store a replacement for a token |
| `get` | `(context, token) -> str \| None` | Retrieve a replacement, or `None` if not found |
| `contains` | `(context, token) -> bool` | Check if a replacement exists |

---

## Policy key reference

`Policy.identifiers` is a plain `dict` keyed by the policy key (entity field name). The table below maps every JSON/YAML policy key to the strategies key used in its filter config. Because these field names come from the PhiSQL catalog, a few are non-obvious — note that `zipCode` uses the **singular** `zipCodeFilterStrategy` and `bitcoinAddress` uses `bitcoinFilterStrategies`.

| Policy key | Strategies key |
|---|---|
| `age` | `ageFilterStrategies` |
| `emailAddress` | `emailAddressFilterStrategies` |
| `creditCard` | `creditCardFilterStrategies` |
| `ssn` | `ssnFilterStrategies` |
| `phoneNumber` | `phoneNumberFilterStrategies` |
| `ipAddress` | `ipAddressFilterStrategies` |
| `url` | `urlFilterStrategies` |
| `zipCode` | `zipCodeFilterStrategy` |
| `vin` | `vinFilterStrategies` |
| `bitcoinAddress` | `bitcoinFilterStrategies` |
| `bankRoutingNumber` | `bankRoutingNumberFilterStrategies` |
| `financialAccount` | `financialAccountFilterStrategies` |
| `date` | `dateFilterStrategies` |
| `macAddress` | `macAddressFilterStrategies` |
| `currency` | `currencyFilterStrategies` |
| `streetAddress` | `streetAddressFilterStrategies` |
| `trackingNumber` | `trackingNumberFilterStrategies` |
| `driversLicense` | `driversLicenseFilterStrategies` |
| `ibanCode` | `ibanCodeFilterStrategies` |
| `passportNumber` | `passportNumberFilterStrategies` |
| `phEye` | `phEyeFilterStrategies` |
