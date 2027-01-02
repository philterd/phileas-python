# Copyright 2026 Philterd, LLC
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""The financial account filter finds what Phileas (Java) finds (issue #95). The account
numbers are invented."""

import time

import pytest

from phileas import FilterService, Policy
from phileas.filters.cue_words import Cue, CueWords, TokenizedText
from phileas.filters.financial_account_filter import FinancialAccountFilter
from phileas.models.span import Span
from phileas.services.anonymization import get_anonymization_service

ALONE = {"financialAccount": {}}
WITH_ROUTING = {"financialAccount": {}, "bankRoutingNumber": {}}
WITH_OTHERS = {
    key: {}
    for key in (
        "financialAccount", "creditCard", "ibanCode", "ssn", "ein", "phoneNumber", "date",
        "zipCode", "driversLicense", "passportNumber", "trackingNumber",
    )
}


def _filter(identifiers, text, context="context", **policy):
    document = {"name": "p", "identifiers": identifiers, **policy}
    return FilterService().filter(Policy.from_dict(document), context, "doc", text)


def _found(identifiers, text):
    return [(span.filter_type, span.text) for span in _filter(identifiers, text).spans]


def _accounts(*values):
    return [("financial-account", value) for value in values]


def _strategy(name, **options):
    return {"financialAccount": {"financialAccountFilterStrategies": [{"strategy": name, **options}]}}


@pytest.mark.parametrize("text, expected", [
    ("account 8841-22107", "8841-22107"),
    ("Account No. 12345678", "12345678"),
    ("Account number: 5555666677", "5555666677"),
    ("ACCOUNT 884122107", "884122107"),
    ("(Account) 884122107", "884122107"),
    ("Acct. #884122107", "884122107"),
    ("Acct#884122107", "884122107"),
    ("Acct-884122107", "884122107"),
    ("a/c 884122107", "884122107"),
    ("Loan No. 8841 22107", "8841 22107"),
    ("Loan No 8841 22107", "8841 22107"),
    ("Loan Number 8841 22107", "8841 22107"),
    ("Loan #884122107", "884122107"),
    ("Account 123456", "123456"),
    ("Account 12345678901234567", "12345678901234567"),
    ("Account\n\n884122107", "884122107"),
])
def test_a_number_after_a_cue_word_is_found(text, expected):
    assert _found(ALONE, text) == _accounts(expected)


@pytest.mark.parametrize("text", [
    "Reference 884122107",
    "884122107 is the account",
    "Accounting 884122107",
    "Loan 884122107",
    "Account 12345",
    "Account 123456789012345678",
    "Account AB884122107",
    "Account 884122107AB",
    "Account 884122107_1",
    "Account AB-884122107",
    "Account one two three four five 884122107",
    "Account balance $1234567",
    "Account balance 1,234,567.89",
    "Account opened 01/02/2024 at 10:30",
])
def test_other_numbers_are_not_found(text):
    assert _found(ALONE, text) == []


@pytest.mark.parametrize("text, expected", [
    ("account 884122107 5551234567", ["884122107", "5551234567"]),
    ("account 8841-22107 5551234567", ["8841-22107", "5551234567"]),
    ("account 884122107 5551234567 8841-2210-7712", ["884122107", "5551234567 8841", "2210-7712"]),
    ("account 884122107 555-123-4567", ["884122107 555-123-4567"]),
    ("account 12345 1234567890123", ["12345 1234567890123"]),
    ("account 884122107 123456789012345678 5551234567", ["884122107", "5551234567"]),
    # Too few digits, and the number before them is not next to them.
    ("account 884122107 123456789012345678 1234", ["884122107"]),
    ("account 884122107 12/27", ["884122107"]),
    ("account 884122107 10:30", ["884122107"]),
    ("account 884122107 1,200.00", ["884122107"]),
    ("account 01/02/2024 884122107", ["884122107"]),
    ("account $500 884122107", ["884122107"]),
    ("account 884122107 12B", ["884122107"]),
    ("account 884122107, 8841-22107", ["884122107", "8841-22107"]),
])
def test_a_run_of_digits_is_divided_into_numbers(text, expected):
    assert _found(ALONE, text) == _accounts(*expected)


def test_each_number_in_a_run_needs_the_cue_word_in_the_window():
    policy = {"financialAccount": {"windowSize": 2}}
    assert _found(policy, "account 884122107 5551234567 8841221077") == _accounts("884122107", "5551234567")


@pytest.mark.parametrize("text, expected", [
    ("Account 111000025", [("bank-routing-number", "111000025")]),
    ("Account 111000025 8841221", [("bank-routing-number", "111000025"), *_accounts("8841221")]),
    ("Account 111000025 884122107", [("bank-routing-number", "111000025"), *_accounts("884122107")]),
    ("Account 884122107 111000025", [*_accounts("884122107"), ("bank-routing-number", "111000025")]),
    ("Account 111000025-8841221", [("bank-routing-number", "111000025"), *_accounts("8841221")]),
    ("account 111000025-01", _accounts("111000025-01")),
    ("Account 884122107", _accounts("884122107")),
])
def test_a_routing_number_is_set_apart_from_an_account_number(text, expected):
    assert _found(WITH_ROUTING, text) == expected


@pytest.mark.parametrize("routing", [{}, {"bankRoutingNumber": {"enabled": False}}])
def test_without_the_routing_number_filter_the_digits_are_one_account_number(routing):
    assert _found({**ALONE, **routing}, "Account 111000025 8841221") == _accounts("111000025 8841221")


def test_a_routing_number_its_filter_ignores_is_an_account_number():
    policy = {**ALONE, "bankRoutingNumber": {"ignored": ["111000025"]}}
    assert _found(policy, "Account 111000025 8841221") == _accounts("111000025", "8841221")


@pytest.mark.parametrize("text, expected", [
    ("Account 4111111111111111", [("credit-card", "4111111111111111")]),
    ("Account 4111 1111 1111 1111", [("credit-card", "4111 1111 1111 1111")]),
    ("Account 4111 1111 1111 1111 884122107", [("credit-card", "4111 1111 1111 1111"), *_accounts("884122107")]),
    ("Account 4111 1111 1111 1111 123", _accounts("4111 1111 1111 1111 123")),
    ("Account DE89370400440532013000", [("iban-code", "DE89370400440532013000")]),
    ("Account DE89 3704 0044 0532 0130 00", [("iban-code", "DE89 3704 0044 0532 0130 00")]),
    ("Account holder SSN 123-45-6789", [("ssn", "123-45-6789")]),
    ("Account holder EIN 82-1234567", [("ein", "82-1234567")]),
    ("Account holder phone 555-867-5309", [("phone-number", "555-867-5309")]),
    ("Account opened 2026-06-09", [("date", "2026-06-09")]),
    ("Account ZIP 02116-1234", [("zip-code", "02116-1234")]),
    # A plain run of digits, or one in other groups than another type's, is an account number.
    ("ACCOUNT 884122107", _accounts("884122107")),
    ("ACCOUNT 123456789", _accounts("123456789")),
    ("Account number: 5555666677", _accounts("5555666677")),
    ("Account number: 8032 0559 10", _accounts("8032 0559 10")),
    ("Account number: 45576-15538", _accounts("45576-15538")),
    ("Account number: 651 947 220 5", _accounts("651 947 220 5")),
    ("Account number: 59148-508", _accounts("59148-508")),
    # Other filters do not change without a cue word.
    ("Reference 123456789", [("ssn", "123456789")]),
])
def test_overlaps_with_other_filters(text, expected):
    assert _found(WITH_OTHERS, text) == expected


def test_a_value_the_policy_ignores_does_not_take_priority():
    result = _filter(WITH_ROUTING, "Account 111000025", ignored=["111000025"])
    assert result.filtered_text == "Account 111000025"
    result = _filter(
        {**ALONE, "ssn": {"ssnFilterStrategies": [{"strategy": "REDACT", "condition": "confidence > 0.95"}]}},
        "Account 123-45-6789",
    )
    assert result.filtered_text == "Account {{{REDACTED-financial-account}}}"


@pytest.mark.parametrize("strategy, options, expected", [
    ("REDACT", {}, "Account {{{REDACTED-financial-account}}}"),
    ("MASK", {}, "Account **********"),
    ("STATIC_REPLACE", {"staticReplacement": "X"}, "Account X"),
    ("TRUNCATE", {}, "Account 8841******"),
])
def test_base_strategies(strategy, options, expected):
    assert _filter(_strategy(strategy, **options), "Account 8841-22107").filtered_text == expected


@pytest.mark.parametrize(
    "strategy", ["LAST_4", "RANDOM_REPLACE", "HASH_SHA256_REPLACE", "CRYPTO_REPLACE", "FPE_ENCRYPT_REPLACE"]
)
def test_other_base_strategies_replace_the_number(strategy):
    if strategy in ("CRYPTO_REPLACE", "FPE_ENCRYPT_REPLACE"):
        pytest.importorskip("cryptography")
    keys = {"crypto": {"key": "0" * 31 + "1"}, "fpe": {"key": "0" * 31 + "1", "tweak": "0" * 14}}
    text = _filter(_strategy(strategy), "Account 8841-22107", **keys).filtered_text
    assert text.startswith("Account ") and "8841-22107" not in text
    assert "REDACTED" not in text
    if strategy == "LAST_4":
        assert text.endswith("2107")


def test_a_random_number_keeps_the_format():
    value = get_anonymization_service("financial-account").anonymize("AB8841-22107")
    assert [c.isdigit() for c in value] == [c.isdigit() for c in "AB8841-22107"]
    assert value[6] == "-"


def test_confidence_and_offsets():
    (span,) = _filter(ALONE, "Account 884122107").spans
    assert (span.character_start, span.character_end, span.confidence) == (8, 17, 0.9)


def test_cue_word_options():
    added = {"financialAccount": {"cueWords": ["Escrow"]}}
    assert _found(added, "Escrow 884122107") == _accounts("884122107")
    assert _found(added, "Account 884122107") == _accounts("884122107")
    replaced = {"financialAccount": {"cueWords": ["Escrow"], "defaultCueWords": False}}
    assert _found(replaced, "Escrow 884122107") == _accounts("884122107")
    assert _found(replaced, "Account 884122107") == []


@pytest.mark.parametrize("options", [
    {"defaultCueWords": False},
    {"defaultCueWords": False, "cueWords": []},
    {"defaultCueWords": False, "cueWords": [" "]},
    {"cueWords": "Escrow"},
    {"patterns": [1]},
])
def test_options_that_cannot_work_are_refused(options):
    with pytest.raises(ValueError, match="financialAccount"):
        _filter({"financialAccount": options}, "no numbers here")


def test_a_policys_patterns_replace_the_default_and_are_not_divided():
    policy = {
        "financialAccount": {"patterns": [r"\b[A-Z]{2}[0-9]{8}\b", r"\b[0-9]{9} [0-9]{7}\b"]},
        "bankRoutingNumber": {},
    }
    assert _found(policy, "Account AB12345678") == _accounts("AB12345678")
    assert _found(policy, "Reference AB12345678") == []
    assert _found(policy, "Account 12345678") == []
    assert _found(policy, "Account 111000025 8841221") == _accounts("111000025 8841221")


def test_a_value_in_another_shape_in_a_list_is_dropped_for_a_policys_patterns():
    policy = {"financialAccount": {"patterns": [r"\b[A-Z]{2}[0-9]{6,7}\b", r"\b[A-Z]{2}-[0-9]{4}\b"]}}
    assert _found(policy, "Account MR4471902 and AB-1234") == _accounts("MR4471902")
    assert _found(policy, "Account MR4471902, MR447190") == _accounts("MR4471902", "MR447190")
    assert _found(policy, "Account MR4471902, branch AB-1234") == _accounts("MR4471902", "AB-1234")


@pytest.mark.parametrize("unit", ["1 ", "1-", "1234 ", "111000025 ", "884122107-", "1"])
def test_long_runs_of_digits_are_filtered_in_bounded_time(unit):
    run = unit * (20000 // len(unit))
    started = time.perf_counter()
    found = _found({**WITH_ROUTING, "ibanCode": {}}, "Account " + run)
    assert time.perf_counter() - started < 20
    # One unbroken run is too long to be an account number, and 111000025 is a routing number.
    assert ("financial-account" in {type_ for type_, _ in found}) == (unit not in ("1", "111000025 "))


@pytest.mark.parametrize("options", [{}, {"patterns": [r"[0-9]{6}"]}])
def test_numbers_joined_without_whitespace_are_filtered_in_linear_time(options):
    # No cue word, so the time is that of looking for one before each number.
    text = ",".join(str(100000 + i) for i in range(60000))
    started = time.perf_counter()
    assert FinancialAccountFilter(options).detect(text) == []
    assert time.perf_counter() - started < 10


class TestCueWords:
    def test_the_nearest_is_the_latest_then_the_longest(self):
        cue_words = CueWords(["account", "account number", "number"])
        assert cue_words.nearest(TokenizedText("account account number: 884122107"), 24, 5) == Cue(8, 23)

    def test_the_window_counts_tokens(self):
        cue_words = CueWords(["account"])
        assert cue_words.nearest(TokenizedText("account one 1"), 12, 2) == Cue(0, 7)
        assert cue_words.nearest(TokenizedText("account one 1"), 12, 1) is None

    def test_a_long_token_before_the_value_is_read_whole(self):
        text = "account " + "x" * 5000 + " 1"
        assert CueWords(["account"]).nearest(TokenizedText(text), len(text) - 1, 2) == Cue(0, 7)
        text = "x" * 5000 + "account 1"
        assert CueWords(["account"]).nearest(TokenizedText(text), len(text) - 1, 2) is None


class TestYielding:
    @staticmethod
    def _span(start, end, type_, **options):
        return Span(start, end, type_, "c", 0.9, "x" * (end - start), "", **options)

    def test_a_span_yields_only_to_one_that_covers_it(self):
        account = self._span(0, 10, "a", yields_to=frozenset({"b"}))
        inside, whole = self._span(0, 9, "b"), self._span(0, 10, "b")
        assert Span.resolve_overlapping_spans([[account], [inside]], "x" * 10) == [account]
        assert Span.resolve_overlapping_spans([[account], [whole]], "x" * 10) == [whole]

    def test_a_span_that_yields_outranks_nothing(self):
        account = self._span(0, 10, "a", yields_to=frozenset({"b"}), outranks=frozenset({"c"}))
        whole, other = self._span(0, 10, "b"), self._span(0, 10, "c")
        whole.confidence = 0.5
        assert Span.resolve_overlapping_spans([[account], [whole], [other]], "x" * 10) == [other]
