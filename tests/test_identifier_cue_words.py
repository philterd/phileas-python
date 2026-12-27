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

"""Tests for ``cueWords`` on custom identifiers (issue #221).

A custom identifier with ``cueWords`` finds only the values after one of
them, as in Phileas (Java) (philterd/phileas#695). The matching itself is
shared with the cue word filters, so it is tested on its own too.
"""

import pytest

from phileas import FilterService, Policy
from phileas.filters.cue_words import CueWords
from phileas.filters.pattern_filter import PatternFilter
from phileas.models.cue import Cue
from phileas.models.span import Span

SIX_DIGITS = r"\b[0-9]{6}\b"


def _identifier(classification, cue_words=None, window_size=None, pattern=SIX_DIGITS, **extra):
    node = {
        "classification": classification,
        "pattern": pattern,
        "identifierFilterStrategies": [
            {"strategy": "STATIC_REPLACE", "staticReplacement": f"<{classification}>"}
        ],
    }
    if cue_words is not None:
        node["cueWords"] = cue_words
    if window_size is not None:
        node["windowSize"] = window_size
    node.update(extra)
    return node


def _result(identifiers, text):
    policy = Policy.from_dict({"identifiers": {"identifiers": identifiers}})
    return FilterService().filter(policy, "context", "document", text)


def _filter(identifiers, text):
    return _result(identifiers, text).filtered_text


class TestOnlyAValueAfterACueWordIsFound:
    def test_only_the_value_after_the_cue_word(self):
        policy = [_identifier("control", ["Control number"])]
        assert (
            _filter(policy, "order 654321, control number: 123456")
            == "order 654321, control number: <control>"
        )

    def test_a_cue_word_after_the_value_does_not_count(self):
        policy = [_identifier("control", ["Control number"])]
        assert _filter(policy, "123456 is the control number") == "123456 is the control number"

    def test_whole_words_only(self):
        policy = [_identifier("control", ["Control number"])]
        assert _filter(policy, "control numbers 123456") == "control numbers 123456"
        assert _filter(policy, "uncontrolled number 123456") == "uncontrolled number 123456"

    def test_any_case(self):
        policy = [_identifier("control", ["Control Number"])]
        assert _filter(policy, "CONTROL NUMBER 123456") == "CONTROL NUMBER <control>"
        assert _filter(policy, "cOnTrOl nUmBeR 123456") == "cOnTrOl nUmBeR <control>"

    def test_the_cue_word_is_not_redacted(self):
        result = _result([_identifier("control", ["Control number"])], "Control number: 123456")
        assert result.filtered_text == "Control number: <control>"
        assert [(s.character_start, s.character_end, s.text) for s in result.spans] == [
            (16, 22, "123456")
        ]

    def test_without_cue_words_every_match_is_found(self):
        assert (
            _filter([_identifier("control")], "order 654321, control number: 123456")
            == "order <control>, control number: <control>"
        )

    def test_null_cue_words_is_no_cue_words(self):
        node = _identifier("control")
        node["cueWords"] = None
        assert _filter([node], "order 654321") == "order <control>"

    def test_punctuation_may_follow_the_cue_word(self):
        policy = [_identifier("control", ["Control"])]
        assert _filter(policy, "Control: 123456") == "Control: <control>"
        assert _filter(policy, "Control# 123456") == "Control# <control>"
        assert _filter(policy, "(Control) 123456") == "(Control) <control>"

    def test_a_hash_starts_a_new_token(self):
        # "Member#:" is the tokens "Member" and "#:", matching "member #".
        policy = [_identifier("member", ["member #"])]
        assert _filter(policy, "Member#: 123456") == "Member#: <member>"
        assert _filter(policy, "Member #123456") == "Member #<member>"

    def test_trailing_punctuation_on_the_cue_word_is_optional(self):
        policy = [_identifier("serial", ["serial no."])]
        assert _filter(policy, "Serial No: 123456") == "Serial No: <serial>"
        assert _filter(policy, "Serial No 123456") == "Serial No <serial>"

    def test_a_cue_word_of_punctuation_counts(self):
        assert _filter([_identifier("control", ["#"])], "654321 # 123456") == "654321 # <control>"

    def test_a_value_in_a_list_is_found_whatever_its_format(self):
        policy = [_identifier("amount", ["wages"], pattern=r"\b[0-9][0-9,]*\.[0-9]{2}\b")]
        assert (
            _filter(policy, "Wages 950.00 1,250.00 and 1,024,000.00")
            == "Wages <amount> <amount> and <amount>"
        )


class TestWindowSize:
    def test_the_window_counts_tokens_and_punctuation(self):
        # Two words of the cue word, two others, and a dot are five tokens.
        text = "Control number is here . 123456"
        assert (
            _filter([_identifier("control", ["Control number"], 5)], text)
            == "Control number is here . <control>"
        )
        assert _filter([_identifier("control", ["Control number"], 4)], text) == text

    def test_the_default_window_is_five_tokens(self):
        policy = [_identifier("control", ["Control"])]
        assert _filter(policy, "Control a b c d 123456") == "Control a b c d <control>"
        assert _filter(policy, "Control a b c d e 123456") == "Control a b c d e 123456"

    def test_a_larger_window(self):
        policy = [_identifier("control", ["Control number"], 25)]
        text = "Control number " + "word " * 20 + "123456"
        assert _filter(policy, text) == "Control number " + "word " * 20 + "<control>"

    def test_the_cue_words_own_tokens_count_in_the_window(self):
        text = "one two three four five six 123456"
        cue = ["one two three four five six"]
        assert _filter([_identifier("control", cue, 5)], text) == text
        assert (
            _filter([_identifier("control", cue, 6)], text)
            == "one two three four five six <control>"
        )

    def test_zero_is_the_default_window(self):
        policy = [_identifier("control", ["Control"], 0)]
        assert _filter(policy, "Control a b c d 123456") == "Control a b c d <control>"

    def test_the_window_ends_at_the_group(self):
        # The match starts before the cue word, and the group after it.
        policy = [
            _identifier(
                "control",
                ["Control number"],
                5,
                pattern=r"Box d Control number ([0-9]{6})",
                groupNumber=1,
            )
        ]
        assert _filter(policy, "Box d Control number 123456") == "Box d Control number <control>"

    def test_the_window_is_counted_before_the_group_not_the_match(self):
        # Before the group are the two cue words; before the match, none.
        text = "Control number 123456"
        pattern = r"Control number ([0-9]{6})"
        assert (
            _filter([_identifier("control", ["Control number"], 2, pattern, groupNumber=1)], text)
            == "Control number <control>"
        )
        assert (
            _filter([_identifier("control", ["Control number"], 1, pattern, groupNumber=1)], text)
            == text
        )


class TestNearerCueWordWins:
    def test_the_identifier_with_the_nearer_cue_word_is_kept(self):
        control = _identifier("control", ["Control"])
        order = _identifier("order", ["Order"])
        for policy in ([control, order], [order, control]):
            assert _filter(policy, "Control or Order 123456") == "Control or Order <order>"
            assert _filter(policy, "Order or Control 123456") == "Order or Control <control>"

    def test_identifiers_with_one_classification_are_still_compared(self):
        # The longer value has the farther cue word, and would be kept if the
        # two were taken for one filter.
        longer = _identifier("number", ["Control"], pattern=r"[0-9]{6}-[0-9]{2}")
        shorter = _identifier("number", ["Order"])
        assert (
            _filter([longer, shorter], "Control or Order 123456-78")
            == "Control or Order <number>-78"
        )

    def test_the_span_keeps_its_type_and_classification(self):
        result = _result([_identifier("control", ["Control"])], "Control 123456")
        assert len(result.spans) == 1
        span = result.spans[0]
        assert span.filter_type == "control"
        assert span.classification == "control"
        assert span.text == "123456"
        assert span.confidence == 0.9
        assert span.cue == Cue(0, 7)


class TestBlankOrEmptyCueWords:
    @pytest.mark.parametrize(
        "cue_words",
        [[], [""], [" "], ["\t"], ["\u00a0"], ["\u0085"], ["Control", " "], [None]],
    )
    def test_an_empty_list_or_a_blank_cue_word_is_refused(self, cue_words):
        # Refused before any text is filtered, so even with no text.
        with pytest.raises(ValueError, match="control"):
            _filter([_identifier("control", cue_words)], "")

    def test_the_filter_itself_refuses_them(self):
        with pytest.raises(ValueError, match="empty list of cueWords"):
            PatternFilter({"classification": "control", "pattern": SIX_DIGITS, "cueWords": []})
        with pytest.raises(ValueError, match="blank cue word"):
            PatternFilter({"classification": "control", "pattern": SIX_DIGITS, "cueWords": [" "]})

    def test_cue_words_that_are_not_a_list_are_refused(self):
        with pytest.raises(ValueError, match="control"):
            PatternFilter(
                {"classification": "control", "pattern": SIX_DIGITS, "cueWords": "Control"}
            )


class TestCueWordsMatching:
    """The shared matching, as in Phileas (Java)'s CueWordsTest."""

    cue_words = CueWords(["member ID", "ID", "serial number"], None, use_defaults=True)

    def _nearest(self, text, value):
        cue = self.cue_words.nearest(text, text.index(value), 5)
        return None if cue is None else text[cue.start : cue.end]

    def test_the_nearest_cue_word_is_found(self):
        assert self._nearest("Serial Number 1234 ID: 5678", "5678") == "ID:"
        assert self._nearest("Serial Number 1234", "1234") == "Serial Number"

    def test_of_cue_words_ending_together_the_longer_is_nearer(self):
        assert self._nearest("Member ID: 5678", "5678") == "Member ID:"
        assert Cue(0, 10).is_nearer_than(Cue(7, 10))
        assert not Cue(7, 10).is_nearer_than(Cue(0, 10))

    def test_a_cue_word_ending_later_is_nearer(self):
        assert Cue(20, 23).is_nearer_than(Cue(0, 13))
        assert not Cue(0, 13).is_nearer_than(Cue(20, 23))
        assert not Cue(0, 13).is_nearer_than(Cue(0, 13))

    def test_offsets_hold_when_lower_casing_changes_the_texts_length(self):
        # "İ" lower-cases to two characters.
        assert self._nearest("İİİ ID: 5678", "5678") == "ID:"

    def test_no_cue_word_is_none(self):
        assert self._nearest("Account 5678", "5678") is None
        assert (
            self._nearest("one two three four five six ID seven eight nine ten eleven 5678", "5678")
            is None
        )

    def test_defaults_and_additional_cue_words(self):
        # The shape the cue word filters use: defaults, the policy's added to
        # them, or the policy's alone.
        added = CueWords(["ID"], ["Plan"], use_defaults=True)
        assert added.precede("Plan 5678", 5, 5)
        assert added.precede("ID 5678", 3, 5)
        replaced = CueWords(["ID"], ["Plan"], use_defaults=False)
        assert replaced.precede("Plan 5678", 5, 5)
        assert not replaced.precede("ID 5678", 3, 5)


def _span(start, end, filter_type, cue=None, cue_source=None, ignored=False):
    return Span(
        character_start=start,
        character_end=end,
        filter_type=filter_type,
        context="context",
        confidence=0.9,
        text="x" * (end - start),
        replacement="<redacted>",
        ignored=ignored,
        cue=cue,
        cue_source=cue_source,
    )


class TestResolveOverlappingCueSpans:
    text = "Control or Order 123456-78"

    def test_the_farther_cue_span_is_dropped_even_when_longer(self):
        farther = _span(17, 26, "number", Cue(0, 7), cue_source=object())
        nearer = _span(17, 23, "number", Cue(11, 16), cue_source=object())
        assert Span.resolve_overlapping_spans([[farther], [nearer]], self.text) == [nearer]

    def test_spans_of_one_source_are_not_compared_by_cue(self):
        source = object()
        farther = _span(17, 26, "number", Cue(0, 7), cue_source=source)
        nearer = _span(17, 23, "number", Cue(11, 16), cue_source=source)
        assert Span.resolve_overlapping_spans([[farther, nearer]], self.text) == [farther]

    def test_an_ignored_nearer_cue_span_does_not_hide_the_farther(self):
        farther = _span(17, 26, "number", Cue(0, 7), cue_source=object())
        nearer = _span(17, 23, "number", Cue(11, 16), cue_source=object(), ignored=True)
        assert Span.resolve_overlapping_spans([[farther], [nearer]], self.text) == [farther]

    def test_a_span_without_a_cue_is_resolved_as_before(self):
        plain = _span(17, 26, "number")
        nearer = _span(17, 23, "number", Cue(11, 16), cue_source=object())
        assert Span.resolve_overlapping_spans([[plain], [nearer]], self.text) == [plain]


class TestCueWordsWithOtherOptions:
    def test_with_a_validator_both_must_pass(self):
        policy = [
            _identifier(
                "control",
                ["Control"],
                pattern=r"\b[0-9]{11}\b",
                validator="luhn",
            )
        ]
        # 79927398713 passes the Luhn check; 79927398710 does not. The last
        # value passes but is outside the window.
        assert (
            _filter(policy, "Control 79927398713 and 79927398710, order a b c 79927398713")
            == "Control <control> and 79927398710, order a b c 79927398713"
        )

    def test_cue_words_match_in_any_case_whatever_case_sensitive_says(self):
        policy = [
            _identifier("control", ["Control"], pattern=r"ABC-[0-9]{6}", caseSensitive=True)
        ]
        assert _filter(policy, "control ABC-123456") == "control <control>"
        assert _filter(policy, "control abc-123456") == "control abc-123456"

    def test_long_repetitive_text(self):
        policy = [_identifier("control", ["Control"])]
        text = "123456 " * 2000
        assert _filter(policy, text) == text
        assert _filter(policy, "word " * 2000 + "Control 123456") == (
            "word " * 2000 + "Control <control>"
        )
