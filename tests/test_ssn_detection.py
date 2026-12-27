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

"""Characterization tests for :class:`SSNFilter` detection."""

import time

import pytest

from phileas.filters.ssn_filter import SSNFilter
from phileas.policy.policy import Policy
from phileas.services.filter_service import FilterService


def _texts(spans):
    return [s.text for s in spans]


class TestSSNPositive:
    def test_formatted_ssn_detected(self):
        spans = SSNFilter().detect("SSN 123-45-6789.")
        assert len(spans) == 1
        span = spans[0]
        assert span.text == "123-45-6789"
        assert span.filter_type == "ssn"
        assert span.confidence == 0.9
        assert span.replacement == ""
        assert span.character_start == 4
        assert span.character_end == 15

    def test_unformatted_ssn_detected(self):
        spans = SSNFilter().detect("123456789")
        assert len(spans) == 1
        span = spans[0]
        assert span.text == "123456789"
        assert span.filter_type == "ssn"
        assert span.character_start == 0
        assert span.character_end == 9

    def test_formatted_ssn_offsets_in_sentence(self):
        text = "My number is 123-45-6789 ok"
        spans = SSNFilter().detect(text)
        assert len(spans) == 1
        span = spans[0]
        assert span.character_start == 13
        assert span.character_end == 24
        assert text[span.character_start:span.character_end] == "123-45-6789"

    @pytest.mark.parametrize(
        "value",
        [
            "123-45-6789",
            "567-89-1234",
            "078-05-1121",  # leading-zero area, valid (not the blocked 078-05-1120)
            "219-09-9998",  # one off from the blocked 219-09-9999
        ],
    )
    def test_valid_formatted_values(self, value):
        spans = SSNFilter().detect(value)
        assert _texts(spans) == [value]

    @pytest.mark.parametrize(
        "value",
        [
            "123456789",
            "567891234",
            "078051121",
            "219099998",
        ],
    )
    def test_valid_unformatted_values(self, value):
        spans = SSNFilter().detect(value)
        assert value in _texts(spans)

    def test_filter_type_is_ssn(self):
        spans = SSNFilter().detect("123-45-6789")
        assert all(s.filter_type == "ssn" for s in spans)

    def test_default_config_construction(self):
        # No config supplied -> defaults to {}; still detects.
        f = SSNFilter()
        assert f.config == {}
        assert _texts(f.detect("123-45-6789")) == ["123-45-6789"]


class TestSSNNegativeArea:
    @pytest.mark.parametrize(
        "value",
        [
            "000-12-3456",  # area 000
            "666-12-3456",  # area 666
            "900-12-3456",  # area 9xx
            "999-12-3456",  # area 9xx
            "987-65-4321",  # area 9xx
        ],
    )
    def test_invalid_area_formatted_not_detected(self, value):
        assert SSNFilter().detect(value) == []

    @pytest.mark.parametrize(
        "value",
        [
            "000123456",
            "666123456",
            "900123456",
            "999123456",
            "987654321",
        ],
    )
    def test_invalid_area_unformatted_not_detected(self, value):
        assert SSNFilter().detect(value) == []


class TestSSNNegativeGroupAndSerial:
    def test_group_00_formatted_not_detected(self):
        assert SSNFilter().detect("123-00-6789") == []

    def test_group_00_unformatted_not_detected(self):
        assert SSNFilter().detect("123006789") == []

    def test_serial_0000_formatted_not_detected(self):
        assert SSNFilter().detect("123-45-0000") == []

    def test_serial_0000_unformatted_not_detected(self):
        assert SSNFilter().detect("123450000") == []


class TestSSNKnownInvalid:
    @pytest.mark.parametrize("value", ["219-09-9999", "078-05-1120"])
    def test_known_invalid_formatted_not_detected(self, value):
        assert SSNFilter().detect(value) == []

    @pytest.mark.parametrize("value", ["219099999", "078051120"])
    def test_known_invalid_unformatted_not_detected(self, value):
        assert SSNFilter().detect(value) == []


class TestSSNBoundaries:
    def test_ten_digit_number_not_detected(self):
        # No word boundary around a valid 9-digit run.
        assert SSNFilter().detect("1234567890") == []

    def test_digits_embedded_in_letters_not_detected(self):
        assert SSNFilter().detect("a123456789b") == []

    def test_phone_like_not_detected(self):
        assert SSNFilter().detect("Call 800-555-1234") == []

    def test_empty_text_returns_no_spans(self):
        assert SSNFilter().detect("") == []

    def test_no_ssn_returns_no_spans(self):
        assert SSNFilter().detect("there is nothing here") == []

    def test_only_first_of_two_valid_formatted_detected(self):
        # The second value 987-65-4321 has an invalid 9xx area, so only the
        # first formatted SSN is detected.
        spans = SSNFilter().detect("123-45-6789 and 987-65-4321")
        assert _texts(spans) == ["123-45-6789"]

    def test_two_valid_formatted_both_detected(self):
        spans = SSNFilter().detect("123-45-6789 and 567-89-1234")
        assert sorted(_texts(spans)) == ["123-45-6789", "567-89-1234"]


class TestSSNSpaceSeparated:
    """The printed form, `NNN NN NNNN` (issue #62)."""

    def test_space_separated_detected(self):
        spans = SSNFilter().detect("SSN 123 45 6789.")
        assert len(spans) == 1
        span = spans[0]
        assert span.text == "123 45 6789"
        assert span.filter_type == "ssn"
        assert span.confidence == 0.9
        assert span.character_start == 4
        assert span.character_end == 15

    def test_offsets_match_source_text(self):
        text = "My number is 123 45 6789 ok"
        span = SSNFilter().detect(text)[0]
        assert text[span.character_start:span.character_end] == span.text

    @pytest.mark.parametrize(
        "value", ["123 45 6789", "567 89 1234", "001 01 0001", "899 99 9999"]
    )
    def test_valid_spaced_values(self, value):
        assert _texts(SSNFilter().detect(value)) == [value]

    @pytest.mark.parametrize(
        "value",
        [
            # The area exclusions carry over.
            "000 45 6789", "666 45 6789", "900 45 6789", "999 45 6789",
            # Group 00 and serial 0000.
            "123 00 6789", "123 45 0000",
            # The two advertising numbers.
            "219 09 9999", "078 05 1120",
        ],
    )
    def test_exclusions_apply_to_the_spaced_form(self, value):
        assert SSNFilter().detect(value) == []

    @pytest.mark.parametrize(
        "text",
        [
            "2026 01 15",      # a date, not 3-2-4
            "12 345 6789",
            "123 456 789",
            "1234 56 7890",
            "123 45 67890",
            "123 45 678",
            "x123 45 6789",
            "123 45 6789x",
        ],
    )
    def test_other_digit_groupings_not_detected(self, text):
        assert SSNFilter().detect(text) == []

    def test_mixed_separators_not_detected(self):
        # Only one separator style per number. Java accepts a mix; this does not.
        assert SSNFilter().detect("123-45 6789") == []
        assert SSNFilter().detect("123 45-6789") == []

    def test_redacted_end_to_end(self):
        from phileas.policy.policy import Policy
        from phileas.services.filter_service import FilterService

        policy = Policy.from_dict({"name": "t", "identifiers": {"ssn": {
            "ssnFilterStrategies": [{"strategy": "REDACT"}]}}})
        r = FilterService().filter(policy, "c", "d", "SSN 123 45 6789 here.")
        assert "123 45 6789" not in r.filtered_text
        assert "{{{REDACTED-ssn}}}" in r.filtered_text


class TestEINFormNotClaimed:
    """`NN-NNNNNNN` is an EIN. The SSN filter no longer claims it (issue #84)."""

    @pytest.mark.parametrize("value", ["12-3456789", "98-7654321", "07-1234567"])
    def test_ein_shape_not_detected_as_ssn(self, value):
        assert SSNFilter().detect(f"Tax ID {value} on file") == []

    def test_ssn_forms_keep_the_same_confidence(self):
        for value in ["123-45-6789", "123456789", "123 45 6789"]:
            assert SSNFilter().detect(value)[0].confidence == 0.9

    def test_ssn_only_policy_does_not_redact_ein_shape(self):
        from phileas.policy.policy import Policy
        from phileas.services.filter_service import FilterService

        policy = Policy.from_dict({"name": "t", "identifiers": {"ssn": {
            "ssnFilterStrategies": [{"strategy": "REDACT"}]}}})
        r = FilterService().filter(policy, "c", "d", "Tax ID 12-3456789.")
        assert r.spans == []
        assert r.filtered_text == "Tax ID 12-3456789."

    def test_ein_policy_redacts_the_shape(self):
        from phileas.policy.policy import Policy
        from phileas.services.filter_service import FilterService

        policy = Policy.from_dict({"name": "t", "identifiers": {"ein": {
            "einFilterStrategies": [{"strategy": "REDACT"}]}}})
        r = FilterService().filter(policy, "c", "d", "Tax ID 12-3456789.")
        assert [(s.filter_type, s.text) for s in r.spans] == [("ein", "12-3456789")]
        assert "12-3456789" not in r.filtered_text
        assert "{{{REDACTED-ein}}}" in r.filtered_text


def _found(text):
    """The text and confidence of each span, in order, checking that its offsets give its text."""
    spans = sorted(SSNFilter().detect(text), key=lambda span: span.character_start)
    for span in spans:
        assert span.filter_type == "ssn"
        assert text[span.character_start : span.character_end] == span.text
    return [(span.text, span.confidence) for span in spans]


class TestOneDigitToABox:
    """Issue #139: the SSN fields on Form 1040 extract with a space between every digit."""

    @pytest.mark.parametrize(
        "ssn",
        ["5 1 2 4 8 7 3 2 9", "0 0 1 0 1 0 0 0 1", "6 6 5 9 9 0 0 1 0", "5\t1\t2\t4\t8\t7\t3\t2\t9", "5\u00a01\u00a02\u00a04\u00a08\u00a07\u00a03\u00a02\u00a09"],
    )
    def test_detected(self, ssn):
        assert _found(f"Your social security number {ssn}.") == [(ssn, 0.75)]

    @pytest.mark.parametrize(
        "text",
        [
            "0 0 0 4 5 6 7 8 9",
            "6 6 6 4 5 6 7 8 9",
            "9 1 2 7 0 1 2 3 4",  # an ITIN
            "1 2 3 0 0 6 7 8 9",
            "1 2 3 4 5 0 0 0 0",
            "2 1 9 0 9 9 9 9 9",  # the published sample numbers
            "0 7 8 0 5 1 1 2 0",
            "0 7 8 - 0 5 - 1 1 2 0",
            "5 1 2 4 8 7 3 2",
            "5 1 2 4 8 7 3 2 9 1",
            "1 5 1 2 4 8 7 3 2 9",
            "5 1  2 4 8 7 3 2 9",  # a wider gap inside a group
            "5 1 2 4 8 7 3 2 9x",
            "x5 1 2 4 8 7 3 2 9",
            "15 1 2 4 8 7 3 2 9",
            "5 1 2\n4 8\n7 3 2 9",
            "\uff15 \uff11 \uff12 \uff14 \uff18 \uff17 \uff13 \uff12 \uff19",  # fullwidth digits
            "\u0665 \u0661 \u0662 \u0664 \u0668 \u0667 \u0663 \u0662 \u0669",  # Arabic-Indic digits
        ],
    )
    def test_not_detected(self, text):
        assert _found(f"value {text} here") == []


class TestGroupsOfBoxes:
    """Issue #215: a form can print a wider gap or a dash between the groups of boxes."""

    @pytest.mark.parametrize(
        "gap",
        ["  ", "   ", "-", " - ", "- ", " -", "\u2013"]
        + [f" {hyphen} " for hyphen in "\u00ad\u2010\u2011\u2012\u2013\u2014\u2015\u2212\ufe58\ufe63\uff0d"],
    )
    def test_detected(self, gap):
        ssn = f"5 1 2{gap}4 8{gap}7 3 2 9"
        assert _found(f"Number {ssn} on the form.") == [(ssn, 0.75)]

    @pytest.mark.parametrize(
        "text",
        [
            "5 1 2 \u2013 4 8 7 3 2 9",  # the gaps differ
            "5 1 2 \u2013 4 8 - 7 3 2 9",
            "5 1 2  4 8 - 7 3 2 9",
            "5 1 2    4 8    7 3 2 9",
            "0 0 0 \u2013 4 8 \u2013 7 3 2 9",
            "6 6 6 \u2013 4 8 \u2013 7 3 2 9",
            "9 1 2 \u2013 7 0 \u2013 1 2 3 4",
            "5 1 2 \u2013 0 0 \u2013 7 3 2 9",
            "5 1 2 \u2013 4 8 \u2013 0 0 0 0",
            "5 1 2 \u2013 4 8 \u2013 7 3 2 9 1",
            "1 5 1 2 \u2013 4 8 \u2013 7 3 2 9",
            "5 1 2 \u2013\n4 8 \u2013\n7 3 2 9",
        ],
    )
    def test_not_detected(self, text):
        assert _found(f"Number {text} on the form.") == []


class TestSideBySideBoxes:
    """Issue #214: the dependents' SSNs on Form 1040 are side by side, and extract as one run."""

    SSNS = ["5 1 2 4 8 7 3 2 9", "2 1 7 4 5 6 8 0 3", "0 1 0 0 1 0 0 0 1", "6 6 5 9 9 0 0 1 0"]

    @pytest.mark.parametrize("count", [2, 3, 4])
    def test_each_ssn_gets_a_span(self, count):
        ssns = self.SSNS[:count]
        assert _found(f"the values are {' '.join(ssns)} here.") == [(ssn, 0.7) for ssn in ssns]

    def test_an_itin_among_them_is_not_reported(self):
        assert _found("5 1 2 4 8 7 3 2 9 9 1 2 7 0 1 2 3 4 2 1 7 4 5 6 8 0 3") == [
            ("5 1 2 4 8 7 3 2 9", 0.7),
            ("2 1 7 4 5 6 8 0 3", 0.7),
        ]
        assert _found("9 1 2 7 0 1 2 3 4 9 1 2 7 0 1 2 3 5") == []

    def test_a_sample_number_among_them_is_not_reported(self):
        assert _found("5 1 2 4 8 7 3 2 9 0 7 8 0 5 1 1 2 0") == [("5 1 2 4 8 7 3 2 9", 0.7)]

    @pytest.mark.parametrize(
        "text",
        [
            f"{SSNS[0]} 2 1 7 4 5 6 8 0",  # 17 digits
            f"{SSNS[0]} {SSNS[1]} 1",  # 19
            f"{SSNS[0]} {SSNS[1]} 1 2",  # 20
            " ".join([*SSNS, SSNS[0]]),  # 45
            f"{SSNS[0]} 0 0 0 4 5 6 8 0 3",  # one value fails a check
            f"6 6 6 4 5 6 8 0 3 {SSNS[0]}",
            f"{SSNS[0]} 2 1 7 0 0 6 8 0 3",
            f"{SSNS[0]} 2 1 7 4 5 0 0 0 0",
            f"x{SSNS[0]} {SSNS[1]}",
            f"{SSNS[0]} {SSNS[1]}x",
            f"{SSNS[0]} 2 1 7  4 5 6 8 0 3",
        ],
    )
    def test_not_detected_when_the_run_does_not_divide(self, text):
        assert _found(f"the values are {text} here.") == []

    def test_each_value_is_redacted(self):
        policy = Policy.from_dict({"name": "p", "identifiers": {"ssn": {"ssnFilterStrategies": [{"strategy": "REDACT"}]}}})
        result = FilterService().filter(policy, "ctx", "doc", f"Dependents {self.SSNS[0]} {self.SSNS[1]} end")
        assert result.filtered_text == "Dependents {{{REDACTED-ssn}}} {{{REDACTED-ssn}}} end"


@pytest.mark.parametrize("repeated", ["1 ", "5 1 2 4 8 7 3 2 9 ", "5 1 2 \u2013 4 8 \u2013 7 3 2 "])
def test_a_long_run_of_boxed_digits_is_scanned_quickly(repeated):
    start = time.perf_counter()
    SSNFilter().detect(repeated * 20_000)
    assert time.perf_counter() - start < 5
