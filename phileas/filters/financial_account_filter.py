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
"""Detects bank, brokerage, and loan account numbers that follow a cue word, as in Phileas (Java)."""

from __future__ import annotations

import re
import unicodedata
from typing import Dict, FrozenSet, Iterable, List, NamedTuple, Optional, Sequence, Tuple

from phileas.catalog import get_catalog
from phileas.models.span import Span
from .base import BaseFilter, FilterType
from .cue_words import Cue, CueWords, TokenizedText, is_letter_or_digit

# The span confidence, as in Phileas (Java).
_CONFIDENCE = 0.9

_DEFAULT_WINDOW_SIZE = 5

_MIN_DIGITS = 6
_MAX_DIGITS = 17

# A run of digits with at most one space or hyphen between two digits, of any length. The
# quantifiers are possessive, so a long run cannot backtrack.
_RUN = re.compile(r"(?<!\w)\d++(?:[ -]\d++)*+", re.ASCII)
_DIGITS = re.compile(r"[0-9]+")

# The types an account number gives way to, and that are set apart from the digits next to them.
VALIDATED_TYPES = frozenset({FilterType.CREDIT_CARD, FilterType.IBAN_CODE, FilterType.BANK_ROUTING_NUMBER})

# The types an account number also gives way to when it has their usual groups of digits. It
# outranks them when it does not.
_USUAL_GROUPS: Dict[str, FrozenSet[Tuple[int, ...]]] = {
    FilterType.SSN: frozenset({(3, 2, 4)}),
    FilterType.EIN: frozenset({(2, 7)}),
    FilterType.PHONE_NUMBER: frozenset({(3, 3, 4), (1, 3, 3, 4), (3, 4)}),
    FilterType.DATE: frozenset(
        {(4, 2, 2), (4, 1, 2), (4, 2, 1), (2, 2, 4), (1, 2, 4), (2, 1, 4), (1, 1, 4), (2, 2, 2)}
    ),
    FilterType.ZIP_CODE: frozenset({(5, 4)}),
}

# More than the 34 characters of the longest IBAN and the spaces between its groups. An IBAN has
# letters, so it can begin before a run of digits and end after it.
_IBAN_REACH = 48

# What joins two values of a list.
_LIST_SEPARATOR = re.compile(r"\s*(?:[,;]\s*)?(?:(?:and|or)\s+|&\s*)?", re.ASCII | re.IGNORECASE)


class _Digits(NamedTuple):
    """One group of digits, or several in a row."""

    start: int
    end: int
    count: int

    def to(self, last: "_Digits") -> "_Digits":
        return _Digits(self.start, last.end, self.count + last.count)


class FinancialAccountFilter(BaseFilter):
    """Config options: ``patterns`` (regular expressions that replace the default one),
    ``cueWords``, ``defaultCueWords`` (default True), and ``windowSize`` (default 5).

    *validated_filters* are the policy's enabled credit card, IBAN, and bank routing
    number filters. A number one of them finds is set apart from the digits next to it.
    """

    def __init__(self, config=None, validated_filters: Iterable[BaseFilter] = ()):
        super().__init__(FilterType.FINANCIAL_ACCOUNT, config)
        self._validated_filters = list(validated_filters)
        self._patterns = [re.compile(pattern) for pattern in self._strings("patterns")]
        self._cue_words = CueWords(
            get_catalog().default_cue_words("FINANCIAL_ACCOUNT"),
            self._strings("cueWords"),
            use_defaults=self.config.get("defaultCueWords") is not False,
        )
        if not self._cue_words:
            raise ValueError(
                "The financialAccount filter sets defaultCueWords to false with no cueWords, "
                "so no value could follow a cue word."
            )
        window_size = int(self.config.get("windowSize") or 0)
        self._window_size = window_size if window_size > 0 else _DEFAULT_WINDOW_SIZE

    def _strings(self, option: str) -> List[str]:
        values = self.config.get(option) or []
        if not isinstance(values, (list, tuple)) or not all(isinstance(value, str) for value in values):
            raise ValueError(f"The {option} of the financialAccount filter must be a list of strings.")
        return list(values)

    def detect(self, text: str, context: str = "default") -> List[Span]:
        if self._patterns:
            return self._detect_policy_patterns(text, context)
        tokens = TokenizedText(text)
        return [
            self._span(text, number.start, number.end, context)
            for run in _RUN.finditer(text)
            # Every number in the run is at least as far from the cue word as the run is.
            if self._cue(tokens, run.start()) is not None
            for number in self._numbers(tokens, run.start(), run.end())
            if self._cue(tokens, number.start) is not None
        ]

    def _cue(self, tokens: TokenizedText, position: int) -> Optional[Cue]:
        return self._cue_words.nearest(tokens, position, self._window_size)

    def _span(self, text: str, start: int, end: int, context: str) -> Span:
        value = text[start:end]
        lengths = tuple(len(group) for group in _DIGITS.findall(value))
        written_as = {type_ for type_, usual in _USUAL_GROUPS.items() if lengths in usual}
        return Span(
            character_start=start,
            character_end=end,
            filter_type=self.filter_type,
            context=context,
            confidence=_CONFIDENCE,
            text=value,
            replacement="",
            yields_to=VALIDATED_TYPES | written_as,
            outranks=frozenset(_USUAL_GROUPS) - written_as,
        )

    # --- The policy's own patterns ---------------------------------------------

    def _detect_policy_patterns(self, text: str, context: str) -> List[Span]:
        """Matches of the policy's patterns are not divided.

        In a list after one cue word, a value in another shape than the one before it is
        a different kind of value, as ``AB-1234`` in ``Account 8841221 and AB-1234``, and is
        dropped, as for every cue word filter in Phileas (Java).
        """
        tokens = TokenizedText(text)
        found = Span.drop_overlapping_spans(
            [
                self._span(text, match.start(), match.end(), context)
                for pattern in self._patterns
                for match in pattern.finditer(text)
                if match.end() > match.start() and self._cue(tokens, match.start()) is not None
            ]
        )
        kept: List[Span] = []
        previous_by_cue: Dict[Optional[Cue], Span] = {}
        for span in found:
            cue = self._cue(tokens, span.character_start)
            previous = previous_by_cue.get(cue)
            if (
                previous is not None
                and _LIST_SEPARATOR.fullmatch(text, previous.character_end, span.character_start)
                and _shape(previous.text) != _shape(span.text)
            ):
                continue
            previous_by_cue[cue] = span
            kept.append(span)
        return kept

    # --- The default pattern ----------------------------------------------------

    def _numbers(self, tokens: TokenizedText, start: int, end: int) -> List[_Digits]:
        """Divide a run of digits into the numbers in it: first a credit card, IBAN, or bank
        routing number is set apart, then the rest is divided into numbers of 6 to 17 digits."""
        groups = self._groups(tokens, start, end)
        numbers: List[_Digits] = []
        following = 0
        for first, last in self._validated_ranges(tokens.text, groups):
            numbers += _divide(groups[following:first])
            numbers.append(_Digits(groups[first].start, groups[last - 1].end, _count(groups[first:last])))
            following = last
        numbers += _divide(groups[following:])
        return [number for number in numbers if number.count >= _MIN_DIGITS]

    def _groups(self, tokens: TokenizedText, start: int, end: int) -> List[_Digits]:
        """The groups of digits in a run, without one at either end that belongs to the text next to it."""
        groups = [_Digits(m.start(), m.end(), m.end() - m.start()) for m in _DIGITS.finditer(tokens.text, start, end)]
        if groups and self._continues_before(tokens, groups[0]):
            del groups[0]
        if groups and _continues_after(tokens.text, groups[-1]):
            del groups[-1]
        return groups

    def _continues_before(self, tokens: TokenizedText, group: _Digits) -> bool:
        """Whether a run's first group is the end of an amount of money, of a value with letters,
        or, when it is short, of a date, time, or decimal, as ``2024`` in ``01/02/2024 12345678``."""
        if group.start == 0:
            return False
        text = tokens.text
        before = text[group.start - 1]
        before_that = text[group.start - 2] if group.start > 1 else " "
        if before == "-" and is_letter_or_digit(before_that):
            # The value may be joined to the cue word, as in Acct-12345678.
            return self._cue_words.nearest(tokens, group.start, 1) is None
        return unicodedata.category(before) == "Sc" or (
            group.count < _MIN_DIGITS and before in "/.,:" and before_that.isdecimal()
        )

    def _validated_ranges(self, text: str, groups: List[_Digits]) -> List[Tuple[int, int]]:
        """The credit card, IBAN, and bank routing numbers that take up whole groups, as (first,
        last + 1) indexes. One that would leave 1 to 5 digits beside it is left out, so that
        those digits are not left in the text."""
        if not self._validated_filters or not groups:
            return []

        # Widened to whole words, so no filter sees a word boundary that is not there.
        start = max(0, groups[0].start - _IBAN_REACH)
        while start > 0 and is_letter_or_digit(text[start - 1]):
            start -= 1
        end = min(len(text), groups[-1].end + _IBAN_REACH)
        while end < len(text) and is_letter_or_digit(text[end]):
            end += 1

        nearby = text[start:end]
        spans = Span.drop_overlapping_spans([s for f in self._validated_filters for s in f.detect(nearby)])

        ranges: List[Tuple[int, int]] = []
        following = 0
        for span in spans:
            first, last = _groups_in(groups, following, span.character_start + start, span.character_end + start)
            if last > first:
                ranges.append((first, last))
            following = last

        kept: List[Tuple[int, int]] = []
        previous = 0
        for i, (first, last) in enumerate(ranges):
            next_first = ranges[i + 1][0] if i + 1 < len(ranges) else len(groups)
            if not _is_too_short(groups[previous:first]) and not _is_too_short(groups[last:next_first]):
                kept.append((first, last))
                previous = last
        return kept


def _continues_after(text: str, group: _Digits) -> bool:
    """The same as ``_continues_before`` for a run's last group, as ``12`` in ``884122107 12/27``."""
    if group.end == len(text):
        return False
    after = text[group.end]
    return (
        after.isalpha()
        or after == "_"
        or (group.count < _MIN_DIGITS and after in "/.,:" and text[group.end + 1 : group.end + 2].isdecimal())
    )


def _groups_in(groups: List[_Digits], index: int, start: int, end: int) -> Tuple[int, int]:
    """The groups from *index* on between two positions, as (first, last + 1) indexes. The two
    are equal when there are none, or when a position is inside a group."""
    first = index
    while first < len(groups) and groups[first].start < start:
        first += 1
    last = first
    while last < len(groups) and groups[last].end <= end:
        last += 1
    cut_at_start = first > 0 and groups[first - 1].end > start
    cut_at_end = last < len(groups) and groups[last].start < end
    return (first, first) if cut_at_start or cut_at_end else (first, last)


def _divide(groups: Sequence[_Digits]) -> List[_Digits]:
    """Divide groups into numbers of 6 to 17 digits, each the most whole groups that fit.

    Fewer than 6 digits left over are added to the number before them, or, when there is
    none, to the group after them, even past 17 digits. A group of more than 17 digits is
    not an account number.
    """
    numbers: List[_Digits] = []
    # Whether the last number is right before the current one, with no longer group between them.
    adjacent = False
    current: Optional[_Digits] = None

    def finish() -> None:
        nonlocal adjacent
        if current is None:
            return
        if current.count >= _MIN_DIGITS:
            numbers.append(current)
            adjacent = True
        elif adjacent:
            numbers[-1] = numbers[-1].to(current)

    for group in groups:
        if group.count > _MAX_DIGITS:
            finish()
            adjacent = False
            current = None
        elif current is None:
            current = group
        elif current.count + group.count <= _MAX_DIGITS or current.count < _MIN_DIGITS:
            current = current.to(group)
        else:
            finish()
            current = group
    finish()
    return numbers


def _count(groups: Sequence[_Digits]) -> int:
    return sum(group.count for group in groups)


def _is_too_short(groups: Sequence[_Digits]) -> bool:
    return 0 < _count(groups) < _MIN_DIGITS


def _shape(value: str) -> str:
    """A value with each run of letters as ``A`` and each run of digits as ``9``."""
    shape = ""
    for character in value:
        kind = "A" if character.isalpha() else "9" if character.isdecimal() else character
        if kind != shape[-1:] or not is_letter_or_digit(character):
            shape += kind
    return shape
