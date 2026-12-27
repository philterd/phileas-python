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

from __future__ import annotations

from bisect import bisect_right
from dataclasses import dataclass, field, replace
from typing import Any, List, Optional, Tuple

from .cue import Cue


@dataclass
class Span:
    character_start: int
    character_end: int
    filter_type: str
    context: str
    confidence: float
    text: str
    replacement: str
    ignored: bool = False
    applied: bool = True
    salt: str = ""
    # The label a redaction format gets for %l: the classification of the pattern that
    # matched, or of the filter. Empty when there is none.
    classification: str = ""
    # The span as its filter found it, when this one was trimmed where it overlapped another.
    trimmed_from: Optional["Span"] = field(default=None, repr=False, compare=False)
    # The cue word the span's value was found after, or None if it was not found by a cue word.
    cue: Optional[Cue] = field(default=None, repr=False, compare=False)
    # What found the cue word, when the filter type does not tell it apart: two custom
    # identifiers share a type. None means the span's filter type.
    cue_source: Any = field(default=None, repr=False, compare=False)

    def overlaps(self, other: "Span") -> bool:
        """Return True if this span overlaps with another span."""
        return self.character_start < other.character_end and self.character_end > other.character_start

    @staticmethod
    def drop_overlapping_spans(spans: List["Span"]) -> List["Span"]:
        """Remove overlapping spans, keeping the longest span.

        Spans are ranked as in Phileas (Java): longest first, then highest
        confidence, then earliest start. A span is kept only if it overlaps no
        span ranked above it, so a longer span wins over any span it overlaps,
        and confidence decides between spans of the same length. The result is
        independent of the input order and is returned sorted by start position.
        """
        if not spans:
            return spans

        result: List[Span] = []
        for span in sorted(spans, key=Span._rank):
            if not any(span.overlaps(kept) for kept in result):
                result.append(span)

        return sorted(result, key=lambda s: s.character_start)

    @staticmethod
    def resolve_overlapping_spans(
        spans_by_filter: List[List["Span"]], text: str, kinds: Optional[List[str]] = None
    ) -> List["Span"]:
        """Remove overlapping spans, leaving no text covered by spans of different filters unreplaced.

        *spans_by_filter* holds one list of spans for each filter, and *text* is what
        their offsets refer to. Spans are ranked as in :meth:`drop_overlapping_spans`,
        with two differences, as in Phileas (Java):

        - An ignored span, whose text is not replaced, does not hide a span of another
          filter. It is kept only where it overlaps no span that is replaced.
        - Where spans of different filters overlap in part, the earlier one stays whole
          and the later one is trimmed to the text the earlier does not cover. A trimmed
          span is a copy, with the original in ``trimmed_from``.
        - A span found after a cue word gives way to an overlapping span of another
          filter found after a nearer cue word, whatever their lengths, so the label
          nearest the value says what it is. Two custom identifiers are told apart by
          their ``cue_source``, as they can share a filter type.

        *kinds* names the kind of each filter. Filters of one kind do not trim each other's
        spans; one span is kept, as for spans of one filter. By default each is its own kind.

        The result is sorted by start position. The given spans are not modified.
        """
        spans_by_filter = Span._drop_farther_cue_spans(spans_by_filter)
        filter_of = {id(span): index for index, spans in enumerate(spans_by_filter) for span in spans}
        kind_of = {key: kinds[index] if kinds else index for key, index in filter_of.items()}
        spans = [span for spans in spans_by_filter for span in spans]
        ranked = Span.drop_overlapping_spans(spans)
        if len(ranked) == len(spans):
            return ranked

        ignored = [span for span in ranked if span.ignored]
        kept = [span for span in ranked if not span.ignored]

        # The spans that lost their text to another, except to an ignored span of their own filter.
        ranked_ids = {id(span) for span in ranked}
        ignored_index = _DisjointSpans(ignored)
        dropped = [
            span
            for span in spans
            if not span.ignored
            and id(span) not in ranked_ids
            and all(filter_of[id(other)] != filter_of[id(span)] for other in ignored_index.overlapping(span))
        ]

        # A span that overlaps only ignored spans can be kept.
        kept_index = _DisjointSpans(kept)
        kept += Span.drop_overlapping_spans([span for span in dropped if not kept_index.overlapping(span)])

        # A span that partly overlaps a kept span of another filter, and is inside none, is restored.
        kept_index = _DisjointSpans(kept)
        kept_ids = {id(span) for span in kept}
        candidates = list(kept)
        for span in dropped:
            if id(span) in kept_ids:
                continue
            others = kept_index.overlapping(span)
            inside = any(
                other.character_start <= span.character_start and span.character_end <= other.character_end
                for other in others
            )
            if not inside and any(kind_of[id(other)] != kind_of[id(span)] for other in others):
                candidates.append(span)

        resolved: List[Span] = []
        covered_to = 0
        for span in sorted(candidates, key=lambda s: (s.character_start, -s.character_end)):
            if span.character_end <= covered_to:
                continue
            if span.character_start < covered_to:
                trimmed = span._trim_start(covered_to, text)
                if trimmed is None:
                    continue
                span = trimmed
            resolved.append(span)
            covered_to = span.character_end

        resolved_index = _DisjointSpans(resolved)
        resolved += [span for span in ignored if not resolved_index.overlapping(span)]
        return sorted(resolved, key=lambda s: s.character_start)

    @staticmethod
    def _drop_farther_cue_spans(spans_by_filter: List[List["Span"]]) -> List[List["Span"]]:
        """The spans without those that overlap a span of another filter, changing
        the text, found after a nearer cue word (see ``cue``), as in Phileas (Java).
        A span that changes no text does not outrank one of another filter, as in
        the rest of the resolution. The given lists are not modified."""
        cue_spans = sorted(
            (span for spans in spans_by_filter for span in spans if span.cue is not None),
            key=lambda s: s.character_start,
        )
        if len(cue_spans) < 2:
            return spans_by_filter

        yielding = set()
        active: List[Span] = []
        for span in cue_spans:
            active = [other for other in active if other.character_end > span.character_start]
            for other in active:
                if not span.overlaps(other):
                    continue
                if Span._has_nearer_cue(other, span):
                    yielding.add(id(span))
                if Span._has_nearer_cue(span, other):
                    yielding.add(id(other))
            active.append(span)

        if not yielding:
            return spans_by_filter
        return [
            [span for span in spans if id(span) not in yielding] for spans in spans_by_filter
        ]

    @staticmethod
    def _has_nearer_cue(other: "Span", span: "Span") -> bool:
        """Whether *other*, changing the text, was found after a cue word nearer
        than *span*'s, by another filter."""
        return (
            span.cue is not None
            and other.cue is not None
            and other.applied
            and not other.ignored
            and other._cue_source() != span._cue_source()
            and other.cue.is_nearer_than(span.cue)
        )

    def _cue_source(self) -> Any:
        return self.filter_type if self.cue_source is None else self.cue_source

    def _trim_start(self, start: int, text: str) -> Optional["Span"]:
        """Return a copy that starts at the first non-whitespace character from *start*,
        or None when what is left has no letter or digit."""
        remaining = text[start : self.character_end].lstrip()
        if not any(character.isalnum() for character in remaining):
            return None
        return replace(
            self, character_start=self.character_end - len(remaining), text=remaining, trimmed_from=self
        )

    @staticmethod
    def _rank(span: "Span") -> Tuple[int, float, int]:
        """Sort key that puts the longest span first, then the highest confidence, then the earliest start."""
        return (-(span.character_end - span.character_start), -span.confidence, span.character_start)


class _DisjointSpans:
    """Spans that do not overlap each other, for finding those that overlap a given span."""

    def __init__(self, spans: List[Span]) -> None:
        self._spans = sorted(spans, key=lambda s: s.character_start)
        self._ends = [span.character_end for span in self._spans]

    def overlapping(self, span: Span) -> List[Span]:
        found = []
        for index in range(bisect_right(self._ends, span.character_start), len(self._spans)):
            if self._spans[index].character_start >= span.character_end:
                break
            found.append(self._spans[index])
        return found
