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

from dataclasses import dataclass, field
from typing import List, Tuple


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
    def resolve_overlapping_spans(spans_by_filter: List[List["Span"]]) -> List["Span"]:
        """Remove overlapping spans, without losing a span to another filter's ignored span.

        *spans_by_filter* holds one list of spans for each filter. Spans are ranked as
        in :meth:`drop_overlapping_spans`, except that an ignored span, whose text is
        not replaced, hides only lower-ranked spans of its own filter. It is kept only
        where it overlaps no span that is replaced. The result is sorted by start
        position.
        """
        ranked = sorted(
            ((span, index) for index, spans in enumerate(spans_by_filter) for span in spans),
            key=lambda entry: Span._rank(entry[0]),
        )
        replaced: List[Span] = []
        ignored: List[Tuple[Span, int]] = []
        for span, index in ranked:
            if any(span.overlaps(kept) for kept in replaced):
                continue
            if span.ignored:
                ignored.append((span, index))
            elif not any(index == other and span.overlaps(hidden_by) for hidden_by, other in ignored):
                replaced.append(span)

        # A span ranked below an ignored span can still have been replaced.
        remaining = [span for span, _ in ignored if not any(span.overlaps(kept) for kept in replaced)]
        return Span.drop_overlapping_spans(replaced + remaining)

    @staticmethod
    def _rank(span: "Span") -> Tuple[int, float, int]:
        """Sort key that puts the longest span first, then the highest confidence, then the earliest start."""
        return (-(span.character_end - span.character_start), -span.confidence, span.character_start)
