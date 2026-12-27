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

import re
from dataclasses import replace
from typing import List

from phileas.models.span import Span
from .base import BaseFilter, FilterType


# The span confidence, as in Phileas (Java) and phileas-dotnet (philterd/phileas-conformance#7).
_CONFIDENCE = 0.9

_PATTERNS = [
    # Formatted SSN: XXX-XX-XXXX
    re.compile(
        r"\b(?!219-09-9999|078-05-1120)(?!666|000|9\d{2})\d{3}-(?!00)\d{2}-(?!0{4})\d{4}\b"
    ),
    # Unformatted SSN: XXXXXXXXX
    re.compile(
        r"\b(?!219099999|078051120)(?!666|000|9\d{2})\d{3}(?!00)\d{2}(?!0{4})\d{4}\b"
    ),
    # Space-separated SSN: XXX XX XXXX
    re.compile(
        r"\b(?!219 09 9999|078 05 1120)(?!666|000|9\d{2})\d{3} (?!00)\d{2} (?!0{4})\d{4}\b"
    ),
]

# An SSN written one digit to a box, as in the fields on Form 1040, comes out of a PDF with a space between
# every digit. The forms and confidences below are those of Phileas (Java): philterd/phileas#544, #678, and #687.

# Java's \h: horizontal whitespace, so a line break never separates digits.
_H = r"[ \t\u00A0\u1680\u180E\u2000-\u200A\u202F\u205F\u3000]"
# The ASCII hyphen and its substitutes, including the en dash that Form W-7 prints between boxes.
_HYPHENS = r"\-\u00AD\u2010-\u2015\u2212\uFE58\uFE63\uFF0D"

# Not touching a letter or digit, and not part of a longer run of single digits.
_BEFORE = rf"(?<![0-9A-Za-z_])(?<![0-9]{_H})"
_AFTER = rf"(?!{_H}[0-9])(?![0-9A-Za-z_])"

# The digits of each group, with the area, group, and serial checks.
_AREA = rf"(?!0{_H}0{_H}0|6{_H}6{_H}6)[0-8]{_H}[0-9]{_H}[0-9]"
_GROUP = rf"(?!0{_H}0)[0-9]{_H}[0-9]"
_SERIAL = rf"(?!0{_H}0{_H}0{_H}0)[0-9](?:{_H}[0-9]){{3}}"

# One SSN. A form can also separate the groups of boxes with wider gaps or a dash, and prints every gap alike.
_BOXED = re.compile(
    rf"{_BEFORE}{_AREA}(?P<gap>{_H}{{1,3}}|{_H}?[{_HYPHENS}]{_H}?){_GROUP}(?P=gap){_SERIAL}{_AFTER}"
)
_BOXED_CONFIDENCE = 0.75

# Two to four values side by side, as in the dependents table on Form 1040. An ITIN, which begins with 9, can be
# among them. Every nine digits must be a valid value. Nearly any row of 18, 27, or 36 single digits divides this
# way, so the confidence is lower.
_BOXED_VALUE = rf"(?:{_AREA}{_H}{_GROUP}{_H}{_SERIAL}|9(?:{_H}[0-9]){{8}})"
_BOXED_RUN = re.compile(rf"{_BEFORE}{_BOXED_VALUE}(?:{_H}{_BOXED_VALUE}){{1,3}}{_AFTER}")
_BOXED_RUN_CONFIDENCE = 0.7

# Published sample numbers, which the patterns above leave out too.
_SAMPLE_SSNS = frozenset({"219099999", "078051120"})


class SSNFilter(BaseFilter):
    def __init__(self, config=None):
        super().__init__(FilterType.SSN, config)

    def detect(self, text: str, context: str = "default") -> List[Span]:
        spans = self._detect_patterns(_PATTERNS, text, context, confidence=_CONFIDENCE)
        boxed = self._detect_patterns([_BOXED], text, context, confidence=_BOXED_CONFIDENCE)
        for run in self._detect_patterns([_BOXED_RUN], text, context, confidence=_BOXED_RUN_CONFIDENCE):
            # Nine digits and the eight spaces between them, then the space before the next value.
            for offset in range(0, len(run.text), 18):
                value = run.text[offset : offset + 17]
                if value[0] != "9":  # an ITIN, not an SSN
                    start = run.character_start + offset
                    boxed.append(replace(run, character_start=start, character_end=start + 17, text=value))
        spans.extend(span for span in boxed if re.sub("[^0-9]", "", span.text) not in _SAMPLE_SSNS)
        return spans
