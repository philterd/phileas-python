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
import unicodedata
from typing import List, Optional

from phileas.models.span import Span
from .base import BaseFilter, FilterType
from .cue_words import CueWords
from .validators import resolve_validator


# The span confidence of a custom identifier, as in Phileas (Java) and phileas-dotnet
# (philterd/phileas-conformance#7).
_CONFIDENCE = 0.9

# The number of tokens before a value in which a cue word must appear, when
# the policy sets no windowSize, as in Phileas (Java).
_DEFAULT_WINDOW_SIZE = 5


class PatternFilter(BaseFilter):
    """Detects PII using a user-supplied regular expression (custom identifier).

    Config is a custom-identifier node from the policy ``identifiers.identifiers``
    array: ``classification`` (the label/filter type), ``pattern`` (the regex),
    optional ``caseSensitive`` (default True), optional ``groupNumber`` (the
    capture group to extract as the matched value), an optional ``validator``
    (a named, post-match check; a match is kept only if it passes), and optional
    ``cueWords`` (a match is kept only when one of them comes within
    ``windowSize`` tokens, default 5, before the value or capture group).
    """

    def __init__(self, config=None):
        config = config or {}
        filter_type = config.get("classification") or config.get("label") or FilterType.PATTERN
        super().__init__(filter_type, config)
        # The label (%l) is the classification, defaulting to "custom-identifier" as in Phileas (Java).
        self._classification = config.get("classification", "custom-identifier") or ""

        # The cue words a value must follow, or None to keep every match. An
        # empty list or a blank cue word is a policy error, raised here rather
        # than silently keeping or dropping every match.
        self._cue_words = _cue_words(self._classification, config.get("cueWords"))
        # Tells this identifier's spans apart from another identifier's when
        # overlaps are resolved by the nearer cue word, as they can share a
        # filter type.
        self._cue_source = object()
        window_size = config.get("windowSize")
        self._window_size = (
            int(window_size) if window_size is not None else _DEFAULT_WINDOW_SIZE
        )
        if self._window_size <= 0:
            self._window_size = _DEFAULT_WINDOW_SIZE

        pattern_str = config.get("pattern", "")
        flags = 0 if config.get("caseSensitive", True) else re.IGNORECASE
        self._pattern: Optional[re.Pattern] = (
            re.compile(pattern_str, flags) if pattern_str else None
        )
        group = config.get("groupNumber")
        self._group = int(group) if group is not None else 0

        # Optional post-match validator. ``None`` means keep every match; an
        # unknown or not-yet-implemented name raises here (a loud policy error).
        self._validator = resolve_validator(config.get("validator"))

    def detect(self, text: str, context: str = "default") -> List[Span]:
        if self._pattern is None:
            return []
        spans: List[Span] = []
        for match in self._pattern.finditer(text):
            group = self._group if self._group <= (match.re.groups) else 0
            token = match.group(group)
            if token is None:
                continue
            # With cue words, a match is kept only when one comes within the
            # window before the value (the capture group, when groupNumber is
            # set). Every such match is kept, whatever its format.
            cue = None
            if self._cue_words is not None:
                cue = self._cue_words.nearest(text, match.start(group), self._window_size)
                if cue is None:
                    continue
            # A validator, when present, keeps a match only if it passes.
            if self._validator is not None and not self._validator(token):
                continue
            spans.append(
                Span(
                    character_start=match.start(group),
                    character_end=match.end(group),
                    filter_type=self.filter_type,
                    context=context,
                    confidence=_CONFIDENCE,
                    text=token,
                    replacement="",
                    ignored=False,
                    classification=self._classification,
                    cue=cue,
                    cue_source=self._cue_source if cue is not None else None,
                )
            )
        return spans


def _cue_words(classification: str, cue_words) -> Optional[CueWords]:
    """The filter's cue words, or None when the policy sets none.

    Raises ``ValueError`` for an empty list or a blank cue word, which no
    value could follow, as in Phileas (Java).
    """
    if cue_words is None:
        return None
    if not isinstance(cue_words, (list, tuple)):
        raise ValueError(
            f"The identifier filter for {classification} has cueWords that are "
            "not a list of cue words."
        )
    if not cue_words or any(_is_blank(cue_word) for cue_word in cue_words):
        raise ValueError(
            f"The identifier filter for {classification} has "
            + ("an empty list of cueWords" if not cue_words else "a blank cue word")
            + ", which no value could follow."
        )
    return CueWords((), cue_words, use_defaults=False)


def _is_blank(cue_word) -> bool:
    # The characters the PhiSQL compilers count as whitespace, as in Phileas (Java).
    return not isinstance(cue_word, str) or all(
        character in " \t\n\x0b\f\r\x1c\x1d\x1e\x1f\x85"
        or unicodedata.category(character) in ("Zs", "Zl", "Zp")
        for character in cue_word
    )
