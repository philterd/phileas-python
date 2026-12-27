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

"""Cue words that a value must follow to count, as in Phileas (Java).

A cue word matches case-insensitively as a whole word, a multi-word cue word
as a phrase, and may be followed by punctuation such as ``:`` or ``#``. It
must lie within the given number of tokens before the value. This is shared
by the custom identifier filter and the cue word filters (medical record
numbers and the like), so a policy behaves the same whichever filter reads
its ``cueWords``.
"""

from __future__ import annotations

import re
import unicodedata
from typing import Collection, List, NamedTuple, Optional, Tuple

from phileas.models.cue import Cue

# A token is a run of non-whitespace, except that '#' starts a new one, so
# "Member#:" is "Member" and "#:", which matches the cue word "member #".
# Whitespace is the Java regex ``\s`` set, as in Phileas (Java).
_TOKEN = re.compile(r"[^ \t\n\x0b\f\r#]+|#[^ \t\n\x0b\f\r]*")


class _Token(NamedTuple):
    text: str
    start: int
    end: int


class CueWords:
    """The cue words of one filter: its defaults, the policy's, or both."""

    def __init__(
        self,
        defaults: Collection[str] = (),
        additional: Optional[Collection[str]] = None,
        use_defaults: bool = True,
    ) -> None:
        # De-duplicated in order, as in Phileas (Java).
        all_cue_words = dict.fromkeys(defaults if use_defaults else ())
        if additional is not None:
            all_cue_words.update(dict.fromkeys(additional))

        self._cue_words: List[Tuple[str, ...]] = []
        for cue_word in all_cue_words:
            tokens = [token.text for token in _tokens(cue_word, 0)]
            if tokens:
                # Punctuation ending the cue word is optional in the text, so
                # "serial no." also matches "Serial No:" and "Serial No". A
                # cue word that is only punctuation, such as "#", keeps it.
                tokens[-1] = _strip_trailing_punctuation(tokens[-1])
                self._cue_words.append(tuple(tokens))

    def precede(self, text: str, position: int, window_size: int) -> bool:
        """Whether a cue word lies within *window_size* tokens before *position*."""
        return self.nearest(text, position, window_size) is not None

    def nearest(self, text: str, position: int, window_size: int) -> Optional[Cue]:
        """The cue word nearest before *position*, within *window_size* tokens,
        or None if none is there."""
        before = _last_tokens(text, position, window_size)
        nearest: Optional[Cue] = None
        for cue_word in self._cue_words:
            for start in range(len(before) - len(cue_word) + 1):
                if _matches_at(before, start, cue_word):
                    cue = Cue(before[start].start, before[start + len(cue_word) - 1].end)
                    if nearest is None or cue.is_nearer_than(nearest):
                        nearest = cue
        return nearest


def _matches_at(tokens: List[_Token], start: int, cue_word: Tuple[str, ...]) -> bool:
    for i, word in enumerate(cue_word):
        token = tokens[start + i].text
        # Opening punctuation, as in "(Member", may come before the cue word.
        if i == 0:
            token = _strip_leading_punctuation(token)
        if i == len(cue_word) - 1:
            # The last word may be followed by punctuation, but not by a
            # letter or digit, so "SN" matches "SN:" and not "SNOW".
            if not token.startswith(word) or not _is_punctuation(token[len(word) :]):
                return False
        elif token != word:
            return False
    return True


def _last_tokens(text: str, position: int, window_size: int) -> List[_Token]:
    """The last tokens before *position*, at most *window_size* of them,
    lower-cased, with their offsets."""
    # Enough text to hold window_size tokens: walk back over that many runs
    # of non-whitespace, as in Phileas (Java).
    start = position
    seen = 0
    while start > 0 and seen <= window_size:
        start -= 1
        if (
            _is_whitespace(text[start])
            and start + 1 < position
            and not _is_whitespace(text[start + 1])
        ):
            seen += 1
    tokens = _tokens(text[start:position], start)
    return tokens if len(tokens) <= window_size else tokens[len(tokens) - window_size :]


def _tokens(text: str, offset: int) -> List[_Token]:
    # Each token is lower-cased on its own, since lower-casing can change
    # the text's length.
    return [
        _Token(match.group().lower(), offset + match.start(), offset + match.end())
        for match in _TOKEN.finditer(text)
    ]


def _is_whitespace(character: str) -> bool:
    """Java's ``Character.isWhitespace``, which the walk back over the text uses."""
    if character in " \t\n\x0b\f\r\x1c\x1d\x1e\x1f":
        return True
    if character in "\u00a0\u2007\u202f":
        return False
    return unicodedata.category(character) in ("Zs", "Zl", "Zp")


def _is_letter_or_digit(character: str) -> bool:
    """Java's ``Character.isLetterOrDigit``."""
    category = unicodedata.category(character)
    return category.startswith("L") or category == "Nd"


def _strip_leading_punctuation(token: str) -> str:
    i = 0
    while i < len(token) and not _is_letter_or_digit(token[i]) and token[i] != "#":
        i += 1
    return token[i:]


def _strip_trailing_punctuation(token: str) -> str:
    end = len(token)
    while end > 0 and not _is_letter_or_digit(token[end - 1]):
        end -= 1
    return token if end == 0 else token[:end]


def _is_punctuation(text: str) -> bool:
    return not any(_is_letter_or_digit(character) for character in text)
