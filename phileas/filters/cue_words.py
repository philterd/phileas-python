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
"""Cue words that a value must follow to count, as in Phileas (Java)."""

from __future__ import annotations

import re
from bisect import bisect_left
from typing import Collection, List, NamedTuple, Optional

# '#' starts a new token, so "Loan#:" is "Loan" and "#:", which matches the cue word "loan #".
_TOKEN = re.compile(r"[^\s#]+|#\S*", re.ASCII)

# Text joined to a value that is longer than this is not a label. It still counts as a token.
_MAX_LABEL_LENGTH = 1000


class Cue(NamedTuple):
    """Where a cue word lies in the text. ``end`` is after any punctuation that follows it."""

    start: int
    end: int

    def is_nearer_than(self, other: "Cue") -> bool:
        """Whether this is nearer a value after both: it ends later, or is the longer phrase."""
        return self.end > other.end or (self.end == other.end and self.start < other.start)


class _Token(NamedTuple):
    text: str
    start: int
    end: int


class TokenizedText:
    """A text divided into tokens once, so that looking before many positions stays fast."""

    def __init__(self, text: str) -> None:
        self.text = text
        self._tokens = _tokens(text)
        self._starts = [token.start for token in self._tokens]

    def last_tokens(self, position: int, count: int) -> List[_Token]:
        """The last *count* tokens before *position*. One that goes past it is cut there."""
        index = bisect_left(self._starts, position)
        tokens = self._tokens[max(0, index - count) : index]
        if tokens and tokens[-1].end > position:
            start = tokens[-1].start
            # Copying a long run for each of the values joined in it would take quadratic time.
            joined = self.text[start:position].lower() if position - start <= _MAX_LABEL_LENGTH else ""
            tokens[-1] = _Token(joined, start, position)
        return tokens


class CueWords:
    """Finds cue words before a position in a text.

    A cue word matches in any case as whole words, and one of several words as a
    phrase. Punctuation may follow it in the text, and punctuation that ends the cue
    word itself is optional, so ``loan no.`` also matches ``Loan No:``.
    """

    def __init__(
        self,
        defaults: Collection[str] = (),
        additional: Optional[Collection[str]] = None,
        use_defaults: bool = True,
    ) -> None:
        self._cue_words: List[List[str]] = []
        for cue_word in dict.fromkeys([*(defaults if use_defaults else ()), *(additional or ())]):
            words = [token.text for token in _tokens(cue_word)]
            if words:
                words[-1] = _strip_trailing_punctuation(words[-1])
                self._cue_words.append(words)

    def __bool__(self) -> bool:
        return bool(self._cue_words)

    def nearest(self, text: TokenizedText, position: int, window_size: int) -> Optional[Cue]:
        """The nearest cue word within *window_size* tokens before *position*, or None."""
        before = text.last_tokens(position, window_size)
        nearest: Optional[Cue] = None
        for words in self._cue_words:
            for first in range(len(before) - len(words) + 1):
                if _matches_at(before, first, words):
                    cue = Cue(before[first].start, before[first + len(words) - 1].end)
                    if nearest is None or cue.is_nearer_than(nearest):
                        nearest = cue
        return nearest


def _matches_at(tokens: List[_Token], first: int, words: List[str]) -> bool:
    last = len(words) - 1
    for i, word in enumerate(words):
        token = tokens[first + i].text
        if i == 0:
            token = _strip_leading_punctuation(token)
        if i < last:
            if token != word:
                return False
        elif not token.startswith(word) or any(is_letter_or_digit(c) for c in token[len(word) :]):
            return False
    return True


def _tokens(text: str) -> List[_Token]:
    return [_Token(match.group().lower(), match.start(), match.end()) for match in _TOKEN.finditer(text)]


def _strip_leading_punctuation(token: str) -> str:
    for i, character in enumerate(token):
        if character == "#" or is_letter_or_digit(character):
            return token[i:]
    return ""


def _strip_trailing_punctuation(token: str) -> str:
    """A token that is only punctuation, such as ``#``, is kept."""
    for end in range(len(token), 0, -1):
        if is_letter_or_digit(token[end - 1]):
            return token[:end]
    return token


def is_letter_or_digit(character: str) -> bool:
    """Java's ``Character.isLetterOrDigit``. ``str.isalnum`` also takes characters such as ``²``."""
    return character.isalpha() or character.isdecimal()
