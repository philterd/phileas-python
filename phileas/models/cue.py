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

"""Where a cue word lies in the text, as in Phileas (Java)."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Cue:
    """The cue word a value was found after, by character offsets.

    ``end`` is the offset after the cue word's last character, including
    punctuation that follows it.
    """

    start: int
    end: int

    def is_nearer_than(self, other: "Cue") -> bool:
        """Whether this cue word is nearer a value after both than *other*:
        it ends later, or, ending at the same place, it is the longer phrase.
        """
        return self.end > other.end or (self.end == other.end and self.start < other.start)
