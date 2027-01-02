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

import random
import string

from .base import AbstractAnonymizationService


class FinancialAccountAnonymizationService(AbstractAnonymizationService):
    """Anonymization service for financial account numbers.

    Digits are replaced by random digits and letters by random letters, so the number
    keeps its length, spaces, and hyphens.
    """

    def anonymize(self, token: str) -> str:
        return "".join(self._random_like(character) for character in token)

    @staticmethod
    def _random_like(character: str) -> str:
        if character.isdecimal():
            return random.choice(string.digits)
        if character.isalpha():
            return random.choice(string.ascii_uppercase if character.isupper() else string.ascii_lowercase)
        return character
