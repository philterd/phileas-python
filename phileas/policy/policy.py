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
"""
A Phileas redaction policy.

The policy is the JSON document produced by the PhiSQL compiler (or written by
hand against the same schema). Rather than mirror every entity into hand-coded
dataclasses, this class keeps the ``identifiers`` object as raw JSON and lets
:class:`phileas.services.filter_service.FilterService` resolve entity fields and
strategies through the PhiSQL catalog. Top-level allowlists (``ignored`` /
``ignoredPatterns``) are normalized to flat lists for the engine.
"""

from __future__ import annotations

import json
from typing import List

import yaml


def _parse_ignored_terms(raw) -> List[str]:
    """Flattens the policy ``ignored`` value to a list of term strings.

    Accepts the PhiSQL/Phileas shape — a list of ``{"terms": [...]}`` objects —
    as well as a plain list of strings or a single object.
    """
    if isinstance(raw, dict):
        raw = [raw]
    terms: List[str] = []
    for item in raw or []:
        if isinstance(item, str):
            terms.append(item)
        elif isinstance(item, dict):
            terms.extend(item.get("terms", []) or [])
    return terms


def _parse_ignored_patterns(raw) -> List[str]:
    """Flattens ``ignoredPatterns`` to a list of regex strings.

    Accepts the PhiSQL/Phileas shape — a list of ``{"pattern": "..."}`` objects
    — as well as a plain list of strings.
    """
    if isinstance(raw, dict):
        raw = [raw]
    patterns: List[str] = []
    for item in raw or []:
        if isinstance(item, str):
            patterns.append(item)
        elif isinstance(item, dict):
            pattern = item.get("pattern")
            if pattern:
                patterns.append(pattern)
    return patterns


class Policy:
    def __init__(
        self,
        name: str = "default",
        identifiers: dict | None = None,
        ignored: List[str] | None = None,
        ignored_patterns: List[str] | None = None,
        generators: dict | None = None,
        config: dict | None = None,
        metadata: dict | None = None,
        crypto: dict | None = None,
        fpe: dict | None = None,
    ) -> None:
        self.name = name
        #: Raw ``metadata`` object, kept as-is so keys the engine does not know
        #: about survive a load-and-save round trip. Never read during filtering.
        self.metadata: dict | None = metadata
        #: Raw Phileas-JSON ``identifiers`` object (entity field -> filter node).
        self.identifiers: dict = identifiers if identifiers is not None else {}
        #: Flat list of policy-level ignored terms.
        self.ignored: List[str] = ignored if ignored is not None else []
        #: Flat list of policy-level ignored regex patterns.
        self.ignored_patterns: List[str] = (
            ignored_patterns if ignored_patterns is not None else []
        )
        #: Named replacement generators, referenced by a MAP_REPLACE strategy.
        self.generators: dict = generators if generators is not None else {}
        #: Raw ``config`` object, kept whole so nothing in it is dropped.
        self.config: dict = config if config is not None else {}
        #: Raw ``crypto`` and ``fpe`` objects, with the keys for CRYPTO_REPLACE and
        #: FPE_ENCRYPT_REPLACE. An ``env:NAME`` value is kept as written, and is read
        #: from the environment only when a filter uses it.
        self.crypto: dict | None = crypto
        self.fpe: dict | None = fpe
        # Refuse an invalid config.review.samplingRate when the policy is loaded.
        self.review_sampling_rate  # noqa: B018

    @classmethod
    def from_dict(cls, data: dict) -> "Policy":
        return cls(
            name=data.get("name", "default"),
            identifiers=data.get("identifiers", {}) or {},
            ignored=_parse_ignored_terms(data.get("ignored", [])),
            ignored_patterns=_parse_ignored_patterns(data.get("ignoredPatterns", [])),
            generators=data.get("generators", {}) or {},
            config=data.get("config", {}) or {},
            metadata=data.get("metadata"),
            crypto=data.get("crypto"),
            fpe=data.get("fpe"),
        )

    def _analysis_flag(self, name: str) -> bool:
        """A ``config.analysis`` boolean. Anything malformed reads as the default."""
        config = self.config if isinstance(self.config, dict) else {}
        analysis = config.get("analysis")
        if not isinstance(analysis, dict):
            return True
        value = analysis.get(name, True)
        return value if isinstance(value, bool) else True

    @property
    def review_sampling_rate(self) -> float:
        """``config.review.samplingRate``: the probability, from 0.0 to 1.0, that a
        filter request is selected for human spot review. Defaults to 0.0.

        Raises ``ValueError`` if the value is not a number from 0.0 to 1.0.
        """
        config = self.config if isinstance(self.config, dict) else {}
        review = config.get("review")
        if review is None:
            return 0.0
        if not isinstance(review, dict):
            raise ValueError("The policy's config.review must be an object.")
        rate = review.get("samplingRate", 0.0)
        # bool is an int subclass, and NaN fails the range check as written.
        if (
            isinstance(rate, bool)
            or not isinstance(rate, (int, float))
            or not (0.0 <= rate <= 1.0)
        ):
            raise ValueError(
                f"The review samplingRate {rate!r} is not valid: "
                "it must be a number from 0.0 to 1.0."
            )
        return float(rate)

    @property
    def span_disambiguation(self) -> bool:
        """Whether this policy allows span disambiguation. No effect here yet."""
        return self._analysis_flag("spanDisambiguation")

    @property
    def identification(self) -> bool:
        """Whether this policy allows identification analysis. No effect here yet."""
        return self._analysis_flag("identification")

    @classmethod
    def from_json(cls, json_str: str) -> "Policy":
        return cls.from_dict(json.loads(json_str))

    @classmethod
    def from_yaml(cls, yaml_str: str) -> "Policy":
        return cls.from_dict(yaml.safe_load(yaml_str))

    def to_dict(self) -> dict:
        data = {
            "name": self.name,
            "identifiers": self.identifiers,
            "ignored": [{"terms": list(self.ignored)}] if self.ignored else [],
            "ignoredPatterns": [{"pattern": p} for p in self.ignored_patterns],
            **({"generators": self.generators} if self.generators else {}),
            **({"config": self.config} if self.config else {}),
            **({"crypto": self.crypto} if self.crypto is not None else {}),
            **({"fpe": self.fpe} if self.fpe is not None else {}),
        }
        if self.metadata is not None:
            data["metadata"] = self.metadata
        return data

    def to_json(self) -> str:
        return json.dumps(self.to_dict(), indent=2)

    def to_yaml(self) -> str:
        return yaml.dump(self.to_dict(), default_flow_style=False, allow_unicode=True)
