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

"""CRYPTO_REPLACE and FPE_ENCRYPT_REPLACE."""

import base64
import json
import random
import sys

import pytest

from phileas import cli, encryption
from phileas.policy.policy import Policy
from phileas.services.filter_service import FilterService

KEY = "9EE7A356FDFE43F069500B0086758346E66D8583E0CE1CFCA04E50F67ECCE5D1"
FPE_KEY = "EF4359D8D580AA4F7F036D6F04FC6A94"
TWEAK = "D8E7920AFA330A73"

# The key, tweak, and expected values of phileas-conformance's crypto/fpe cases.
CONFORMANCE_FPE = {"key": "0123456789ABCDEF0123456789ABCDEF", "tweak": "ABCDEF1234567890"}


def policy(strategy, filter_name="ssn", **sections):
    strategy = {"strategy": strategy} if isinstance(strategy, str) else strategy
    return Policy.from_dict(
        {"name": "p", "identifiers": {filter_name: {f"{filter_name}FilterStrategies": [strategy]}}, **sections}
    )


def redact(p, text):
    return FilterService().filter(p, "ctx", "doc", text).filtered_text


class TestAesGcm:
    @pytest.mark.parametrize("key", [KEY, KEY[:48], KEY[:32], KEY.lower()])
    @pytest.mark.parametrize("value", ["", "x", "123-45-6789", "Zoë 🙂"])
    def test_round_trip(self, key, value):
        assert encryption.decrypt(encryption.encrypt(value, key), key) == value

    def test_decrypts_a_value_from_phileas_java(self):
        assert encryption.decrypt("zTflomq1tTcn1EctPxg0tmVswKyWeNiYijxXjs1s4nXRPOCOTY/T", KEY) == "123-45-6789"

    def test_layout_is_nonce_ciphertext_tag(self):
        assert len(base64.b64decode(encryption.encrypt("12345", KEY))) == 12 + 5 + 16

    def test_the_same_value_encrypts_differently(self):
        assert encryption.encrypt("123-45-6789", KEY) != encryption.encrypt("123-45-6789", KEY)

    def test_wrong_key_and_changed_value_are_refused(self):
        encrypted = encryption.encrypt("123-45-6789", KEY)
        raw = bytearray(base64.b64decode(encrypted))
        raw[-1] ^= 1
        with pytest.raises(ValueError):
            encryption.decrypt(encrypted, KEY[::-1])
        with pytest.raises(ValueError):
            encryption.decrypt(base64.b64encode(raw).decode(), KEY)

    @pytest.mark.parametrize("value", ["", "not base64!", "AAAA"])
    def test_malformed_value_is_refused(self, value):
        with pytest.raises(ValueError):
            encryption.decrypt(value, KEY)


class TestFormatPreserving:
    # The first three are NIST's FF3 samples.
    @pytest.mark.parametrize("plain,tweak,expected", [
        ("890121234567890000", TWEAK, "750918814058654607"),
        ("890121234567890000", "9A768A92F60E12D8", "018989839189395384"),
        ("89012123456789000000789000000", TWEAK, "48598367162252569629397416226"),
        # From Phileas (Java).
        ("AB1234567", TWEAK, "PC7813129"),
        ("GB82WEST12345698765432", TWEAK, "KI60EPTZ70625350983087"),
        ("Avery Example", TWEAK, "Zynhh Buzairp"),
        ("123-45-6789", TWEAK[:14], "516-91-2276"),
    ])
    def test_known_values(self, plain, tweak, expected):
        assert encryption.format_preserving_encrypt(plain, FPE_KEY, tweak) == expected
        assert encryption.format_preserving_decrypt(expected, FPE_KEY, tweak) == plain

    @pytest.mark.parametrize("tweak", [TWEAK, TWEAK[:14]])
    def test_round_trip_keeps_the_format(self, tweak):
        rng = random.Random(69)
        alphabet = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ-. "
        done = 0
        for _ in range(500):
            value = "".join(rng.choices(alphabet, k=rng.randint(6, 35)))
            try:
                encrypted = encryption.format_preserving_encrypt(value, FPE_KEY, tweak)
            except encryption.FormatPreservingEncryptionError:
                continue
            done += 1
            assert encryption.format_preserving_decrypt(encrypted, FPE_KEY, tweak) == value
            for p, e in zip(value, encrypted, strict=True):
                assert (p.isdigit(), p.isupper(), p.islower()) == (e.isdigit(), e.isupper(), e.islower())
                assert p.isalnum() or p == e
        assert done > 400

    @pytest.mark.parametrize("value", ["", "12345", "1" * 57, "Zoë Example", "١٢٣٤٥٦٧"])
    def test_unsupported_value_is_refused_without_being_named(self, value):
        with pytest.raises(encryption.FormatPreservingEncryptionError) as error:
            encryption.format_preserving_encrypt(value, FPE_KEY, TWEAK)
        assert not value or value not in str(error.value)


class TestStrategies:
    def test_crypto_replace(self):
        out = redact(policy("CRYPTO_REPLACE", crypto={"key": KEY}), "ssn 123-45-6789.")
        assert out.startswith("ssn {{") and out.endswith("}}.")
        assert encryption.decrypt(out[4:-1], KEY) == "123-45-6789"
        assert encryption.decrypt(out[6:-3], KEY) == "123-45-6789"

    @pytest.mark.parametrize("text,expected", [
        ("ssn 123456789 and 555551234 and 123456789 again", "ssn 062697496 and 657924724 and 062697496 again"),
        ("ssn 123-45-6789 and 555-55-1234 and 123-45-6789 again",
         "ssn 062-69-7496 and 657-92-4724 and 062-69-7496 again"),
    ])
    def test_fpe_matches_the_conformance_corpus(self, text, expected):
        assert redact(policy("FPE_ENCRYPT_REPLACE", fpe=CONFORMANCE_FPE), text) == expected

    def test_fpe_redacts_a_value_it_cannot_encrypt(self):
        p = policy("FPE_ENCRYPT_REPLACE", "zipCode", fpe=CONFORMANCE_FPE)
        p.identifiers["zipCode"] = {"zipCodeFilterStrategy": [{"strategy": "FPE_ENCRYPT_REPLACE"}]}
        assert redact(p, "zip 90210") == "zip {{{REDACTED-zip-code}}}"

    def test_map_replace_fallback(self):
        strategy = {"strategy": "MAP_REPLACE", "fallbackStrategy": "FPE_ENCRYPT_REPLACE"}
        assert redact(policy(strategy, fpe=CONFORMANCE_FPE), "ssn 123456789") == "ssn 062697496"
        with pytest.raises(ValueError):
            redact(policy(strategy), "nothing here")


class TestKeys:
    @pytest.mark.parametrize("strategy,sections", [
        ("CRYPTO_REPLACE", {}),
        ("CRYPTO_REPLACE", {"crypto": {}}),
        ("CRYPTO_REPLACE", {"crypto": {"key": ""}}),
        ("CRYPTO_REPLACE", {"crypto": {"key": "SECRET-not-hex"}}),
        ("CRYPTO_REPLACE", {"crypto": {"key": "ABCD"}}),
        ("CRYPTO_REPLACE", {"crypto": {"key": "env:PHILEAS_TEST_UNSET"}}),
        ("CRYPTO_REPLACE", {"fpe": CONFORMANCE_FPE}),
        ("FPE_ENCRYPT_REPLACE", {}),
        ("FPE_ENCRYPT_REPLACE", {"fpe": {"key": FPE_KEY}}),
        ("FPE_ENCRYPT_REPLACE", {"fpe": {"tweak": TWEAK}}),
        ("FPE_ENCRYPT_REPLACE", {"fpe": {"key": "SECRET-not-hex", "tweak": TWEAK}}),
        ("FPE_ENCRYPT_REPLACE", {"fpe": {"key": FPE_KEY, "tweak": "ABCD"}}),
        ("FPE_ENCRYPT_REPLACE", {"fpe": {"key": FPE_KEY, "tweak": "env:PHILEAS_TEST_UNSET"}}),
    ])
    def test_unusable_key_fails_even_with_nothing_to_encrypt(self, monkeypatch, strategy, sections):
        monkeypatch.delenv("PHILEAS_TEST_UNSET", raising=False)
        with pytest.raises(ValueError) as error:
            redact(policy(strategy, **sections), "nothing here")
        assert "SECRET" not in str(error.value)

    def test_unquoted_yaml_key_is_explained(self):
        p = policy("CRYPTO_REPLACE", crypto={"key": 12345678901234567890123456789012})
        with pytest.raises(ValueError, match="in quotes") as error:
            redact(p, "nothing here")
        assert "1234" not in str(error.value)

    def test_key_from_the_environment(self, monkeypatch):
        monkeypatch.setenv("PHILEAS_TEST_KEY", CONFORMANCE_FPE["key"])
        monkeypatch.setenv("PHILEAS_TEST_TWEAK", CONFORMANCE_FPE["tweak"])
        p = policy("FPE_ENCRYPT_REPLACE", fpe={"key": "env:PHILEAS_TEST_KEY", "tweak": "env:PHILEAS_TEST_TWEAK"})
        assert redact(p, "ssn 123456789") == "ssn 062697496"
        assert CONFORMANCE_FPE["key"] not in p.to_json()

    def test_key_is_not_needed_when_nothing_encrypts(self):
        assert redact(policy("REDACT", crypto={"key": "env:PHILEAS_TEST_UNSET"}), "ssn 123-45-6789")

    @pytest.mark.parametrize("load,dump", [("from_json", "to_json"), ("from_yaml", "to_yaml"), ("from_dict", "to_dict")])
    def test_policy_round_trip(self, load, dump):
        sections = {"crypto": {"key": "env:A", "iv": "env:B"}, "fpe": {"key": "env:C", "tweak": "env:D"}}
        saved = getattr(Policy, load)(getattr(policy("REDACT", **sections), dump)())
        assert (saved.crypto, saved.fpe) == (sections["crypto"], sections["fpe"])
        assert not {"crypto", "fpe"} & policy("REDACT").to_dict().keys()

    def test_missing_cryptography_package_fails(self, monkeypatch):
        monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers", None)
        with pytest.raises(ImportError, match=r"phileas-redact\[crypto\]"):
            redact(policy("CRYPTO_REPLACE", crypto={"key": KEY}), "nothing here")

    def test_cli_reports_a_missing_key(self, tmp_path, capsys):
        path = tmp_path / "p.json"
        path.write_text(json.dumps(policy("CRYPTO_REPLACE").to_dict()))
        with pytest.raises(SystemExit) as error:
            cli.main(["-p", str(path), "-c", "ctx", "-t", "ssn 123-45-6789"])
        assert error.value.code == 2
        assert "no crypto object" in capsys.readouterr().err
