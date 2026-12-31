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

"""Encryption for the ``CRYPTO_REPLACE`` and ``FPE_ENCRYPT_REPLACE`` strategies.

The output is the same as that of Phileas (Java) and phileas-dotnet, so a value
encrypted by one can be decrypted by another with the same key.

Requires the ``cryptography`` package: ``pip install "phileas-redact[crypto]"``.
"""

from __future__ import annotations

import base64
import binascii
import os
import unicodedata
from typing import List, Optional, Tuple

_GCM_NONCE_LENGTH = 12
_GCM_TAG_LENGTH = 16

# FF3 needs a domain of at least a million values, and takes at most 56 decimal digits.
_FPE_MIN_DOMAIN = 1_000_000
_FPE_MAX_DIGITS = 56
_FF3_ROUNDS = 8


class FormatPreservingEncryptionError(ValueError):
    """A value cannot be encrypted or decrypted with format-preserving encryption."""


def _cryptography():
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as error:
        raise ImportError(
            "CRYPTO_REPLACE and FPE_ENCRYPT_REPLACE require the cryptography package. "
            'Install it with: pip install "phileas-redact[crypto]"'
        ) from error
    return Cipher, algorithms, modes, AESGCM


def require_cryptography() -> None:
    """Raises ``ImportError`` if the ``cryptography`` package is not installed."""
    _cryptography()


# --- Policy settings ----------------------------------------------------------


def _setting(settings: Optional[dict], section: str, name: str) -> str:
    """A value from the policy's ``crypto`` or ``fpe`` object, with ``env:NAME`` read
    from the environment. No message includes the value."""
    if not isinstance(settings, dict):
        raise ValueError(f"The policy has no {section} object, which its encryption strategy requires.")
    value = settings.get(name)
    if isinstance(value, str) and value.startswith("env:"):
        variable = value[len("env:"):]
        value = os.environ.get(variable)
        if not value:
            raise ValueError(
                f"The policy's {section} {name} names the environment variable {variable}, which is not set."
            )
    if value is not None and not isinstance(value, str):
        # Such as an all-digit key in YAML without quotes.
        raise ValueError(f"The policy's {section} {name} must be a string. In YAML, put it in quotes.")
    if not value:
        raise ValueError(f"The policy's {section} object has no {name}, which its encryption strategy requires.")
    return value


def _from_hex(value: str, what: str, lengths: Tuple[int, ...]) -> bytes:
    try:
        data = binascii.unhexlify(value)
    except ValueError:
        # Not chained: the original error can describe the key.
        raise ValueError(f"The {what} is not valid hexadecimal.") from None
    if len(data) not in lengths:
        allowed = ", ".join(str(n) for n in lengths)
        raise ValueError(f"The {what} must be one of {allowed} bytes, but is {len(data)}.")
    return data


def _aes_key(key: str, what: str) -> bytes:
    return _from_hex(key, what, (16, 24, 32))


def _fpe_tweak(tweak: str) -> bytes:
    return _from_hex(tweak, "fpe tweak", (7, 8))


def crypto_key(crypto: Optional[dict]) -> str:
    """The key in a policy's ``crypto`` object. Raises ``ValueError`` if it cannot be used."""
    key = _setting(crypto, "crypto", "key")
    _aes_key(key, "crypto key")
    return key


def fpe_key_and_tweak(fpe: Optional[dict]) -> Tuple[str, str]:
    """The key and tweak in a policy's ``fpe`` object. Raises ``ValueError`` if they cannot be used."""
    key, tweak = _setting(fpe, "fpe", "key"), _setting(fpe, "fpe", "tweak")
    _aes_key(key, "fpe key")
    _fpe_tweak(tweak)
    return key, tweak


# --- AES-GCM ------------------------------------------------------------------


def encrypt(value: str, key: str) -> str:
    """Encrypts *value* with AES-GCM and returns the Base64 of the nonce, ciphertext, and tag.

    *key* is a 128-, 192-, or 256-bit key in hexadecimal. The nonce is random, so
    encrypting a value twice gives different results.
    """
    _, _, _, AESGCM = _cryptography()
    nonce = os.urandom(_GCM_NONCE_LENGTH)
    data = AESGCM(_aes_key(key, "crypto key")).encrypt(nonce, value.encode("utf-8"), None)
    return base64.b64encode(nonce + data).decode("ascii")


def decrypt(value: str, key: str) -> str:
    """Decrypts a value from :func:`encrypt` or a ``CRYPTO_REPLACE`` replacement.

    The ``{{`` and ``}}`` around a replacement are optional. Raises ``ValueError``
    if the key is wrong or the value was changed.
    """
    _, _, _, AESGCM = _cryptography()
    from cryptography.exceptions import InvalidTag

    aes_key = _aes_key(key, "crypto key")
    if value.startswith("{{") and value.endswith("}}"):
        value = value[2:-2]
    try:
        data = base64.b64decode(value, validate=True)
    except ValueError:
        raise ValueError("The encrypted value is not valid Base64.") from None
    if len(data) < _GCM_NONCE_LENGTH + _GCM_TAG_LENGTH:
        raise ValueError("The encrypted value is too short.")
    try:
        plain = AESGCM(aes_key).decrypt(data[:_GCM_NONCE_LENGTH], data[_GCM_NONCE_LENGTH:], None)
    except InvalidTag:
        raise ValueError("The value could not be decrypted: the key is wrong or the value was changed.") from None
    return plain.decode("utf-8")


# --- Format-preserving encryption ---------------------------------------------


def format_preserving_encrypt(value: str, key: str, tweak: str) -> str:
    """Encrypts *value*, keeping its format.

    Digits stay digits, letters stay letters in the same case, and every other
    character stays as it is. *key* and *tweak* are in hexadecimal.

    Raises :class:`FormatPreservingEncryptionError` if the value has a letter or
    digit outside ASCII, or its letters and digits allow fewer than a million
    values or more than 10^56.
    """
    return _format_preserving(value, key, tweak, True)


def format_preserving_decrypt(value: str, key: str, tweak: str) -> str:
    """Reverses :func:`format_preserving_encrypt`, given the same key and tweak.

    A wrong key or tweak gives a wrong value, not an error.
    """
    return _format_preserving(value, key, tweak, False)


def _base(c: str) -> int:
    """10 for a digit, 26 for a letter, or 0 for a character that is kept."""
    if "0" <= c <= "9":
        return 10
    if "a" <= c <= "z" or "A" <= c <= "Z":
        return 26
    # Letters, combining marks, and digits of other scripts.
    if ord(c) > 127 and (unicodedata.category(c)[0] in "LM" or unicodedata.category(c) in ("Nd", "Nl")):
        raise FormatPreservingEncryptionError(
            "The value has a letter or digit outside ASCII, which format-preserving encryption does not support."
        )
    return 0


def _format_preserving(value: str, key: str, tweak: str, encrypting: bool) -> str:
    key_bytes, tweak_bytes = _aes_key(key, "fpe key"), _fpe_tweak(tweak)

    # The letters and digits are read as one number, in base 10 at each digit and 26 at each letter.
    bases: List[int] = [_base(c) for c in value]
    domain, number = 1, 0
    for c, base in zip(value, bases):
        if base:
            domain *= base
            number = number * base + (int(c) if base == 10 else ord(c.lower()) - ord("a"))

    width = len(str(domain - 1))
    if domain < _FPE_MIN_DOMAIN or width > _FPE_MAX_DIGITS:
        raise FormatPreservingEncryptionError(
            "The value has too few or too many letters and digits for format-preserving encryption, "
            f"which needs at least a million possible values and at most 10^{_FPE_MAX_DIGITS}."
        )

    # Repeat until the result is a number the value's pattern can hold (cycle walking).
    ff3 = _FF3(key_bytes, tweak_bytes)
    while True:
        number = int(ff3.apply(str(number).zfill(width), encrypting))
        if number < domain:
            break

    result = list(value)
    for i in range(len(value) - 1, -1, -1):
        if bases[i]:
            number, digit = divmod(number, bases[i])
            if bases[i] == 10:
                result[i] = str(digit)
            else:
                result[i] = chr(ord("a" if value[i].islower() else "A") + digit)
    return "".join(result)


class _FF3:
    """FF3 (NIST SP 800-38G) in radix 10: FF3-1 with a 56-bit tweak, or FF3 with a 64-bit one."""

    def __init__(self, key: bytes, tweak: bytes) -> None:
        Cipher, algorithms, modes, _ = _cryptography()
        # FF3 is defined on one AES block at a time, so this is not ECB over a message.
        self._aes = Cipher(algorithms.AES(key[::-1]), modes.ECB())  # noqa: S305
        if len(tweak) == 7:
            tweak = tweak[:3] + bytes([tweak[3] & 0xF0]) + tweak[4:7] + bytes([(tweak[3] & 0x0F) << 4])
        self._left, self._right = tweak[:4], tweak[4:]

    def _round(self, i: int, half: int) -> int:
        w = self._right if i % 2 == 0 else self._left
        block = w[:3] + bytes([w[3] ^ i]) + half.to_bytes(12, "big")
        encryptor = self._aes.encryptor()
        return int.from_bytes(encryptor.update(block[::-1]) + encryptor.finalize(), "little")

    def apply(self, digits: str, encrypting: bool) -> str:
        """Encrypts or decrypts a string of 6 to 56 digits."""
        u = (len(digits) + 1) // 2
        v = len(digits) - u
        # FF3 reads each half with its least significant digit first.
        a, b = int(digits[:u][::-1]), int(digits[u:][::-1])
        if encrypting:
            for i in range(_FF3_ROUNDS):
                a, b = b, (a + self._round(i, b)) % 10 ** (u if i % 2 == 0 else v)
        else:
            for i in reversed(range(_FF3_ROUNDS)):
                a, b = (b - self._round(i, a)) % 10 ** (u if i % 2 == 0 else v), a
        return str(a).zfill(u)[::-1] + str(b).zfill(v)[::-1]
