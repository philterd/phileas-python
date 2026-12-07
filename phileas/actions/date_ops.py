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
"""Date parsing helpers shared by the SHIFT, TRUNCATE_TO_YEAR and RELATIVE actions."""

from __future__ import annotations

import calendar
import random
import re
from datetime import date, timedelta
from typing import Optional

_MONTH_NAMES = [
    "January", "February", "March", "April", "May", "June",
    "July", "August", "September", "October", "November", "December",
]
# Spelled out or abbreviated to three letters (Sept for September too), as the date filter detects.
_MONTHS = (
    r"jan(?:uary)?|feb(?:ruary)?|mar(?:ch)?|apr(?:il)?|may|june?|july?"
    r"|aug(?:ust)?|sep(?:tember|t)?|oct(?:ober)?|nov(?:ember)?|dec(?:ember)?"
)

_RE_NUMERIC = re.compile(r"(0?[1-9]|1[0-2])([\/\-])(0?[1-9]|[12]\d|3[01])\2((19|20)\d{2})")
_RE_ISO = re.compile(r"((19|20)\d{2})-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])")
_RE_MONTH_DAY_YEAR = re.compile(
    rf"(?P<month>{_MONTHS})(?P<period>\.?)\s+(?P<day>0?[1-9]|[12]\d|3[01]),?\s+(?P<year>(19|20)\d{{2}})",
    re.IGNORECASE,
)
_RE_DAY_MONTH_YEAR = re.compile(
    rf"(?P<day>0?[1-9]|[12]\d|3[01])\s+(?P<month>{_MONTHS})(?P<period>\.?)\s+(?P<year>(19|20)\d{{2}})",
    re.IGNORECASE,
)


def _month_number(name: str) -> int:
    """The month (1-12) of a spelled-out or abbreviated month name."""
    prefix = name[:3].lower()
    return next(i + 1 for i, m in enumerate(_MONTH_NAMES) if m.lower().startswith(prefix))


def _month_text(original: str, month: int) -> str:
    """Another month's name, written the way *original* was, as in Phileas (Java).

    It is abbreviated to three letters if *original* was (May counts as spelled out and Sept as
    abbreviated), and upper or lower case if *original* was.
    """
    abbreviated = (len(original) == 3 and original.lower() != "may") or original.lower() == "sept"
    name = _MONTH_NAMES[month - 1][:3] if abbreviated else _MONTH_NAMES[month - 1]
    if original == original.upper():
        return name.upper()
    if original == original.lower():
        return name.lower()
    return name


def _month_like(original: str, month: int) -> str:
    """The month as written in *original* when it is unchanged, otherwise :func:`_month_text`."""
    return original if _month_number(original) == month else _month_text(original, month)


def parse_date(token: str) -> Optional[date]:
    """Parses *token* as a date in any supported format, or returns None."""
    try:
        return _parse_strict(token)
    except ValueError:
        # Shaped like a date but not a real one, e.g. 02/31/2020.
        return None


def _parse_strict(token: str) -> Optional[date]:
    m = _RE_NUMERIC.fullmatch(token)
    if m:
        return date(int(m.group(4)), int(m.group(1)), int(m.group(3)))
    m = _RE_ISO.fullmatch(token)
    if m:
        return date(int(m.group(1)), int(m.group(3)), int(m.group(4)))
    m = _RE_MONTH_DAY_YEAR.fullmatch(token) or _RE_DAY_MONTH_YEAR.fullmatch(token)
    if m:
        return date(int(m.group("year")), _month_number(m.group("month")), int(m.group("day")))
    return None


def _shift_value(dt: date, years: int, months: int, days: int) -> date:
    total_months = dt.month + months
    new_year = dt.year + years + (total_months - 1) // 12
    new_month = (total_months - 1) % 12 + 1
    max_day = calendar.monthrange(new_year, new_month)[1]
    shifted = date(new_year, new_month, min(dt.day, max_day))
    return shifted + timedelta(days=days)


def shift_date(token: str, years: int, months: int, days: int) -> Optional[str]:
    """Shifts a recognized date by the offsets, preserving its input format.

    Output dates are always zero-padded (e.g. ``01/05/2020``). Returns None for
    unrecognized input.
    """
    try:
        return _shift_strict(token, years, months, days)
    except (ValueError, OverflowError):
        return None


def _shift_strict(token: str, years: int, months: int, days: int) -> Optional[str]:
    m = _RE_NUMERIC.fullmatch(token)
    if m:
        sep = m.group(2)
        dt = date(int(m.group(4)), int(m.group(1)), int(m.group(3)))
        shifted = _shift_value(dt, years, months, days)
        return f"{shifted.month:02d}{sep}{shifted.day:02d}{sep}{shifted.year}"

    m = _RE_ISO.fullmatch(token)
    if m:
        dt = date(int(m.group(1)), int(m.group(3)), int(m.group(4)))
        return _shift_value(dt, years, months, days).isoformat()

    m = _RE_MONTH_DAY_YEAR.fullmatch(token)
    if m:
        dt = date(int(m.group("year")), _month_number(m.group("month")), int(m.group("day")))
        shifted = _shift_value(dt, years, months, days)
        month = _month_like(m.group("month"), shifted.month) + m.group("period")
        comma = "," if "," in token else ""
        return f"{month} {shifted.day}{comma} {shifted.year}"

    m = _RE_DAY_MONTH_YEAR.fullmatch(token)
    if m:
        dt = date(int(m.group("year")), _month_number(m.group("month")), int(m.group("day")))
        shifted = _shift_value(dt, years, months, days)
        month = _month_like(m.group("month"), shifted.month) + m.group("period")
        return f"{shifted.day} {month} {shifted.year}"

    return None


# The fewest days a random shift moves a date.
MIN_RANDOM_SHIFT_DAYS = 30

_RANDOM = random.SystemRandom()


def random_shift_days(dt: date) -> int:
    """Draws a random shift for *dt*, in days.

    As in Phileas (Java), the date is moved forward by 1 to 29 days and 1 to 11
    months and back by 1 or 2 years, in that order. A draw that moves it by fewer
    than ``MIN_RANDOM_SHIFT_DAYS`` days is drawn again: the amounts can nearly
    cancel, and 29 days and 11 months forward and a year back leave 2021-02-28
    unchanged.
    """
    while True:
        shifted = dt + timedelta(days=_RANDOM.randint(1, 29))
        shifted = _shift_value(shifted, 0, _RANDOM.randint(1, 11), 0)
        shifted = _shift_value(shifted, -_RANDOM.randint(1, 2), 0, 0)
        days = (shifted - dt).days
        if abs(days) >= MIN_RANDOM_SHIFT_DAYS:
            return days


def truncate_to_year(token: str) -> Optional[str]:
    """Returns the four-digit year of a recognized date, else None."""
    dt = parse_date(token)
    return str(dt.year) if dt is not None else None


def _period(start: date, end: date) -> tuple:
    """(years, months, days) from *start* to *end*, as java.time.Period.between.

    Every component is negative when *end* is before *start*.
    """
    total_months = (end.year * 12 + end.month) - (start.year * 12 + start.month)
    days = end.day - start.day
    if total_months > 0 and days < 0:
        total_months -= 1
        days = (end - _shift_value(start, 0, total_months, 0)).days
    elif total_months < 0 and days > 0:
        total_months += 1
        days -= calendar.monthrange(end.year, end.month)[1]
    sign = -1 if total_months < 0 else 1
    years, months = divmod(abs(total_months), 12)
    return sign * years, sign * months, days


def _readable(years: int, months: int, days: int) -> str:
    # Half a month or more rounds up. Future periods have days <= 0, so they
    # never round, as in the Java engine.
    years, months = abs(years), abs(months)
    if days >= 15:
        months += 1
    return f"{years} years {months} months" if years else f"{months} months"


def relative_date(token: str, today: date, future_dates: bool) -> Optional[str]:
    """Expresses a recognized date relative to *today*, e.g. ``3 months ago``.

    A future date becomes ``in 3 months`` when *future_dates* is set. Returns
    None for unrecognized input or a future date that is not allowed.
    """
    dt = parse_date(token)
    if dt is None:
        return None
    period = _period(dt, today)
    if dt <= today:
        return f"{_readable(*period)} ago"
    if future_dates:
        return f"in {_readable(*period)}"
    return None
