from datetime import date

import pytest

from vpe.synth.profile import parse_published_date


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        ("2005-05-16", date(2005, 5, 16)),
        ("2026-12-20T10:30:00Z", date(2026, 12, 20)),
        (date(2021, 12, 10), date(2021, 12, 10)),
        ("", None),
        (None, None),
        ("not-a-date", None),
    ],
)
def test_parse_published_date(value, expected):
    assert parse_published_date(value) == expected
