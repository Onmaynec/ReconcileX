"""Candidate index equivalence for broad/tolerant and equal-sum cases."""
from datetime import date, timedelta
from random import Random
from types import SimpleNamespace

import pytest
from app.service import _build_rule_indexes, _rule_candidates


@pytest.mark.parametrize("ref_required,tolerance", [(False, 0), (True, 0), (False, 5), (True, 5)])
def test_indexed_candidates_match_brute_force_with_growing_forbidden(ref_required, tolerance):
    rng = Random(914)
    day = date(2026, 1, 1)
    rows = [
        SimpleNamespace(id=i, account="A", currency="RUB", reference=rng.choice(["A", "B"]),
                        booked_date=day + timedelta(days=rng.randrange(90)),
                        amount_minor=rng.randrange(98, 103))
        for i in range(1000)
    ]
    rows.extend(SimpleNamespace(id=1000+i, account="A", currency="RUB", reference="A",
                                booked_date=day, amount_minor=100) for i in range(250))
    rule = {"require_reference": ref_required, "tolerance": tolerance, "window": 4}
    indexes = _build_rule_indexes(rows, [rule])
    forbidden = set()
    for iteration in range(200):
        record = rng.choice(rows)
        forbidden.update(r.id for r in rng.sample(rows, 10))
        expected = [r for r in rows if r.id not in forbidden
                    and r.account == record.account and r.currency == record.currency
                    and (not ref_required or r.reference == record.reference)
                    and abs(r.amount_minor - record.amount_minor) <= tolerance
                    and abs((r.booked_date - record.booked_date).days) <= rule["window"]]
        key = (lambda r: (r.amount_minor, r.booked_date, r.id)) if tolerance else (
            lambda r: (r.booked_date, r.id))
        assert _rule_candidates(indexes, record, rule, forbidden) == sorted(expected, key=key)[:11]


def test_narrow_date_window_ignores_large_equal_amount_bucket():
    rows = [SimpleNamespace(id=i, account="A", currency="RUB", reference="same",
                            booked_date=date(2026, 1, 1) + timedelta(days=i),
                            amount_minor=100) for i in range(8000)]
    rule = {"require_reference": False, "tolerance": 1, "window": 0}
    indexes = _build_rule_indexes(rows, [rule])
    assert _rule_candidates(indexes, rows[-1], rule, set()) == [rows[-1]]
    assert _rule_candidates(indexes, rows[-1], rule, {rows[-1].id}) == []
