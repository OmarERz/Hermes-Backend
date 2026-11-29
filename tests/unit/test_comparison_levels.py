"""D-115: the reclassification matrix and the final levels of the findings without CVSS add up to every finding."""

from __future__ import annotations

from decimal import Decimal

from hypothesis import given
from hypothesis import strategies as st

from api.routes.models import ComparisonSummary
from core.views.common import LEVELS
from core.views.comparison import level_counts

D = Decimal


def test_findings_with_cvss_fill_the_matrix_and_the_rest_go_to_unrated() -> None:
    matrix, unrated = level_counts(
        [
            (D("9.8"), "critical"),
            (D("9.0"), "high"),  # CVSS critical, Hermes high
            (D("6.9"), "high"),  # CVSS medium, Hermes high
            (D("0.1"), "low"),
            (None, "high"),
            (None, "high"),
            (None, "low"),
        ]
    )
    assert matrix["critical"] == {"critical": 1, "high": 1, "medium": 0, "low": 0}
    assert matrix["medium"] == {"critical": 0, "high": 1, "medium": 0, "low": 0}
    assert matrix["low"] == {"critical": 0, "high": 0, "medium": 0, "low": 1}
    assert matrix["high"] == dict.fromkeys(LEVELS, 0)
    assert unrated == {"critical": 0, "high": 2, "medium": 0, "low": 1}


def test_no_findings_give_zero_counts_on_every_level() -> None:
    matrix, unrated = level_counts([])
    assert matrix == {row: dict.fromkeys(LEVELS, 0) for row in LEVELS}
    assert unrated == dict.fromkeys(LEVELS, 0)


def test_cvss_zero_and_unknown_final_levels_count_nowhere() -> None:
    matrix, unrated = level_counts([(D("0.0"), "low"), (None, "none"), (D("7.5"), "none")])
    assert sum(sum(row.values()) for row in matrix.values()) == 0
    assert sum(unrated.values()) == 0


_LEVEL = st.sampled_from(LEVELS)
_CVSS = st.one_of(st.none(), st.decimals(min_value=D("0.1"), max_value=D("10.0"), places=1))


@given(st.lists(st.tuples(_CVSS, _LEVEL), max_size=60))
def test_cvss_side_and_hermes_side_have_the_same_total(findings: list[tuple[Decimal | None, str]]) -> None:
    matrix, unrated = level_counts(findings)
    cvss_side = {row: sum(matrix[row].values()) for row in LEVELS} | {"unrated": sum(unrated.values())}
    hermes_side = {col: sum(matrix[row][col] for row in LEVELS) + unrated[col] for col in LEVELS}
    assert sum(cvss_side.values()) == sum(hermes_side.values()) == len(findings)
    assert hermes_side == {level: sum(1 for _c, f in findings if f == level) for level in LEVELS}
    assert cvss_side["unrated"] == sum(1 for c, _f in findings if c is None)


_OLDER: dict[str, object] = {
    "reclassification_matrix": {row: dict.fromkeys(LEVELS, 0) for row in LEVELS},
    "funnel": {},
    "reclassified_percent": "0.0",
    "hidden_criticals": 0,
    "avoided_noise": 0,
    "rank_correlation": "0.00",
}


def test_the_response_model_carries_the_unrated_levels() -> None:
    body = ComparisonSummary.model_validate(
        _OLDER | {"unrated_by_level": {"critical": 1, "high": 0, "medium": 2, "low": 0}}
    ).model_dump()
    assert body["unrated_by_level"] == {"critical": 1, "high": 0, "medium": 2, "low": 0}


def test_the_field_is_additive_and_optional_in_the_published_schema() -> None:
    # A response of a backend from before F18.10 (no `unrated_by_level`) still validates against the new schema.
    assert ComparisonSummary.model_validate(_OLDER).unrated_by_level == {}
    for mode in ("validation", "serialization"):
        schema = ComparisonSummary.model_json_schema(mode=mode)
        assert "unrated_by_level" in schema["properties"]
        assert "unrated_by_level" not in schema["required"]
