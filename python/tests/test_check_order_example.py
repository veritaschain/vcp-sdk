"""Exercise the one-order example with the same package as the SDK test suite."""

import runpy
from pathlib import Path

import pytest


def test_check_order_example(capsys: pytest.CaptureFixture[str]) -> None:
    """Check the three documented cases while allowing extra cases at the end."""
    example = Path(__file__).resolve().parents[2] / "examples" / "check_order.py"
    runpy.run_path(str(example), run_name="__main__")
    lines = [" ".join(line.split()) for line in capsys.readouterr().out.splitlines()]
    expected = [
        "Original 151.230 VALID",
        "Edited 151.231 INVALID",
        "event_hash HASH_MISMATCH",
        "signature SIGNATURE_MISMATCH",
        "No trusted key 151.230 INDETERMINATE",
        "signature KEY_NOT_ESTABLISHED",
    ]
    assert lines[: len(expected)] == expected
