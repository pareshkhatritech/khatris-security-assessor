import pytest

from target_validator import (
    validate_target,
    TargetValidationError,
)


@pytest.mark.parametrize(
    "target",
    [
        "https://example.com",
        "http://example.com:8080",
        "example.com",
    ],
)
def test_valid_targets(target):
    result = validate_target(target)
    assert result["hostname"]


@pytest.mark.parametrize(
    "target",
    [
        "",
        "ftp://example.com",
        "http://localhost",
        "http://127.0.0.1",
        "https://user:pass@example.com",
        "192.0.2.10",
    ],
)
def test_invalid_targets_are_rejected(target):
    with pytest.raises(TargetValidationError):
        validate_target(target)
