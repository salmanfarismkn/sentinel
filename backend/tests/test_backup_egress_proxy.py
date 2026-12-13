import pytest

from app.backup.egress_proxy import (
    _is_allowed_connect_authority,
    validate_b2_repository_host,
)


REPOSITORY = (
    "s3:https://s3.us-east-005.backblazeb2.com/"
    "my-sentinel-backup-test/sentinel-test-restic"
)
ALLOWED_HOST = "s3.us-east-005.backblazeb2.com"


def test_repository_endpoint_must_match_exact_allowlisted_b2_host() -> None:
    assert validate_b2_repository_host(REPOSITORY, ALLOWED_HOST) == ALLOWED_HOST

    with pytest.raises(ValueError):
        validate_b2_repository_host(
            REPOSITORY,
            "s3.us-west-001.backblazeb2.com",
        )


@pytest.mark.parametrize(
    "repository",
    [
        "s3:http://s3.us-east-005.backblazeb2.com/bucket/prefix",
        "s3:https://s3.us-east-005.backblazeb2.com:444/bucket/prefix",
        "s3:https://user:password@s3.us-east-005.backblazeb2.com/bucket/prefix",
        "s3:https://s3.amazonaws.com/bucket/prefix",
    ],
)
def test_repository_endpoint_rejects_non_https_or_non_b2_urls(
    repository: str,
) -> None:
    with pytest.raises(ValueError):
        validate_b2_repository_host(repository, ALLOWED_HOST)


@pytest.mark.parametrize(
    ("authority", "expected"),
    [
        ("s3.us-east-005.backblazeb2.com:443", True),
        ("S3.US-EAST-005.BACKBLAZEB2.COM:443", True),
        ("s3.us-east-005.backblazeb2.com:80", False),
        ("s3.us-west-001.backblazeb2.com:443", False),
        ("s3.us-east-005.backblazeb2.com.evil.example:443", False),
        ("user@s3.us-east-005.backblazeb2.com:443", False),
        ("s3.us-east-005.backblazeb2.com:443/path", False),
    ],
)
def test_proxy_only_allows_connect_to_exact_host_on_tls_port(
    authority: str,
    expected: bool,
) -> None:
    assert _is_allowed_connect_authority(authority, ALLOWED_HOST) is expected
