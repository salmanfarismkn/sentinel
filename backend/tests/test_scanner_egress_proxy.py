import pytest

from app.scanner_egress_proxy import build_squid_config


def test_squid_config_limits_sources_domains_and_ports() -> None:
    config = build_squid_config(
        "ghcr.io,auth.docker.io,ghcr.io",
        "172.30.240.0/24",
    )

    assert "acl scanner_clients src 172.30.240.0/24" in config
    assert "acl allowed_registry_domains dstdomain .auth.docker.io .ghcr.io" in config
    assert "http_access deny CONNECT !SSL_ports" in config
    assert "http_access deny !CONNECT" in config
    assert "http_access deny private_networks" in config
    assert config.index("http_access deny all") < config.index("cache deny all")


@pytest.mark.parametrize(
    ("domains", "subnet"),
    [
        ("", "172.30.240.0/24"),
        ("ghcr.io,*.example.com", "172.30.240.0/24"),
        ("127.0.0.1", "172.30.240.0/24"),
        ("com", "172.30.240.0/24"),
        ("ghcr.io", "172.30.240.0/24,10.0.0.0/8"),
        ("ghcr.io", "2001:db8::/64"),
        ("ghcr.io", "0.0.0.0/0"),
        ("ghcr.io", "172.16.0.0/12"),
    ],
)
def test_squid_config_rejects_invalid_allowlist(
    domains: str,
    subnet: str,
) -> None:
    with pytest.raises(ValueError):
        build_squid_config(domains, subnet)
