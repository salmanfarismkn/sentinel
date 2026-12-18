import ipaddress
import os
import re
import sys
from pathlib import Path

_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)"
    r"(?:\.(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))*$"
)


def build_squid_config(allowed_domains: str, client_subnet: str) -> str:
    domains = [domain.strip().lower().rstrip(".") for domain in allowed_domains.split(",")]
    if not domains or len(domains) > 100 or any(not domain for domain in domains):
        raise ValueError("scanner egress domain allowlist is invalid")
    if any(
        not _DOMAIN_RE.fullmatch(domain)
        or "." not in domain
        or _is_ip_address(domain)
        for domain in domains
    ):
        raise ValueError("scanner egress domain allowlist is invalid")
    try:
        network = ipaddress.ip_network(client_subnet, strict=True)
    except ValueError as error:
        raise ValueError("scanner egress client subnet is invalid") from error
    if (
        network.version != 4
        or not network.is_private
        or not 16 <= network.prefixlen <= 28
    ):
        raise ValueError("scanner egress client subnet is invalid")

    domain_acl = " ".join(f".{domain}" for domain in sorted(set(domains)))
    return "\n".join(
        (
            "visible_hostname sentinel-scanner-egress",
            "http_port 3128",
            f"acl scanner_clients src {network}",
            "acl CONNECT method CONNECT",
            "acl SSL_ports port 443",
            "acl Safe_ports port 443",
            "acl private_networks dst 0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 "
            "127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 "
            "192.168.0.0/16 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4 "
            "::/128 ::1/128 fc00::/7 fe80::/10 ff00::/8",
            "acl allowed_registry_domains dstdomain " + domain_acl,
            "http_access deny !scanner_clients",
            "http_access deny !Safe_ports",
            "http_access deny CONNECT !SSL_ports",
            "http_access deny !CONNECT",
            "http_access deny private_networks",
            "http_access allow allowed_registry_domains",
            "http_access deny all",
            "cache deny all",
            "access_log stdio:/dev/stdout",
            "cache_log /dev/stderr",
            "pid_filename /tmp/squid.pid",
            "coredump_dir /tmp",
            "",
        )
    )


def _is_ip_address(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
    except ValueError:
        return False
    return True


def main() -> None:
    config = build_squid_config(
        os.environ.get("SENTINEL_SCANNER_EGRESS_ALLOWED_DOMAINS", ""),
        os.environ.get("SENTINEL_SCANNER_EGRESS_CLIENT_SUBNET", ""),
    )
    config_path = Path("/tmp/squid.conf")
    config_path.write_text(config, encoding="ascii")
    config_path.chmod(0o600)
    os.execv("/usr/sbin/squid", ["squid", "-N", "-f", str(config_path)])


if __name__ == "__main__":
    main()
