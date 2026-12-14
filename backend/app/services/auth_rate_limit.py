import hashlib
import hmac
import ipaddress
from collections.abc import Sequence

from fastapi import HTTPException, Request, status
from redis.exceptions import RedisError

from app.core import config
from app.services.auth import TokenConfigurationError, get_token_secret
from app.services.health import get_redis_client

_INCREMENT_WITH_EXPIRY = """
local count = redis.call("INCR", KEYS[1])
if count == 1 then
    redis.call("EXPIRE", KEYS[1], ARGV[1])
end
return count
"""


class AuthRateLimitUnavailable(Exception):
    pass


def _client_ip(request: Request) -> str:
    peer = request.client.host if request.client is not None else "unknown"
    try:
        peer_address = ipaddress.ip_address(peer)
    except ValueError:
        peer_address = None

    settings = config.get_settings()
    trusted_networks = [
        ipaddress.ip_network(cidr.strip(), strict=False)
        for cidr in settings.auth_trusted_proxy_cidrs.split(",")
        if cidr.strip()
    ]
    if peer_address is not None and any(
        peer_address in network for network in trusted_networks
    ):
        forwarded_for = request.headers.get("x-forwarded-for")
        if forwarded_for:
            candidate = forwarded_for.split(",", 1)[0].strip()
            try:
                return ipaddress.ip_address(candidate).compressed
            except ValueError:
                pass

    return peer_address.compressed if peer_address is not None else peer


def _key(action: str, scope: str, identifier: str) -> str:
    try:
        secret = get_token_secret().encode("utf-8")
    except TokenConfigurationError as error:
        raise AuthRateLimitUnavailable from error
    digest = hmac.new(
        secret,
        f"{action}:{scope}:{identifier.casefold()}".encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return f"sentinel:auth:rate-limit:{action}:{scope}:{digest}"


def _limits(action: str) -> Sequence[tuple[str, int, int]]:
    settings = config.get_settings()
    if action == "login":
        return (
            ("ip", settings.auth_login_ip_limit, settings.auth_login_window_seconds),
            (
                "account",
                settings.auth_login_account_limit,
                settings.auth_login_window_seconds,
            ),
        )
    if action == "registration":
        return (
            (
                "ip",
                settings.auth_registration_ip_limit,
                settings.auth_registration_window_seconds,
            ),
            (
                "account",
                settings.auth_registration_account_limit,
                settings.auth_registration_window_seconds,
            ),
        )
    raise ValueError("Unsupported authentication rate-limit action")


def enforce_auth_rate_limit(
    request: Request,
    *,
    action: str,
    account_identifier: str,
) -> None:
    client_ip = _client_ip(request)
    account = account_identifier.strip().casefold()
    try:
        for scope, limit, window_seconds in _limits(action):
            identifier = client_ip if scope == "ip" else account
            count = get_redis_client().eval(
                _INCREMENT_WITH_EXPIRY,
                1,
                _key(action, scope, identifier),
                window_seconds,
            )
            if count > limit:
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Too many authentication attempts; retry later",
                    headers={"Retry-After": str(window_seconds)},
                )
    except RedisError as error:
        raise AuthRateLimitUnavailable from error
