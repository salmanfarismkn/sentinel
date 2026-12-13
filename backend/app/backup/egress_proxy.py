import ipaddress
import os
import re
import select
import socket
import socketserver
import sys
import threading
from urllib.parse import urlsplit


_B2_HOST = re.compile(
    r"^s3\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.backblazeb2\.com$"
)
_MAX_HEADER_BYTES = 8192
_CONNECT_TIMEOUT_SECONDS = 10
_IDLE_TIMEOUT_SECONDS = 300
_MAX_CONNECTIONS = 32
_DEFAULT_PORT = 3128


def validate_b2_repository_host(repository: str, allowed_host: str) -> str:
    host = allowed_host.strip().lower().rstrip(".")
    if not _B2_HOST.fullmatch(host):
        raise ValueError("Invalid B2 S3 endpoint host")

    if not repository.startswith("s3:"):
        raise ValueError("Repository must use the Restic S3 backend")
    try:
        endpoint = urlsplit(repository[3:])
        port = endpoint.port
    except ValueError as error:
        raise ValueError("Invalid B2 repository endpoint") from error
    if (
        endpoint.scheme != "https"
        or endpoint.hostname is None
        or endpoint.hostname.lower().rstrip(".") != host
        or port not in (None, 443)
        or endpoint.username is not None
        or endpoint.password is not None
        or endpoint.query
        or endpoint.fragment
        or len(endpoint.path.strip("/").split("/")) < 2
    ):
        raise ValueError("Repository endpoint does not match the allowed B2 host")
    return host


def _is_allowed_connect_authority(authority: str, allowed_host: str) -> bool:
    if any(character.isspace() for character in authority):
        return False
    host, separator, port = authority.rpartition(":")
    return (
        bool(separator)
        and port == "443"
        and host.lower().rstrip(".") == allowed_host
        and "/" not in host
        and "@" not in host
        and "[" not in host
        and "]" not in host
    )


def _connect_public_host(host: str) -> socket.socket:
    last_error: OSError | None = None
    for family, socktype, protocol, _, address in socket.getaddrinfo(
        host,
        443,
        type=socket.SOCK_STREAM,
    ):
        try:
            if not ipaddress.ip_address(address[0]).is_global:
                continue
        except ValueError:
            continue
        upstream = socket.socket(family, socktype, protocol)
        upstream.settimeout(_CONNECT_TIMEOUT_SECONDS)
        try:
            upstream.connect(address)
            return upstream
        except OSError as error:
            last_error = error
            upstream.close()
    if last_error is not None:
        raise last_error
    raise OSError("Allowed endpoint did not resolve to a public address")


class _ConnectHandler(socketserver.BaseRequestHandler):
    server: "_EgressProxyServer"

    def _respond(self, status: int, reason: str) -> None:
        response = (
            f"HTTP/1.1 {status} {reason}\r\n"
            "Connection: close\r\n"
            "Content-Length: 0\r\n\r\n"
        )
        self.request.sendall(response.encode("ascii"))

    def _read_header(self) -> tuple[bytes, bytes] | None:
        request = bytearray()
        while b"\r\n\r\n" not in request:
            if len(request) >= _MAX_HEADER_BYTES:
                self._respond(431, "Request Header Fields Too Large")
                return None
            chunk = self.request.recv(
                min(1024, _MAX_HEADER_BYTES - len(request))
            )
            if not chunk:
                return None
            request.extend(chunk)
        header, _, pending = bytes(request).partition(b"\r\n\r\n")
        return header, pending

    def _relay(self, upstream: socket.socket) -> None:
        self.request.settimeout(_IDLE_TIMEOUT_SECONDS)
        upstream.settimeout(_IDLE_TIMEOUT_SECONDS)
        while True:
            readable, _, exceptional = select.select(
                [self.request, upstream],
                [],
                [self.request, upstream],
                _IDLE_TIMEOUT_SECONDS,
            )
            if exceptional or not readable:
                return
            for source in readable:
                destination = upstream if source is self.request else self.request
                data = source.recv(65536)
                if not data:
                    return
                destination.sendall(data)

    def handle(self) -> None:
        self.request.settimeout(_CONNECT_TIMEOUT_SECONDS)
        try:
            parsed = self._read_header()
            if parsed is None:
                return
            header, pending = parsed
            request_line = header.split(b"\r\n", 1)[0].decode("ascii")
            parts = request_line.split()
            if len(parts) != 3 or parts[2] not in ("HTTP/1.0", "HTTP/1.1"):
                self._respond(400, "Bad Request")
                return
            if parts[0] != "CONNECT":
                self._respond(405, "Method Not Allowed")
                return
            if not _is_allowed_connect_authority(
                parts[1],
                self.server.allowed_host,
            ):
                self._respond(403, "Forbidden")
                return
            with _connect_public_host(self.server.allowed_host) as upstream:
                self.request.sendall(
                    b"HTTP/1.1 200 Connection Established\r\n\r\n"
                )
                if pending:
                    upstream.sendall(pending)
                self._relay(upstream)
        except (OSError, UnicodeDecodeError, ValueError):
            return


class _EgressProxyServer(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 64

    def __init__(self, address: tuple[str, int], allowed_host: str) -> None:
        self.allowed_host = allowed_host
        self._slots = threading.BoundedSemaphore(_MAX_CONNECTIONS)
        super().__init__(address, _ConnectHandler)

    def process_request(self, request, client_address) -> None:
        if not self._slots.acquire(blocking=False):
            request.close()
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            self._slots.release()
            raise

    def process_request_thread(self, request, client_address) -> None:
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()


def _port_from_env() -> int:
    try:
        port = int(os.environ.get("BACKUP_EGRESS_PROXY_PORT", _DEFAULT_PORT))
    except ValueError as error:
        raise ValueError("Invalid egress proxy port") from error
    if not 1 <= port <= 65535:
        raise ValueError("Invalid egress proxy port")
    return port


def _health_check(port: int) -> int:
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=2):
            return 0
    except OSError:
        return 1


def main(argv: list[str] | None = None) -> int:
    arguments = sys.argv[1:] if argv is None else argv
    try:
        port = _port_from_env()
    except ValueError:
        return 2
    if arguments == ["--health"]:
        return _health_check(port)
    if arguments:
        return 2

    try:
        allowed_host = validate_b2_repository_host(
            os.environ.get("RESTIC_REPOSITORY", ""),
            os.environ.get("BACKUP_EGRESS_ALLOWED_HOST", ""),
        )
    except ValueError:
        print("backup_egress_proxy_configuration_invalid", file=sys.stderr)
        return 2

    with _EgressProxyServer(("0.0.0.0", port), allowed_host) as server:
        try:
            server.serve_forever(poll_interval=0.5)
        except KeyboardInterrupt:
            return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
