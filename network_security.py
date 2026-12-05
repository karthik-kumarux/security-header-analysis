"""Header-only HTTPS requests with a public-destination policy."""

import http.client
import io
import ipaddress
import os
import re
import socket
import ssl
import time
from contextlib import contextmanager, nullcontext
from enum import Enum
from threading import Lock
from urllib.parse import quote, urlsplit, urlunsplit


ALLOWLIST_ENV = "SHA_ALLOWED_HOSTS"
DESTINATION_POLICY_ENV = "SHA_DESTINATION_POLICY"
HTTPS_PORT = 443
MAX_RESPONSE_HEADER_BYTES = 64 * 1024
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
ABSOLUTE_URL = re.compile(r"^[a-z][a-z0-9+.-]*://", re.IGNORECASE)
INVALID_ESCAPE = re.compile(r"%(?![a-f0-9]{2})", re.IGNORECASE)
# Cover version-dependent special-use ranges and Azure's platform virtual IP.
IPV4_SPECIAL = tuple(
    map(ipaddress.ip_network, ("192.0.0.0/24", "192.88.99.0/24", "168.63.129.16/32"))
)
IPV6_GLOBAL_UNICAST = ipaddress.ip_network("2000::/3")
IPV6_SPECIAL = tuple(map(ipaddress.ip_network, ("2001::/23", "2002::/16", "3fff::/20")))


class DestinationError(ValueError):
    """A safe diagnostic for a URL or destination rejected by policy."""


class DestinationPolicy(str, Enum):
    ALLOWLIST = "allowlist"
    PUBLIC = "public"


def parse_destination_policy(configured: object) -> DestinationPolicy:
    try:
        return DestinationPolicy(configured)
    except ValueError as error:
        raise DestinationError("Set SHA_DESTINATION_POLICY to 'allowlist' or 'public'.") from error


class ScanLimiter:
    """Share a single outbound scan slot and a minimum start interval."""

    def __init__(self, interval_seconds: float):
        self._slot = Lock()
        self._interval_seconds = interval_seconds
        self._next_start = float("-inf")

    @contextmanager
    def reserve(self):
        if not self._slot.acquire(blocking=False):
            raise DestinationError("A check is already running. Try again shortly.")
        try:
            now = time.monotonic()
            if now < self._next_start:
                raise DestinationError("Please wait a few seconds before checking again.")
            self._next_start = now + self._interval_seconds
            yield
        finally:
            self._slot.release()


DEMO_SCAN_LIMITER = ScanLimiter(interval_seconds=3.0)


def _dns_name(hostname):
    name = hostname.removesuffix(".").encode("idna").decode("ascii").lower()
    labels = name.split(".")
    if (
        len(name) > 253
        or len(labels) < 2
        or labels[-1].isdigit()
        or not all(DNS_LABEL.fullmatch(label) for label in labels)
    ):
        raise ValueError("Expected a DNS hostname")
    return name


def parse_allowlist(configured: str) -> frozenset[str]:
    if not isinstance(configured, str):
        raise DestinationError("Approved destinations must be configured as comma-separated hostnames.")
    try:
        return frozenset(_dns_name(item.strip()) for item in configured.split(",") if item.strip())
    except ValueError as error:
        raise DestinationError("Approved destinations are not configured correctly.") from error


def _validated_target(url):
    if len(url) > 4096 or any(
        char.isspace() or ord(char) < 32 or ord(char) == 127 or char == "\\"
        for char in url
    ):
        raise DestinationError("Enter a valid HTTPS URL.")

    try:
        parsed = urlsplit(url if ABSOLUTE_URL.match(url) else f"https://{url}")
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or any(char in parsed.netloc for char in "@[]")
            or parsed.netloc.endswith(":")
            or parsed.port not in (None, HTTPS_PORT)
            or INVALID_ESCAPE.search(parsed.path)
            or INVALID_ESCAPE.search(parsed.query)
        ):
            raise ValueError("Unsupported HTTPS URL")
        hostname = _dns_name(parsed.hostname)
        path = quote(parsed.path or "/", safe="/%:@!$&'()*+,;=")
        query = quote(parsed.query, safe="/%?:@!$&'()*+,;=[]")
    except ValueError as error:
        raise DestinationError("Enter a valid HTTPS URL on port 443 without credentials.") from error

    request_target = urlunsplit(("", "", path, query, ""))
    normalized_url = urlunsplit(("https", hostname, path, query, ""))
    return hostname, request_target, normalized_url


def _public_address(address):
    if not address.is_global or address.is_multicast or address.is_reserved:
        return False
    if address.version == 4:
        return not any(address in network for network in IPV4_SPECIAL)
    return address in IPV6_GLOBAL_UNICAST and not any(
        address in network for network in IPV6_SPECIAL
    )


def _resolve_destination(hostname):
    # Resolve the absolute DNS name so a system search suffix cannot change the target.
    answers = socket.getaddrinfo(
        f"{hostname}.", HTTPS_PORT, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
    )
    endpoints = []
    for family, _, _, _, sockaddr in answers:
        if family not in (socket.AF_INET, socket.AF_INET6):
            raise DestinationError("The destination did not resolve to a public address.")
        address = ipaddress.ip_address(sockaddr[0])
        is_ipv6 = family == socket.AF_INET6
        if (
            address.version != (6 if is_ipv6 else 4)
            or not _public_address(address)
            or (is_ipv6 and (address.scope_id or sockaddr[3]))
        ):
            raise DestinationError("The destination did not resolve to a public address.")
        if family == socket.AF_INET:
            endpoint = (str(address), HTTPS_PORT)
        else:
            endpoint = (str(address), HTTPS_PORT, 0, 0)
        endpoints.append((family, endpoint))
    if not endpoints:
        raise DestinationError("The destination could not be resolved.")
    return tuple(dict.fromkeys(endpoints))


class _HeaderReader(io.RawIOBase):
    def __init__(self, connection, timeout):
        self.source = None
        self.connection = connection
        self.source = connection.makefile("rb", buffering=0)
        self.remaining_bytes = MAX_RESPONSE_HEADER_BYTES
        self.deadline = time.monotonic() + timeout

    def makefile(self, mode):
        return io.BufferedReader(self)

    def readable(self):
        return True

    def readinto(self, buffer):
        if self.remaining_bytes == 0:
            raise http.client.HTTPException("Response headers exceed the byte limit")
        remaining_time = self.deadline - time.monotonic()
        if remaining_time <= 0:
            raise TimeoutError("Response header time limit reached")
        self.connection.settimeout(remaining_time)
        count = self.source.readinto(memoryview(buffer)[:self.remaining_bytes])
        if count:
            self.remaining_bytes -= count
        return count

    def close(self):
        if self.closed:
            return
        try:
            if self.source is not None:
                self.source.close()
        finally:
            super().close()


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, hostname, endpoints, timeout):
        super().__init__(hostname, timeout=timeout, context=ssl.create_default_context())
        self.endpoints = endpoints

    def response_class(self, sock, *args, **kwargs):
        return http.client.HTTPResponse(_HeaderReader(sock, self.timeout), *args, **kwargs)

    def connect(self):
        deadline = time.monotonic() + self.timeout
        last_error = None
        for family, endpoint in self.endpoints:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("Connection time limit reached")
            # The socket receives only a validated numeric address. TLS uses the DNS name.
            connection = socket.socket(family, socket.SOCK_STREAM, socket.IPPROTO_TCP)
            try:
                connection.settimeout(remaining)
                connection.connect(endpoint)
            except OSError as error:
                connection.close()
                last_error = error
                continue
            try:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("TLS connection time limit reached")
                connection.settimeout(remaining)
                self.sock = self._context.wrap_socket(connection, server_hostname=self.host)
                self.sock.settimeout(self.timeout)
            except BaseException:
                connection.close()
                raise
            return
        if last_error is not None:
            raise last_error
        raise OSError("No address available for the connection")


def fetch_headers(
    url: str,
    timeout: int = 10,
    *,
    destination_policy: DestinationPolicy = DestinationPolicy.ALLOWLIST,
    allowed_hosts: frozenset[str] | None = None,
    limiter: ScanLimiter | None = None,
) -> dict:
    result = {
        "url": url,
        "status_code": None,
        "headers": {},
        "redirect_chain": [],
        "response_time_ms": 0.0,
        "error": None,
    }

    started = time.monotonic()
    try:
        policy = parse_destination_policy(destination_policy)
        hostname, request_target, result["url"] = _validated_target(url)
        if policy is DestinationPolicy.ALLOWLIST:
            if allowed_hosts is None:
                allowed_hosts = parse_allowlist(os.environ.get(ALLOWLIST_ENV, ""))
            if not allowed_hosts:
                raise DestinationError("No scan destinations are configured.")
            if hostname not in allowed_hosts:
                raise DestinationError("That hostname is not an approved scan destination.")
        with (limiter.reserve() if limiter is not None else nullcontext()):
            endpoints = _resolve_destination(hostname)
            connection = _PinnedHTTPSConnection(hostname, endpoints, timeout)
            try:
                connection.request("GET", request_target, headers={"Connection": "close"})
                # http.client returns 3xx responses directly and reads only their headers here.
                with connection.getresponse() as response:
                    headers = {}
                    for name, value in response.getheaders():
                        name = name.lower()
                        headers[name] = f"{headers[name]}, {value}" if name in headers else value
                    result["headers"] = headers
                    result["status_code"] = response.status
            finally:
                connection.close()
        result["response_time_ms"] = (time.monotonic() - started) * 1000
    except DestinationError as error:
        result["error"] = str(error)
    except ssl.SSLError:
        result["error"] = "A verified TLS connection could not be established."
    except TimeoutError:
        result["error"] = "The destination did not respond within the configured timeout."
    except socket.gaierror:
        result["error"] = "The destination could not be resolved."
    except (OSError, http.client.HTTPException):
        result["error"] = "The destination could not be reached or returned an invalid response."
    return result
