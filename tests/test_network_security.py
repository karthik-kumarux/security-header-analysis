import io
import os
import socket
import ssl
import unittest
from contextlib import ExitStack
from unittest.mock import Mock, patch

import network_security


HOST = "approved.example"
PUBLIC_HOST = "public.example"
PUBLIC_IPV4 = "93.184.216.34"
PUBLIC_IPV6 = "2600::1"


def dns_answer(address, family=socket.AF_INET):
    endpoint = (address, 443, 0, 0) if family == socket.AF_INET6 else (address, 443)
    return (family, socket.SOCK_STREAM, socket.IPPROTO_TCP, "", endpoint)


class HeadersOnlyStream(io.BytesIO):
    bytes_received = 0

    def read(self, *args, **kwargs):
        raise AssertionError("The response body must not be read")

    def readinto(self, buffer):
        count = super().readinto(buffer)
        self.bytes_received += count
        return count


class FetchHeadersTests(unittest.TestCase):
    def setUp(self):
        resources = ExitStack()
        self.addCleanup(resources.close)
        resources.enter_context(patch.dict(os.environ, {
            network_security.ALLOWLIST_ENV: HOST,
            "HTTPS_PROXY": "http://proxy.example:3128",
        }))
        self.resolver = resources.enter_context(patch.object(
            socket, "getaddrinfo", return_value=[dns_answer(PUBLIC_IPV4)]
        ))
        self.raw_socket = Mock()
        self.socket_factory = resources.enter_context(patch.object(
            socket, "socket", return_value=self.raw_socket
        ))
        self.tls_socket = Mock()
        self.wrap_socket = resources.enter_context(patch.object(
            ssl.SSLContext, "wrap_socket", autospec=True, return_value=self.tls_socket
        ))
        self.respond(b"200 OK", b"X-Frame-Options: DENY\r\n")

    def respond(self, status, headers, body=b"body"):
        stream = HeadersOnlyStream(b"HTTP/1.1 " + status + b"\r\n" + headers + b"\r\n" + body)
        self.tls_socket.makefile.return_value = stream
        return stream

    def test_dials_vetted_address_once_and_verifies_original_hostname(self):
        stream = self.respond(b"200 OK", b"X-Test: one\r\nX-Test: two\r\n")
        report = network_security.fetch_headers(f"https://{HOST}/docs?page=1#section", 5)

        self.assertIsNone(report["error"])
        self.assertEqual(report["status_code"], 200)
        self.assertEqual(report["url"], f"https://{HOST}/docs?page=1")
        self.assertEqual(report["headers"], {"x-test": "one, two"})
        self.assertEqual(report["redirect_chain"], [])
        self.resolver.assert_called_once_with(
            f"{HOST}.", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
        self.raw_socket.connect.assert_called_once_with((PUBLIC_IPV4, 443))
        self.assertGreater(self.raw_socket.settimeout.call_args_list[0].args[0], 0)
        self.assertLessEqual(self.raw_socket.settimeout.call_args_list[0].args[0], 5)
        context, raw_socket = self.wrap_socket.call_args.args
        self.assertIs(raw_socket, self.raw_socket)
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(self.wrap_socket.call_args.kwargs, {"server_hostname": HOST})
        self.assertEqual(self.tls_socket.settimeout.call_args_list[0].args, (5,))
        self.assertGreater(self.tls_socket.settimeout.call_args_list[1].args[0], 0)
        self.assertLessEqual(self.tls_socket.settimeout.call_args_list[1].args[0], 5)
        request = self.tls_socket.sendall.call_args.args[0]
        self.assertTrue(request.startswith(b"GET /docs?page=1 HTTP/1.1\r\n"))
        self.assertIn(f"Host: {HOST}\r\n".encode(), request)
        self.tls_socket.close.assert_called_once()
        self.assertTrue(stream.closed)

    def test_approved_hostname_can_connect_over_ipv6(self):
        self.resolver.return_value = [dns_answer(PUBLIC_IPV6, socket.AF_INET6)]
        report = network_security.fetch_headers(HOST)
        self.assertIsNone(report["error"])
        self.socket_factory.assert_called_once_with(
            socket.AF_INET6, socket.SOCK_STREAM, socket.IPPROTO_TCP
        )
        self.raw_socket.connect.assert_called_once_with((PUBLIC_IPV6, 443, 0, 0))

    def test_public_policy_dials_unlisted_hostname_at_vetted_ipv4_address(self):
        report = network_security.fetch_headers(
            f"https://{PUBLIC_HOST}/docs",
            destination_policy=network_security.DestinationPolicy.PUBLIC,
            allowed_hosts=frozenset(),
        )

        self.assertIsNone(report["error"])
        self.assertEqual(report["status_code"], 200)
        self.resolver.assert_called_once_with(
            f"{PUBLIC_HOST}.", 443, type=socket.SOCK_STREAM, proto=socket.IPPROTO_TCP
        )
        self.raw_socket.connect.assert_called_once_with((PUBLIC_IPV4, 443))
        context, _ = self.wrap_socket.call_args.args
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertEqual(self.wrap_socket.call_args.kwargs, {"server_hostname": PUBLIC_HOST})
        self.assertIn(f"Host: {PUBLIC_HOST}\r\n".encode(), self.tls_socket.sendall.call_args.args[0])

    def test_public_policy_connects_over_ipv6_without_allowlist_configuration(self):
        self.resolver.return_value = [dns_answer(PUBLIC_IPV6, socket.AF_INET6)]
        with patch.dict(os.environ, {network_security.ALLOWLIST_ENV: ""}):
            report = network_security.fetch_headers(
                PUBLIC_HOST, destination_policy=network_security.DestinationPolicy.PUBLIC
            )
        self.assertIsNone(report["error"])
        self.raw_socket.connect.assert_called_once_with((PUBLIC_IPV6, 443, 0, 0))

    def test_bare_hostname_with_absolute_url_in_query(self):
        report = network_security.fetch_headers(f"{HOST}/docs?url=https://example.test/")
        self.assertIsNone(report["error"])
        self.assertEqual(report["url"], f"https://{HOST}/docs?url=https://example.test/")

    def test_unapproved_and_malformed_targets_never_resolve(self):
        for url in (
            "https://unapproved.example/",
            f"https://{HOST}.other.example/",
            f"https://{HOST}:8443/",
            f"http://{HOST}/",
            f"https://user@{HOST}/",
            "https://[bad-address/",
            f"https://{HOST}/bad path",
            f"https://{HOST}/bad%path",
        ):
            with self.subTest(url=url):
                self.assertIsNotNone(network_security.fetch_headers(url)["error"])
        self.resolver.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_empty_or_invalid_allowlist_denies_all_requests(self):
        for configuration in ("", f"{HOST},https://incorrect.example"):
            with self.subTest(configuration=configuration), patch.dict(
                os.environ, {network_security.ALLOWLIST_ENV: configuration}
            ):
                self.assertIsNotNone(network_security.fetch_headers(HOST)["error"])
        self.resolver.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_explicit_allowlist_configuration_overrides_environment(self):
        report = network_security.fetch_headers(HOST, allowed_hosts=frozenset())
        self.assertEqual(report["error"], "No scan destinations are configured.")
        self.resolver.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_invalid_destination_policy_fails_closed(self):
        for policy in ("", "all"):
            with self.subTest(policy=policy):
                report = network_security.fetch_headers(HOST, destination_policy=policy)
                self.assertIn("Set SHA_DESTINATION_POLICY", report["error"])
        self.resolver.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_public_policy_keeps_url_restrictions(self):
        for url in (
            f"http://{PUBLIC_HOST}/",
            f"https://{PUBLIC_HOST}:8443/",
            f"https://user@{PUBLIC_HOST}/",
            "https://127.0.0.1/",
            "https://[::1]/",
        ):
            with self.subTest(url=url):
                report = network_security.fetch_headers(
                    url, destination_policy=network_security.DestinationPolicy.PUBLIC
                )
                self.assertIsNotNone(report["error"])
        self.resolver.assert_not_called()
        self.socket_factory.assert_not_called()

    def test_limiter_denies_busy_requests_and_enforces_start_interval(self):
        limiter = network_security.ScanLimiter(interval_seconds=3.0)
        with patch.object(network_security.time, "monotonic", return_value=5.0) as clock:
            with limiter.reserve():
                report = network_security.fetch_headers(HOST, limiter=limiter)
                self.assertIn("already running", report["error"])
                self.resolver.assert_not_called()

            clock.return_value = 7.0
            report = network_security.fetch_headers(HOST, limiter=limiter)
            self.assertIn("wait a few seconds", report["error"])
            self.resolver.assert_not_called()

            clock.return_value = 8.0
            report = network_security.fetch_headers(HOST, limiter=limiter)
            self.assertIsNone(report["error"])
            self.resolver.assert_called_once()

    def test_disallowed_url_does_not_consume_a_scan_slot(self):
        limiter = network_security.ScanLimiter(interval_seconds=3.0)
        report = network_security.fetch_headers("https://unapproved.example/", limiter=limiter)
        self.assertIsNotNone(report["error"])
        self.resolver.assert_not_called()
        report = network_security.fetch_headers(HOST, limiter=limiter)
        self.assertIsNone(report["error"])
        self.resolver.assert_called_once()

    def test_failed_request_releases_the_scan_slot(self):
        limiter = network_security.ScanLimiter(interval_seconds=3.0)
        self.raw_socket.connect.side_effect = OSError("simulated connection failure")
        with patch.object(network_security.time, "monotonic", return_value=5.0) as clock:
            failed = network_security.fetch_headers(HOST, limiter=limiter)
            self.assertIsNotNone(failed["error"])
            self.raw_socket.close.assert_called_once()

            self.raw_socket.connect.side_effect = None
            clock.return_value = 8.0
            recovered = network_security.fetch_headers(HOST, limiter=limiter)
            self.assertIsNone(recovered["error"])
            self.assertEqual(self.resolver.call_count, 2)

    def test_nonpublic_dns_results_are_rejected_before_dialing(self):
        addresses = (
            ("0.0.0.0", socket.AF_INET),
            ("10.0.0.1", socket.AF_INET),
            ("100.64.0.1", socket.AF_INET),
            ("127.0.0.1", socket.AF_INET),
            ("168.63.129.16", socket.AF_INET),
            ("169.254.1.1", socket.AF_INET),
            ("192.0.0.10", socket.AF_INET),
            ("198.18.0.1", socket.AF_INET),
            ("240.0.0.1", socket.AF_INET),
            ("224.0.0.1", socket.AF_INET),
            ("::", socket.AF_INET6),
            ("::1", socket.AF_INET6),
            ("fc00::1", socket.AF_INET6),
            ("fe80::1", socket.AF_INET6),
            ("ff02::1", socket.AF_INET6),
            ("3fff::1", socket.AF_INET6),
            ("::ffff:127.0.0.1", socket.AF_INET6),
        )
        for address, family in addresses:
            for policy in network_security.DestinationPolicy:
                with self.subTest(address=address, policy=policy):
                    self.resolver.return_value = [dns_answer(PUBLIC_IPV4), dns_answer(address, family)]
                    self.assertEqual(
                        network_security.fetch_headers(HOST, destination_policy=policy)["error"],
                        "The destination did not resolve to a public address.",
                    )
        self.socket_factory.assert_not_called()

    def test_redirect_response_never_initiates_another_request(self):
        self.respond(b"302 Found", b"Location: https://another.example/\r\n")
        report = network_security.fetch_headers(
            PUBLIC_HOST, destination_policy=network_security.DestinationPolicy.PUBLIC
        )
        self.assertIsNone(report["error"])
        self.assertEqual(report["status_code"], 302)
        self.assertEqual(report["redirect_chain"], [])
        self.resolver.assert_called_once()
        self.raw_socket.connect.assert_called_once()
        self.tls_socket.sendall.assert_called_once()

    def test_tls_certificate_failure_closes_socket_without_sending_http(self):
        self.wrap_socket.side_effect = ssl.SSLCertVerificationError("internal diagnostic")
        report = network_security.fetch_headers(HOST)
        self.assertEqual(report["error"], "A verified TLS connection could not be established.")
        self.raw_socket.close.assert_called_once()
        self.tls_socket.sendall.assert_not_called()

    def test_connect_failure_closes_socket_and_returns_controlled_error(self):
        self.raw_socket.connect.side_effect = OSError("internal diagnostic")
        report = network_security.fetch_headers(HOST)
        self.assertEqual(
            report["error"], "The destination could not be reached or returned an invalid response."
        )
        self.raw_socket.close.assert_called_once()

    def test_read_timeout_closes_socket_and_returns_controlled_error(self):
        self.tls_socket.makefile.side_effect = TimeoutError("internal diagnostic")
        report = network_security.fetch_headers(HOST)
        self.assertEqual(report["error"], "The destination did not respond within the configured timeout.")
        self.tls_socket.close.assert_called_once()

    def test_header_reader_closes_after_makefile_failure(self):
        self.tls_socket.makefile.side_effect = TimeoutError("internal diagnostic")
        reader = network_security._HeaderReader.__new__(network_security._HeaderReader)
        with self.assertRaises(TimeoutError):
            reader.__init__(self.tls_socket, 10)

        reader.close()
        reader.close()
        self.assertTrue(reader.closed)

    def test_header_reader_closes_source_only_once(self):
        source = Mock()
        self.tls_socket.makefile.return_value = source
        reader = network_security._HeaderReader(self.tls_socket, 10)

        reader.close()
        reader.close()
        self.assertTrue(reader.closed)
        source.close.assert_called_once_with()

    def test_header_byte_limit_is_shared_across_interim_responses(self):
        stream = HeadersOnlyStream(
            (b"HTTP/1.1 100 Continue\r\nX-Test: " + b"x" * 1024 + b"\r\n\r\n") * 100
            + b"HTTP/1.1 200 OK\r\n\r\n"
        )
        self.tls_socket.makefile.return_value = stream
        report = network_security.fetch_headers(HOST)
        self.assertIsNotNone(report["error"])
        self.assertEqual(stream.bytes_received, network_security.MAX_RESPONSE_HEADER_BYTES)
        self.assertTrue(stream.closed)

    def test_header_read_deadline_is_shared_across_successful_socket_reads(self):
        stream = self.respond(b"200 OK", b"X-Test: one\r\n")
        clock = [0.0]
        readinto = stream.readinto

        def read_first_part(buffer):
            clock[0] = 6.0
            return readinto(buffer[:10])

        with patch.object(stream, "readinto", side_effect=read_first_part) as read, patch.object(
            network_security.time, "monotonic", side_effect=lambda: clock[0]
        ):
            report = network_security.fetch_headers(HOST, 5)
        self.assertEqual(report["error"], "The destination did not respond within the configured timeout.")
        read.assert_called_once()
        self.assertTrue(stream.closed)

    def test_fetch_closes_after_headers_without_consuming_body(self):
        stream = self.respond(b"200 OK", b"Content-Length: 262144\r\n", body=b"x" * 262144)
        report = network_security.fetch_headers(HOST)
        self.assertIsNone(report["error"])
        self.assertLessEqual(stream.bytes_received, io.DEFAULT_BUFFER_SIZE)
        self.assertTrue(stream.closed)


if __name__ == "__main__":
    unittest.main()
