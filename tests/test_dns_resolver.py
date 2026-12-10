"""Regression checks for the DNS parser and actual asynchronous UDP/TCP path."""

import asyncio
import datetime
import struct
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import dns.asyncresolver
import dns.dnssec
import dns.dnssectypes
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rdata
import dns.rrset


class TestDNSMetadata(unittest.TestCase):
    def test_dnspython_uses_idna_2008_for_default_names(self):
        # dnspython selects IDNA 2008 using idna distribution metadata. Without
        # it, sharp-s is mapped to "ss" by the legacy IDNA 2003 codec.
        name = dns.name.from_text("fa\u00df.invalid.")
        self.assertEqual(name.to_text(), "xn--fa-hia.invalid.")


class TestDNSCompression(unittest.TestCase):
    def test_compression_pointer_chain_is_bounded(self):
        # A tiny backwards-only chain must be rejected before repeated name
        # decompression can exhaust CPU (CVE-2026-114605). Keep the input small
        # enough that a vulnerable version also terminates promptly.
        wire = bytearray(b'\0')
        offset = 0
        for _ in range(16):
            previous = offset
            offset = len(wire)
            wire.extend(struct.pack('!H', 0xc000 | previous))
        self.assertEqual(dns.name.from_wire(bytes(wire), offset)[0], dns.name.root)
        previous = offset
        offset = len(wire)
        wire.extend(struct.pack('!H', 0xc000 | previous))
        with self.assertRaises(dns.name.PointerChainTooLong):
            dns.name.from_wire(bytes(wire), offset)

    def test_wks_zone_text_service_number_is_bounded(self):
        # The patched dependency rejects out-of-range WKS services before
        # allocating a bitmap. This small boundary input is safe on old builds.
        with self.assertRaises(dns.exception.SyntaxError):
            dns.rdata.from_text("IN", "WKS", "10.0.0.1 udp 65536")

    def test_dnssec_signed_rrset_validation_is_available(self):
        # dnspython 2.9 requires cryptography 50+ for its DNSSEC feature.
        # Exercise Electrum's DNSSEC sign/validate path with a deterministic
        # Ed25519 key and no network access.
        signer = dns.name.from_text("dnssec-regression.invalid.")
        rrset = dns.rrset.from_text(
            signer, 300, "IN", "TXT", '"DNSSEC test vector"')
        private_key = Ed25519PrivateKey.from_private_bytes(bytes(range(32)))
        dnskey = dns.dnssec.make_dnskey(
            private_key.public_key(), dns.dnssectypes.Algorithm.ED25519)
        key_rrset = dns.rrset.from_rdata(signer, 300, dnskey)
        inception = datetime.datetime(2020, 1, 1, tzinfo=datetime.timezone.utc)
        expiration = datetime.datetime(2040, 1, 1, tzinfo=datetime.timezone.utc)
        rrsig = dns.dnssec.sign(
            rrset, private_key, signer, dnskey,
            inception=inception, expiration=expiration)
        rrsigset = dns.rrset.from_rdata(signer, 300, rrsig)
        now = datetime.datetime(
            2026, 10, 23, tzinfo=datetime.timezone.utc).timestamp()

        dns.dnssec.validate(rrset, rrsigset, {signer: key_rrset}, now=now)

        altered_rrset = dns.rrset.from_text(
            signer, 300, "IN", "TXT", '"modified DNSSEC test vector"')
        with self.assertRaises(dns.dnssec.ValidationFailure):
            dns.dnssec.validate(altered_rrset, rrsigset, {signer: key_rrset}, now=now)


class _UDPResponder(asyncio.DatagramProtocol):
    def __init__(self, respond):
        self.respond = respond

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        for response in self.respond(dns.message.from_wire(data)):
            self.transport.sendto(response, address)


class TestAsyncDNSResolver(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def _resolver(port):
        resolver = dns.asyncresolver.Resolver(configure=False)
        resolver.nameservers = ['127.0.0.1']
        resolver.port = port
        resolver.timeout = 1
        resolver.lifetime = 3
        return resolver

    @staticmethod
    def _answer(query):
        response = dns.message.make_response(query)
        record_type = query.question[0].rdtype
        address = '192.0.2.7' if record_type == dns.rdatatype.A else '2001:db8::7'
        response.answer.append(dns.rrset.from_text(
            query.question[0].name, 60, 'IN', record_type, address))
        return response

    async def test_ignores_bad_and_unrelated_udp_responses(self):
        def respond(query):
            answer = self._answer(query)
            answer.id ^= 0xffff
            unrelated = answer.to_wire()
            answer.id = query.id
            # A self-referencing question pointer is malformed. The resolver
            # should discard it and still accept the subsequent valid answer.
            malformed = struct.pack('!6H', query.id, 0x8180, 1, 0, 0, 0) + b'\xc0\x0c\0\1\0\1'
            return unrelated, malformed, answer.to_wire()

        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _UDPResponder(respond), local_addr=('127.0.0.1', 0))
        try:
            resolver = self._resolver(transport.get_extra_info('sockname')[1])
            for record_type, address in [('A', '192.0.2.7'), ('AAAA', '2001:db8::7')]:
                with self.subTest(record_type=record_type):
                    answer = await resolver.resolve('electrumg.invalid.', record_type)
                    self.assertEqual(str(answer[0]), address)
        finally:
            transport.close()

    async def test_truncated_udp_retries_over_tcp(self):
        tcp_queries = []

        async def handle_tcp(reader, writer):
            try:
                size = struct.unpack('!H', await reader.readexactly(2))[0]
                query = dns.message.from_wire(await reader.readexactly(size))
                tcp_queries.append(query)
                wire = self._answer(query).to_wire()
                writer.write(struct.pack('!H', len(wire)) + wire)
                await writer.drain()
            finally:
                writer.close()
                await writer.wait_closed()

        def respond(query):
            answer = dns.message.make_response(query)
            answer.flags |= dns.flags.TC
            return (answer.to_wire(),)

        server = await asyncio.start_server(handle_tcp, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        transport = None
        try:
            transport, _ = await asyncio.get_running_loop().create_datagram_endpoint(
                lambda: _UDPResponder(respond), local_addr=('127.0.0.1', port))
            answer = await self._resolver(port).resolve('electrumg.invalid.', 'A')
            self.assertEqual(str(answer[0]), '192.0.2.7')
            self.assertEqual(len(tcp_queries), 1)
        finally:
            if transport is not None:
                transport.close()
            server.close()
            await server.wait_closed()
