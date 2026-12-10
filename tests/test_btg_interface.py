"""BTG framing tests. Synthetic RPC replies do not qualify a real server."""
from types import SimpleNamespace
from pathlib import Path
import asyncio
import threading
from unittest.mock import AsyncMock, Mock, call, patch

from electrum import blockchain, constants
from electrum.interface import (Interface, RequestCorrupted, GracefulDisconnect,
                                MAX_HEADER_BATCH_RAW_BYTES, normalize_rpc_header)
from electrum.fee_policy import (FEERATE_DEFAULT_RELAY, FeeHistogram, FeePolicy,
                                 FeeTimeEstimates)
from electrum.network import Network
from electrum.util import NoDynamicFeeEstimates

from . import ElectrumTestCase


# Height 1 from the server's legacy [0, 2] response in
# logs/public-historical-rpc.json (electrumx-us.btgofficial.org, protocol 1.4).
# This is recorded transport evidence, not a public sync qualification.
PUBLIC_LEGACY_HEIGHT1 = bytes.fromhex(
    '010000006fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d61900000000'
    '00982051fd1e4ba744bbbe680e1fee14677ba1a3c3540bf7b1cdb606e857233e0e0000'
    '00000000000000000000000000000000000000000000000000000000000061bc6649ff'
    'ff001d01e3629900000000000000000000000000000000000000000000000000000000'
    '00'
)


class TestBTGHeaderRPC(ElectrumTestCase):
    def test_public_legacy_wrapper_only_normalizes_context_height(self):
        self.assertEqual(len(PUBLIC_LEGACY_HEIGHT1), 141)
        self.assertEqual(int.from_bytes(PUBLIC_LEGACY_HEIGHT1[68:72], 'little'), 0)
        self.assertEqual(PUBLIC_LEGACY_HEIGHT1[72:100], bytes(28))
        self.assertEqual(PUBLIC_LEGACY_HEIGHT1[112:140], bytes(28))

        normalized = normalize_rpc_header(PUBLIC_LEGACY_HEIGHT1, 1)
        expected = (PUBLIC_LEGACY_HEIGHT1[:68] + b'\x01\0\0\0'
                    + PUBLIC_LEGACY_HEIGHT1[72:])
        self.assertEqual(normalized, expected)
        self.assertEqual(normalize_rpc_header(PUBLIC_LEGACY_HEIGHT1, 0),
                         PUBLIC_LEGACY_HEIGHT1)
        with patch.object(constants, 'net', constants.BTGMainnet):
            parsed = blockchain.deserialize_header(normalized, 1)
            self.assertEqual(blockchain.hash_header(parsed),
                             '00000000839a8e6886ab5951d76f411475428afc90947ee320161bbf18eb6048')
            self.assertEqual(blockchain.serialize_header(parsed)[:68]
                             + blockchain.serialize_header(parsed)[100:112],
                             PUBLIC_LEGACY_HEIGHT1[:68] + PUBLIC_LEGACY_HEIGHT1[100:112])

            wrong_nonzero_height = bytearray(normalized)
            wrong_nonzero_height[68:72] = (2).to_bytes(4, 'little')
            with self.assertRaises(RequestCorrupted):
                normalize_rpc_header(bytes(wrong_nonzero_height), 1)
            bad_reserved = bytearray(PUBLIC_LEGACY_HEIGHT1)
            bad_reserved[72] = 1
            with self.assertRaises(RequestCorrupted):
                normalize_rpc_header(bytes(bad_reserved), 1)
            bad_high_nonce = bytearray(PUBLIC_LEGACY_HEIGHT1)
            bad_high_nonce[112] = 1
            with self.assertRaises(RequestCorrupted):
                normalize_rpc_header(bytes(bad_high_nonce), 1)

            # The compatibility shim never repairs post-fork metadata.
            postfork = bytes(blockchain.header_size(constants.BTGMainnet.BTG_HEIGHT))
            self.assertIs(normalize_rpc_header(postfork, constants.BTGMainnet.BTG_HEIGHT),
                          postfork)
            with self.assertRaises(blockchain.InvalidHeader):
                blockchain.deserialize_header(postfork, constants.BTGMainnet.BTG_HEIGHT)

    async def test_single_and_batch_rpc_paths_normalize_legacy_wrapper(self):
        with patch.object(constants, 'net', constants.BTGMainnet):
            iface = SimpleNamespace(
                session=SimpleNamespace(send_request=AsyncMock(return_value=PUBLIC_LEGACY_HEIGHT1.hex())),
                network=SimpleNamespace(get_network_timeout_seconds=Mock(return_value=1)),
                logger=Mock(), _headers_cache={}, active_protocol_tuple=(1, 4),
                tip=1)
            parsed = await Interface.get_block_header(iface, 1, mode=Mock())
            self.assertEqual(parsed['block_height'], 1)

            reply = {'count': 1, 'max': 2016,
                     'hex': PUBLIC_LEGACY_HEIGHT1.hex()}
            iface.session.send_request = AsyncMock(return_value=reply)
            headers = await Interface.get_block_headers(iface, start_height=1, count=1)
            self.assertEqual(headers[0][68:72], b'\x01\0\0\0')

    async def test_large_batches_fit_legacy_one_megabyte_response_limit(self):
        count = 2016
        for start in (0, 491406, 536199, 536200):
            for protocol in ((1, 4), (1, 6)):
                async def reply(method, params, protocol=protocol, **kwargs):
                    self.assertEqual(method, 'blockchain.block.headers')
                    first, requested = params
                    heights = range(first, first + requested)
                    headers = [bytes(blockchain.header_size(h)) for h in heights]
                    result = {'count': requested, 'max': 2016}
                    if protocol == (1, 4):
                        result['hex'] = b''.join(headers).hex()
                    else:
                        result['headers'] = [header.hex() for header in headers]
                    return result

                iface = SimpleNamespace(
                    session=SimpleNamespace(send_request=AsyncMock(side_effect=reply)),
                    logger=Mock(), active_protocol_tuple=protocol, tip=start + count - 1)
                with patch.object(constants, 'net', constants.BTGMainnet):
                    headers = await Interface.get_block_headers(iface, start_height=start, count=count)
                    self.assertEqual(len(headers), count)
                    requests = iface.session.send_request.await_args_list
                    self.assertEqual(sum(args.args[1][1] for args in requests), count)
                    for args in requests:
                        batch_start, batch_count = args.args[1]
                        raw_bytes = sum(blockchain.header_size(h)
                                        for h in range(batch_start, batch_start + batch_count))
                        self.assertLessEqual(raw_bytes, MAX_HEADER_BATCH_RAW_BYTES)
                        if protocol == (1, 4):
                            self.assertLess(2 * raw_bytes + 128, 1_000_000)
                    if start == 0:
                        self.assertEqual(len(requests), 1)
                    else:
                        self.assertGreater(len(requests), 1)
    async def test_legacy_btg_advisory_fee_rpcs_use_explicit_local_fallbacks(self):
        iface = object.__new__(Interface)
        iface.active_protocol_tuple = (1, 4)
        iface.logger = Mock()
        iface.session = SimpleNamespace(send_request=AsyncMock())
        estimates = FeeTimeEstimates()

        with patch.object(constants, 'net', constants.BTGMainnet):
            await Interface.request_fee_estimates(iface)
            self.assertEqual(await Interface.get_estimatefee(iface, 2), -1)
            self.assertEqual(await Interface.get_relay_fee(iface), FEERATE_DEFAULT_RELAY)

        iface.session.send_request.assert_not_awaited()
        self.assertFalse(estimates.has_data())
        # ETA remains unavailable and is surfaced as such; users can choose an
        # explicit static feerate instead of receiving a fabricated estimate.
        with self.assertRaises(NoDynamicFeeEstimates):
            FeePolicy('eta:2').estimate_fee(100, network=SimpleNamespace(
                fee_estimates=estimates, mempool_fees=Mock()))
        self.assertEqual(FeePolicy('feerate:5000').estimate_fee(100), 500)

    async def test_modern_btg_fee_rpcs_remain_enabled(self):
        iface = object.__new__(Interface)
        iface.active_protocol_tuple = (1, 6)
        iface.logger = Mock()
        iface.session = SimpleNamespace(send_request=AsyncMock(side_effect=[-1, {'minrelaytxfee': 0.00001}]))
        with patch.object(constants, 'net', constants.BTGMainnet):
            self.assertEqual(await Interface.get_estimatefee(iface, 2), -1)
            self.assertEqual(await Interface.get_relay_fee(iface), 1000)
        self.assertEqual(iface.session.send_request.await_args_list, [
            call('blockchain.estimatefee', [2]),
            call('mempool.get_info'),
        ])

    async def test_mempool_histogram_is_still_used_as_dynamic_fee_source(self):
        network = SimpleNamespace(requested_fee_estimates=Mock(),
                                  mempool_fees=FeeHistogram(), logger=Mock())
        histogram = [(2.0, 5000), (1.0, 2000)]
        iface = SimpleNamespace(get_fee_histogram=AsyncMock(return_value=histogram))
        await Network._request_fee_estimates(network, iface)
        iface.get_fee_histogram.assert_awaited_once_with()
        self.assertEqual(network.mempool_fees.depth_target_to_fee(10), 3000)

    async def test_post_fork_identity_probe_rejects_wrong_chain(self):
        raw = (Path(__file__).parent / 'data' / 'btg-headers' / 'testnet-v3-height-14300.hex').read_text().strip()
        anchor_hash = '0004171c096c6a77949455d57399f2c9eeadec83bbe4307cf7db00b2369da39a'
        with patch.object(constants, 'net', constants.BTGTestnet):
            with patch.object(constants.BTGTestnet, 'CHAIN_IDENTITY_ANCHOR', (14300, anchor_hash)):
                iface = SimpleNamespace(session=SimpleNamespace(send_request=AsyncMock(return_value=raw)))
                await Interface._verify_btg_chain_identity(iface)
                iface.session.send_request.assert_awaited_once_with('blockchain.block.header', [14300])
                iface.session.send_request = AsyncMock(return_value=bytes(80).hex())
                with self.assertRaises(GracefulDisconnect):
                    await Interface._verify_btg_chain_identity(iface)
            with patch.object(constants.BTGTestnet, 'CHAIN_IDENTITY_ANCHOR', (14300, '11' * 32)):
                iface.session.send_request = AsyncMock(return_value=raw)
                with self.assertRaises(GracefulDisconnect):
                    await Interface._verify_btg_chain_identity(iface)

    async def test_unique_genesis_network_does_not_need_mainnet_anchor(self):
        iface = SimpleNamespace(session=SimpleNamespace(send_request=AsyncMock()))
        with patch.object(constants, 'net', constants.BTGRegtest):
            await Interface._verify_btg_chain_identity(iface)
        iface.session.send_request.assert_not_awaited()

    async def request(self, response, start, count, protocol=(1, 4), tip=None):
        iface = SimpleNamespace(session=SimpleNamespace(send_request=AsyncMock(return_value=response)),
                                logger=Mock(), active_protocol_tuple=protocol,
                                tip=start + count - 1 if tip is None else tip)
        return await Interface.get_block_headers(iface, start_height=start, count=count)

    async def test_concatenated_and_list_cross_both_header_transitions(self):
        for start in (491406, 536199):
            headers = []
            for height in (start, start + 1):
                raw = bytearray(blockchain.header_size(height))
                raw[68:72] = height.to_bytes(4, 'little')
                headers.append(bytes(raw))
            for protocol in ((1, 4), (1, 6)):
                with self.subTest(start=start, protocol=protocol):
                    response = {'count': 2, 'max': 2016}
                    if protocol >= (1, 6):
                        response['headers'] = [h.hex() for h in headers]
                    else:
                        response['hex'] = b''.join(headers).hex()
                    self.assertEqual(await self.request(response, start, 2, protocol), headers)

    async def test_truncated_trailing_and_wrong_era_lengths(self):
        start = 491406
        raw = bytes(blockchain.header_size(start) + blockchain.header_size(start + 1))
        for data in (raw[:-1], raw + b'\0', bytes(2 * blockchain.header_size(start))):
            with self.subTest(size=len(data)), self.assertRaises(RequestCorrupted):
                await self.request({'count': 2, 'max': 2016, 'hex': data.hex()}, start, 2)
        with self.assertRaises(RequestCorrupted):
            await self.request({'count': 2, 'max': 2016, 'headers': [raw.hex()]}, start, 2, (1, 6))

    async def test_partial_tip_and_response_bounds(self):
        height = 536200
        one = bytes(blockchain.header_size(height)).hex()
        response = {'count': 1, 'max': 2016, 'hex': one}
        self.assertEqual(await self.request(response, height, 2, tip=height), [bytes.fromhex(one)])
        with self.assertRaises(RequestCorrupted):
            await self.request(response, height, 2, tip=height + 1)
        with self.assertRaises(RequestCorrupted):
            await self.request({'count': 2017, 'max': 2016, 'hex': ''}, height, 1)
        with self.assertRaises(RequestCorrupted):
            await self.request({'count': 1, 'max': 252, 'hex': one}, height, 1)

    async def test_catchup_verification_runs_off_event_loop(self):
        loop_thread = threading.get_ident()
        called_threads = []

        def connect(index, *, data):
            called_threads.append(threading.get_ident())
            self.assertEqual(index, 0)
            self.assertEqual(data, b'framing already checked')
            return True

        iface = SimpleNamespace(blockchain=SimpleNamespace(connect_chunk=connect),
                                get_block_headers=AsyncMock(return_value=[b'framing already checked']))
        self.assertEqual(await Interface._fast_forward_chain(iface, height=0, tip=0), 1)
        self.assertEqual(len(called_threads), 1)
        self.assertNotEqual(called_threads[0], loop_thread)

    async def test_disconnect_waits_for_validation_and_save_before_releasing_lock(self):
        started = threading.Event()
        release = threading.Event()
        saved = threading.Event()
        lock = asyncio.Lock()
        entered_second = asyncio.Event()

        def connect(index, *, data):
            started.set()
            if not release.wait(timeout=5):
                raise TimeoutError('test did not release simulated header save')
            saved.set()
            return True

        iface = SimpleNamespace(blockchain=SimpleNamespace(connect_chunk=connect),
                                get_block_headers=AsyncMock(return_value=[b'header']))

        async def synchronize():
            async with lock:
                await Interface._fast_forward_chain(iface, height=0, tip=0)

        async def second_operation():
            async with lock:
                self.assertTrue(saved.is_set())
                entered_second.set()

        task = asyncio.create_task(synchronize())
        second = None
        try:
            self.assertTrue(await asyncio.to_thread(started.wait, 2))
            task.cancel()
            await asyncio.sleep(0)
            task.cancel()  # repeated cancellation must not detach the worker
            second = asyncio.create_task(second_operation())
            await asyncio.sleep(0.02)
            self.assertFalse(entered_second.is_set())
            release.set()
            with self.assertRaises(asyncio.CancelledError):
                await task
            await second
        finally:
            release.set()
            await asyncio.gather(task, *([second] if second else []), return_exceptions=True)

    async def test_coalesced_notifications_process_first_and_latest_tip(self):
        """Queued intermediate BTG tips are skipped after valid headers are parsed."""
        with patch.object(constants, 'net', constants.BTGRegtest):
            iface = object.__new__(Interface)
            iface.logger = Mock()

            def notification(height):
                raw = blockchain.serialize_header({
                    'version': 4,
                    'prev_block_hash': '11' * 32,
                    'merkle_root': f'{height:064x}',
                    'block_height': height,
                    'reserved': '00' * 28,
                    'timestamp': 1_500_000_000 + height,
                    'bits': 0x207fffff,
                    'nonce': '00' * 32,
                    'solution': '',
                })
                return ({'height': height, 'hex': raw.hex()},)

            class FakeSession:
                queue = None

                async def subscribe(self, method, params, queue):
                    self.queue = queue
                    queue.put_nowait(notification(10))

            class FakeTaskGroup:
                async def spawn(self, coroutine):
                    coroutine.close()

            async def noop():
                pass

            iface.session = FakeSession()
            iface.tip = 0
            iface.tip_header = None
            iface._headers_cache = {}
            iface._blockchain_updated = asyncio.Event()
            iface._mark_ready = lambda: None
            iface.is_main_server = lambda: False
            iface._maybe_send_noise = noop
            iface.taskgroup = FakeTaskGroup()
            iface.network = SimpleNamespace(
                switch_unwanted_fork_interface=noop,
                switch_lagging_interface=noop,
            )
            processed_heights = []

            class StopProcessing(Exception):
                pass

            async def process_tip():
                processed_heights.append(iface.tip)
                if len(processed_heights) == 1:
                    # Model four notifications arriving while the first tip is processed.
                    for height in (11, 12, 13, 14):
                        iface.session.queue.put_nowait(notification(height))
                    return False
                raise StopProcessing

            iface._process_header_at_tip = process_tip
            with self.assertRaises(StopProcessing):
                await iface.run_fetch_blocks()

            self.assertEqual([10, 14], processed_heights)
            self.assertEqual(14, iface.tip)
            self.assertEqual(14, iface.tip_header['block_height'])
