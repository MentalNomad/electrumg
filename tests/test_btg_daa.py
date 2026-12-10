import json
import unittest
from pathlib import Path

from electrum import blockchain, constants
from electrum.blockchain import Blockchain, InvalidHeader, MissingHeader


DATA = Path(__file__).parent / 'data' / 'btg-daa'


class HeaderView:
    bits_to_target = staticmethod(Blockchain.bits_to_target)
    target_to_bits = staticmethod(Blockchain.target_to_bits)

    def __init__(self, rows):
        self.headers = {row['height']: row for row in rows}

    def read_header(self, height):
        try:
            return self.headers[height]
        except KeyError:
            raise MissingHeader(height)

    def _median_time_past(self, height, cache=None):
        return Blockchain._median_time_past(self, height, cache)


class BTGContextualDAATests(unittest.TestCase):
    def setUp(self):
        self.old_net = constants.net

    def tearDown(self):
        constants.net = self.old_net

    def _fixture(self, name):
        return json.loads((DATA / name).read_text(encoding='ascii'))

    def test_mainnet_contextual_nbits_match_core_accepted_history(self):
        constants.net = constants.BTGMainnet
        fixture = self._fixture('mainnet-context.json')
        chain = HeaderView(fixture['rows'])
        for vector in fixture['vectors']:
            with self.subTest(height=vector['height']):
                target = Blockchain.get_target_for_height(
                    chain, vector['height'], vector['timestamp'])
                self.assertEqual(Blockchain.target_to_bits(target), vector['expected_nbits'])

    def test_mainnet_retarget_and_steady_state_lwma_match_retained_headers(self):
        constants.net = constants.BTGMainnet
        fixture = self._fixture('mainnet-boundary-context.json')
        chain = HeaderView(fixture['rows'])
        heights = set(chain.headers)
        for vector in fixture['vectors']:
            height = vector['height']
            with self.subTest(height=height, rule=vector['rule']):
                if height == 489888:
                    interval = (constants.net.POW_TARGET_TIMESPAN_LEGACY
                                // constants.net.POW_TARGET_SPACING)
                    self.assertEqual(height % interval, 0)
                    self.assertIn(height - interval, heights)
                    self.assertIn(height - 1, heights)
                else:
                    # 45 solve intervals use the 46 rows from the oldest
                    # previous header through the candidate's predecessor.
                    self.assertTrue(set(range(height - 46, height)).issubset(heights))
                target = Blockchain.get_target_for_height(
                    chain, height, vector['timestamp'])
                self.assertEqual(Blockchain.target_to_bits(target),
                                 vector['expected_nbits'])

    def test_digishield_core_divide_then_multiply_rounding_vectors(self):
        constants.net = constants.BTGMainnet
        compact = Blockchain.target_to_bits(0x0000ffff)
        for timespan, expected in ((18000, 0x0300d2f0), (17999, 0x0300d2ed)):
            with self.subTest(timespan=timespan):
                rows = [
                    {'height': height, 'block_height': height,
                     'timestamp': 1000 if height <= 499406 else 1000 + timespan,
                     'bits': compact}
                    for height in range(499396, 499437)
                ]
                chain = HeaderView(rows)
                target = Blockchain.get_target_for_height(chain, 499437, 1001 + timespan)
                self.assertEqual(Blockchain.target_to_bits(target), expected)

    def test_testnet_min_difficulty_requires_strictly_more_than_two_spacings(self):
        constants.net = constants.BTGTestnet
        fixture = self._fixture('testnet-context.json')
        chain = HeaderView(fixture['rows'])
        previous = chain.read_header(14345)
        height = 14346
        threshold = previous['timestamp'] + 2 * constants.net.POW_TARGET_SPACING
        delayed_target = Blockchain.get_target_for_height(chain, height, threshold + 1)
        self.assertEqual(delayed_target, constants.net.POW_LIMIT)
        # At equality Core proceeds through the ordinary LWMA path. The retained
        # sparse sample intentionally lacks its 45-header context, so it must fail
        # closed instead of treating equality as the min-difficulty exception.
        with self.assertRaises(MissingHeader):
            Blockchain.get_target_for_height(chain, height, threshold)

    def test_testnet_consecutive_contextual_lwma_matches_retained_headers(self):
        constants.net = constants.BTGTestnet
        fixture = self._fixture('testnet-lwma-context.json')
        rows = fixture['rows']
        self.assertEqual(len(rows), 48)
        self.assertEqual([row['height'] for row in rows],
                         list(range(fixture['start_height'], fixture['end_height'] + 1)))
        chain = HeaderView(rows)
        decoded = {}
        for row in rows:
            header = blockchain.deserialize_header(bytes.fromhex(row['raw_header']), row['height'])
            self.assertEqual(header['timestamp'], row['timestamp'])
            self.assertEqual(header['bits'], row['bits'])
            self.assertEqual(blockchain.hash_header(header), row['hash'])
            self.assertEqual(header['prev_block_hash'], row['prev_block_hash'])
            header['hash'] = row['hash']
            decoded[row['height']] = header

        # Test every retained successor from the Equihash transition through
        # the first ordinary LWMA calculation. Expected bits are copied from the
        # raw historical header fields, independently of this target function.
        for height in range(fixture['start_height'] + 1, fixture['end_height'] + 1):
            with self.subTest(height=height):
                previous = decoded[height - 1]
                header = decoded[height]
                target = Blockchain.get_target_for_height(chain, height, header['timestamp'])
                self.assertEqual(Blockchain.target_to_bits(target), header['bits'])
                Blockchain.verify_header(header, previous['hash'], target,
                                         expected_header_hash=header['hash'])
        self.assertEqual(rows[-1]['bits'], fixture['expected_nbits_from_header_14346'])
        # The steady-state branch starts one block earlier, at 14345, whose
        # historical timestamp takes the delayed minimum-difficulty exception.
        # At exactly two spacings it must instead calculate ordinary LWMA.
        threshold = decoded[14344]['timestamp'] + 2 * constants.net.POW_TARGET_SPACING
        self.assertGreater(decoded[14345]['timestamp'], threshold)
        self.assertEqual(Blockchain.target_to_bits(
            Blockchain.get_target_for_height(chain, 14345, threshold)), 0x1f02c010)
        self.assertEqual(Blockchain.get_target_for_height(chain, 14345, threshold + 1),
                         constants.net.POW_LIMIT)

    def test_invalid_compact_target_in_digishield_context_is_rejected(self):
        constants.net = constants.BTGMainnet
        fixture = self._fixture('mainnet-context.json')
        rows = [dict(row) for row in fixture['rows']]
        # The DigiShield window includes heights 499407..499436.
        rows_by_height = {row['height']: row for row in rows}
        rows_by_height[499420]['bits'] |= 0x00800000
        chain = HeaderView(rows)
        target_height = 499437
        with self.assertRaises(InvalidHeader):
            Blockchain.get_target_for_height(
                chain, target_height, rows_by_height[target_height]['timestamp'])


if __name__ == '__main__':
    unittest.main()
