import unittest
import tempfile
import threading
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from electrum import constants
from electrum.equihash import is_gbp_valid
from electrum.blockchain import (
    Blockchain, InvalidHeader, MissingHeader, _digishield_target, _solution_size,
    deserialize_header, header_size,
    serialize_header, split_headers,
)


class BTGHeaderCodecTests(unittest.TestCase):
    def setUp(self):
        self.old_net = constants.net
        constants.net = constants.BTGMainnet

    def tearDown(self):
        constants.net = self.old_net

    def test_sizes_and_fork_crossing(self):
        self.assertEqual(header_size(491406), 141)
        self.assertEqual(header_size(536199), 1487)
        self.assertEqual(header_size(536200), 241)
        a = bytes(header_size(491406))
        b = bytes(header_size(491407))
        self.assertEqual(split_headers(a + b, 491406, 2), [a, b])
        with self.assertRaises(InvalidHeader):
            split_headers(a + b + b'\x00', 491406, 2)
        old_pow = bytes(header_size(536199))
        new_pow = bytes(header_size(536200))
        self.assertEqual(split_headers(old_pow + new_pow, 536199, 2), [old_pow, new_pow])

    def test_digishield_matches_core_divide_before_multiply_vector(self):
        actual = _digishield_target(0x0000ffff, 18000, window=30, spacing=600,
                                    max_adjust_up=16, max_adjust_down=32,
                                    pow_limit=(1 << 256) - 1)
        self.assertEqual(actual, 54000)
        self.assertEqual(Blockchain.target_to_bits(actual), 0x0300d2f0)

    def test_compact_target_cache_is_bounded_and_does_not_cache_failures(self):
        cache = Blockchain.bits_to_target.__func__
        cache.cache_clear()
        for invalid in (0x01fedcba, 0x04923456, 0xff123456):
            for _ in range(2):
                with self.assertRaises(InvalidHeader):
                    Blockchain.bits_to_target(invalid)
        self.assertEqual(cache.cache_info().currsize, 0)
        self.assertEqual(cache.cache_info().misses, 6)

        for compact in range(0x1d010000, 0x1d010000 + 1100):
            Blockchain.bits_to_target(compact)
        self.assertEqual(cache.cache_info().currsize, 1024)
        self.assertEqual(cache.cache_info().maxsize, 1024)

    def test_partial_tip_batch_derives_actual_count(self):
        heights = (536199, 536200)
        batch = b''.join(bytes(header_size(h)) for h in heights)
        self.assertEqual(split_headers(batch, heights[0]),
                         [bytes(header_size(h)) for h in heights])
        with self.assertRaises(InvalidHeader):
            split_headers(batch + b'\x00', heights[0])
        with self.assertRaises(InvalidHeader):
            split_headers(batch[:-1], heights[0])

    def test_verify_chunk_accepts_partial_tip_without_guessing_count(self):
        start = 266 * 2016
        data = bytes(header_size(start)) + bytes(header_size(start + 1))
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'forks').mkdir()
            manager = SimpleNamespace(headers_dir=root, forks_dir=root / 'forks', blockchains={},
                                      blockchains_lock=threading.RLock())
            (root / 'blockchain_headers').touch()
            chain = Blockchain(bc_mgr=manager, forkpoint=0, parent=None,
                               forkpoint_hash=constants.BTGMainnet.GENESIS, prev_hash=None)
            previous_hash = '00' * 32
            header = {'timestamp': 1, 'block_height': start}
            with patch('electrum.blockchain.deserialize_header', return_value=header) as decode, \
                    patch('electrum.blockchain.hash_header', return_value='11' * 32), \
                    patch.object(chain, 'get_hash', side_effect=lambda h: previous_hash if h == start - 1 else
                                 (_ for _ in ()).throw(MissingHeader(h))), \
                    patch.object(chain, 'verify_timestamp'), \
                    patch.object(chain, 'get_target_for_height', return_value=1), \
                    patch.object(chain, 'verify_header'):
                chain.verify_chunk(start // 2016, data)
            self.assertEqual(decode.call_count, 2)

    def test_post_fork_roundtrip_checks_height_and_solution_length(self):
        h = {
            'version': 4, 'prev_block_hash': '11' * 32,
            'merkle_root': '22' * 32, 'block_height': 536200,
            'reserved': '00' * 28, 'timestamp': 123456,
            'bits': 0x1d00ffff, 'nonce': '33' * 32,
            'solution': '44' * 100,
        }
        raw = serialize_header(h)
        self.assertEqual(len(raw), 241)
        self.assertEqual(deserialize_header(raw, 536200), h)
        with self.assertRaises(InvalidHeader):
            deserialize_header(raw, 536201)
        with self.assertRaises(InvalidHeader):
            deserialize_header(raw[:-1], 536200)

    def test_retained_testnet_vectors_cover_each_header_era(self):
        constants.net = constants.BTGTestnet
        fixture_dir = Path(__file__).parent / 'data' / 'btg-headers'
        vectors = ((0, 'testnet-v3-height-0.hex'),
                   (6048, 'testnet-v3-height-6048.hex'),
                   (14300, 'testnet-v3-height-14300.hex'))
        for height, filename in vectors:
            with self.subTest(height=height):
                raw = bytes.fromhex((fixture_dir / filename).read_text().strip())
                header = deserialize_header(raw, height)
                self.assertEqual(serialize_header(header), raw)
                if height == 0:
                    self.assertEqual(constants.BTGTestnet.GENESIS,
                                     '00000000e0781ebe24b91eedc293adfea2f557b53ec379e78959de3853e6f9f6')
                else:
                    target = Blockchain.bits_to_target(header['bits'])
                    Blockchain.verify_header(header, header['prev_block_hash'], target)
                    n, k, personalization = ((200, 9, b'ZcashPoW') if height == 6048
                                             else (144, 5, b'BgoldPoW'))
                    params = SimpleNamespace(n=n, k=k, personalization=personalization)
                    nonce = int.from_bytes(raw[108:140], 'little')
                    solution = bytes.fromhex(header['solution'])[::-1]
                    self.assertTrue(is_gbp_valid(raw[:108], nonce, solution, params))
                    solution = bytearray(solution)
                    solution[len(solution) // 2] ^= 1
                    # Test the proof stage directly: the mutated header hash may
                    # fail the target check before verify_header reaches Equihash.
                    self.assertFalse(is_gbp_valid(raw[:108], nonce, solution, params))
                    mutated = dict(header)
                    mutated['solution'] = solution[::-1].hex()
                    with self.assertRaises(InvalidHeader):
                        Blockchain.verify_header(mutated, mutated['prev_block_hash'], target)

    def test_network_profiles_are_btgs_only_and_isolated(self):
        self.assertEqual(constants.BTGMainnet.BIP44_COIN_TYPE, 156)
        self.assertEqual(constants.BTGMainnet.LN_DNS_SEEDS, [])
        self.assertEqual([n.NET_NAME for n in constants.NETS_LIST],
                         ['btg_mainnet', 'btg_regtest', 'btg_testnet'])
        self.assertEqual(constants.BTGTestnet.cli_flag(), 'testnet')
        self.assertEqual(constants.BTGRegtest.cli_flag(), 'regtest')

    def test_variable_header_file_restart_and_torn_tail_recovery(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / 'forks').mkdir()
            manager = SimpleNamespace(headers_dir=root, forks_dir=root / 'forks', blockchains={},
                                      blockchains_lock=threading.RLock())
            (root / 'blockchain_headers').touch()
            chain = Blockchain(bc_mgr=manager, forkpoint=0, parent=None,
                               forkpoint_hash=constants.BTGMainnet.GENESIS, prev_hash=None)
            raw = bytes.fromhex((Path(__file__).parent / 'data' / 'btg-headers'
                                 / 'testnet-v3-height-0.hex').read_text().strip())
            constants.net = constants.BTGTestnet
            header = deserialize_header(raw, 0)
            chain.save_header(header)
            self.assertEqual(chain.size(), 1)
            target = int.from_bytes((header['bits'] & 0x007fffff).to_bytes(3, 'big'), 'big') << (8 * ((header['bits'] >> 24) - 3))
            self.assertEqual(chain.get_chainwork(0), (((1 << 256) - 1 - target) // (target + 1)) + 1)
            from electrum.blockchain import hash_header
            self.assertEqual(hash_header(header), constants.BTGTestnet.GENESIS)
            bad_tail = {
                'block_height': 1, 'version': 1,
                'prev_block_hash': constants.BTGTestnet.GENESIS,
                'merkle_root': '00' * 32, 'timestamp': header['timestamp'] + 1,
                'bits': Blockchain.target_to_bits(constants.BTGTestnet.POW_LIMIT_LEGACY),
                'reserved': '00' * 28, 'nonce': '00' * 32,
                'solution': '00' * _solution_size(1),
            }
            chain.write(serialize_header(bad_tail), chain._offset(1))
            self.assertEqual(chain.size(), 2)
            chain.validate_stored_headers()
            self.assertEqual(chain.size(), 1)
            self.assertEqual((root / 'blockchain_headers').stat().st_size, len(raw))
            restarted = Blockchain(bc_mgr=manager, forkpoint=0, parent=None,
                                   forkpoint_hash=constants.BTGTestnet.GENESIS, prev_hash=None)
            self.assertEqual(restarted.read_header(0), header)
            # Appending to a long variable-size file updates its cached size without
            # deserializing every previously accepted record again.
            many = bytes(header_size(1)) * 100
            chain.write(many, len(raw), truncate=False)
            self.assertEqual(chain.size(), 101)
            with patch('electrum.blockchain.deserialize_header', wraps=deserialize_header) as decode:
                chain.write(bytes(header_size(101)), len(raw) + len(many), truncate=False)
            self.assertEqual(decode.call_count, 0)
            self.assertEqual(chain.size(), 102)
            with open(root / 'blockchain_headers', 'ab') as f:
                f.write(b'partial')
            recovered = Blockchain(bc_mgr=manager, forkpoint=0, parent=None,
                                   forkpoint_hash=constants.BTGTestnet.GENESIS, prev_hash=None)
            self.assertEqual(recovered.size(), 102)
            self.assertEqual((root / 'blockchain_headers').stat().st_size,
                             len(raw) + len(many) + header_size(101))

    def test_empty_parent_suffix_promotion_is_atomic_and_keeps_prefix(self):
        constants.net = constants.BTGTestnet
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            forks = root / 'forks'
            forks.mkdir()
            manager = SimpleNamespace(headers_dir=root, forks_dir=forks, blockchains={},
                                      blockchains_lock=threading.RLock())
            genesis_raw = bytes.fromhex((Path(__file__).parent / 'data' / 'btg-headers'
                                         / 'testnet-v3-height-0.hex').read_text().strip())
            (root / 'blockchain_headers').write_bytes(genesis_raw)
            from electrum.blockchain import hash_header
            genesis = deserialize_header(genesis_raw, 0)
            parent = Blockchain(bc_mgr=manager, forkpoint=0, parent=None,
                                forkpoint_hash=constants.BTGTestnet.GENESIS, prev_hash=None)
            first_hash = '12' * 32
            child = Blockchain(bc_mgr=manager, forkpoint=1, parent=parent,
                               forkpoint_hash=first_hash, prev_hash=hash_header(genesis))
            child_file = child.path()
            child_file.write_bytes(bytes(header_size(1)))
            child.update_size()
            manager.blockchains = {parent.get_id(): parent, child.get_id(): child}
            with patch.object(parent, 'get_chainwork', return_value=1), \
                    patch.object(child, 'get_chainwork', return_value=2):
                self.assertTrue(child._swap_with_parent())
            self.assertIsNone(child.parent)
            self.assertEqual(child.forkpoint, 0)
            self.assertEqual(child.size(), 2)
            self.assertEqual((root / 'blockchain_headers').read_bytes(),
                             genesis_raw + bytes(header_size(1)))
            self.assertFalse(child_file.exists())
            self.assertEqual(list(manager.blockchains.values()), [child])

    def test_shorter_stronger_branch_swap_preserves_both_sides(self):
        constants.net = constants.BTGMainnet
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            forks = root / 'forks'
            forks.mkdir()
            manager = SimpleNamespace(headers_dir=root, forks_dir=forks, blockchains={},
                                      blockchains_lock=threading.RLock())

            def raw_at(height, marker):
                raw = bytearray(header_size(height))
                raw[:4] = marker.to_bytes(4, 'little')
                raw[68:72] = height.to_bytes(4, 'little')
                return bytes(raw)

            h0, parent_h1, parent_h2, child_h1 = (
                raw_at(0, 1), raw_at(1, 2), raw_at(2, 3), raw_at(1, 4))
            from electrum.blockchain import hash_header
            root_file = root / 'blockchain_headers'
            root_file.write_bytes(h0 + parent_h1 + parent_h2)
            parent = Blockchain(bc_mgr=manager, forkpoint=0, parent=None,
                                forkpoint_hash=constants.BTGMainnet.GENESIS, prev_hash=None)
            child = Blockchain(bc_mgr=manager, forkpoint=1, parent=parent,
                               forkpoint_hash=hash_header(deserialize_header(child_h1, 1)),
                               prev_hash=hash_header(deserialize_header(h0, 0)))
            child_file = child.path()
            child_file.write_bytes(child_h1)
            child.update_size()
            manager.blockchains = {parent.get_id(): parent, child.get_id(): child}
            with patch.object(parent, 'get_chainwork', return_value=5), \
                    patch.object(child, 'get_chainwork', return_value=6):
                self.assertTrue(child._swap_with_parent())
            self.assertIsNone(child.parent)
            self.assertEqual(child.height(), 1)
            self.assertEqual(root_file.read_bytes(), h0 + child_h1)
            old_branch = [b for b in manager.blockchains.values() if b is not child][0]
            self.assertIs(old_branch.parent, child)
            self.assertEqual(old_branch.height(), 2)
            self.assertEqual(old_branch.path().read_bytes(), parent_h1 + parent_h2)


if __name__ == '__main__':
    unittest.main()
