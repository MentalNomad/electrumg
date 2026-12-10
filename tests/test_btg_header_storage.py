"""Persistence tests use mined, contextually validated headers, not mocked PoW.

The small synthetic legacy network retargets every four blocks so branches with
different work fit in a unit test. This is not a deployed BTG consensus fixture.
"""
import builtins
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from pathlib import Path
from unittest.mock import patch

from electrum import blockchain, constants, header_storage
from electrum.blockchain import Blockchain, BlockchainManager, hash_header, serialize_header


class StorageTestNetwork(constants.BTGMainnet):
    NET_NAME = 'header_storage_test'
    GENESIS = constants.BTGRegtest.GENESIS
    POW_LIMIT_LEGACY = constants.BTGRegtest.POW_LIMIT_LEGACY
    POW_TARGET_TIMESPAN_LEGACY = 2400
    BTG_HEIGHT = 1000000
    EQUIHASH_FORK_HEIGHT = 2000000
    _cached_checkpoints = []


class Interrupted(BaseException):
    """An abrupt interruption after an actual filesystem side effect."""


@contextmanager
def disk_boundaries(stop=None):
    """Record/inject after every write, truncate, fsync, rename and unlink.

    All calls execute against real files. Verification is never patched, and
    every injected failure is followed by a fresh manager and empty work cache.
    """
    events = []

    def boundary(name):
        events.append(name)
        if len(events) == stop:
            raise Interrupted(name)

    class File:
        def __init__(self, file):
            self.file = file

        def __getattr__(self, name):
            return getattr(self.file, name)

        def __enter__(self):
            return self

        def __exit__(self, *args):
            return self.file.__exit__(*args)

        def write(self, data):
            result = self.file.write(data)
            boundary('write:' + Path(self.name).name)
            return result

        def truncate(self, *args):
            result = self.file.truncate(*args)
            boundary('truncate:' + Path(self.name).name)
            return result

    def wrap(function, name):
        def call(*args, **kwargs):
            result = function(*args, **kwargs)
            boundary(name)
            return result
        return call

    with ExitStack() as stack:
        stack.enter_context(patch.object(header_storage, 'open',
                                        lambda *a, **kw: File(builtins.open(*a, **kw)), create=True))
        stack.enter_context(patch.object(os, 'fsync', wrap(os.fsync, 'fsync')))
        stack.enter_context(patch.object(header_storage, '_replace', wrap(header_storage._replace, 'rename')))
        stack.enter_context(patch.object(Path, 'unlink', wrap(Path.unlink, 'unlink')))
        yield events


class BTGHeaderStorageTests(unittest.TestCase):
    def setUp(self):
        self.old_network = constants.net
        constants.net = StorageTestNetwork
        blockchain._CHAINWORK_CACHE.clear()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def tearDown(self):
        constants.net = self.old_network
        blockchain._CHAINWORK_CACHE.clear()

    def restart(self, root):
        blockchain._CHAINWORK_CACHE.clear()
        return BlockchainManager(headers_dir=root)

    def genesis(self):
        return dict(version=1, prev_block_hash='00' * 32,
                    merkle_root='4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b',
                    block_height=0, reserved='00' * 28, timestamp=1296688602,
                    bits=0x207fffff, nonce=2, solution='')

    def mine(self, chain, height, timestamp, marker):
        target = chain.get_target_for_height(height, timestamp)
        header = dict(version=4, prev_block_hash=chain.get_hash(height - 1),
                      merkle_root=f'{marker:064x}', block_height=height,
                      reserved='00' * 28, timestamp=timestamp,
                      bits=Blockchain.target_to_bits(target), nonce=0, solution='')
        compact_target = Blockchain.bits_to_target(header['bits'])
        while int(hash_header(header), 16) > compact_target:
            header['nonce'] += 1
        self.assertTrue(chain.can_connect(header, check_height=False))
        return header

    def extend(self, chain, end, *, fast, marker):
        epoch = self.genesis()['timestamp']
        for height in range(chain.height() + 1, end + 1):
            timestamp = epoch + height if fast or height < 3 else epoch + 2400 + (height - 3) * 600
            header = self.mine(chain, height, timestamp, marker + height)
            # Persist valid competing tips without auto-promoting until the test.
            chain.write(serialize_header(header), chain._offset(height))
        return chain

    def branch(self, parent, forkpoint, end, *, fast, marker):
        epoch = self.genesis()['timestamp']
        timestamp = epoch + forkpoint if fast else epoch + 2400 + (forkpoint - 3) * 600
        header = self.mine(parent, forkpoint, timestamp, marker + forkpoint)
        chain = Blockchain(bc_mgr=parent.bc_mgr, forkpoint=forkpoint, parent=parent,
                           forkpoint_hash=hash_header(header), prev_hash=header['prev_block_hash'])
        chain.path().touch()
        chain.write(serialize_header(header), 0)
        parent.bc_mgr.blockchains[chain.get_id()] = chain
        return self.extend(chain, end, fast=fast, marker=marker)

    def fixture(self, root, scenario):
        root.mkdir()
        manager = self.restart(root)
        main = manager.get_best_chain()
        self.assertEqual(hash_header(self.genesis()), constants.net.GENESIS)
        main.save_header(self.genesis())
        if scenario == 'empty':
            self.extend(main, 2, fast=True, marker=100)
            candidate = self.branch(main, 3, 4, fast=True, marker=200)
        else:
            self.extend(main, 20 if scenario == 'nested' else 6 if scenario == 'shorter' else 4,
                        fast=False, marker=100)
            candidate = self.branch(main, 3, 6 if scenario == 'nested' else 4,
                                    fast=scenario != 'tie', marker=200)
            if scenario == 'nested':
                self.assertLess(candidate.get_chainwork(), main.get_chainwork())
                # A sibling in the common prefix must be adopted during promotion.
                self.branch(main, 2, 2, fast=True, marker=300)
                self.branch(candidate, 5, 5, fast=True, marker=400)
                candidate = self.branch(candidate, 6, 8, fast=True, marker=500)
        if scenario != 'tie':
            self.assertGreater(candidate.get_chainwork(), main.get_chainwork())
        return manager, candidate

    def files(self, root):
        return {str(p.relative_to(root)): p.read_bytes() for p in root.rglob('*')
                if p.is_file() and (p.name == 'blockchain_headers' or
                                   p.name.startswith('fork2_') and '.' not in p.name)}

    def histories(self, manager):
        return [(tuple(chain.get_hash(h) for h in range(chain.height() + 1)), chain.get_chainwork())
                for chain in manager.blockchains.values()]

    def assert_histories(self, manager, expected):
        for hashes, work in expected:
            height = len(hashes) - 1
            matches = [chain for chain in manager.blockchains.values() if chain.check_hash(height, hashes[-1])]
            self.assertTrue(matches, f'lost branch ending at {height}: {hashes[-1]}')
            chain = matches[0]
            self.assertEqual(tuple(chain.get_hash(h) for h in range(height + 1)), hashes)
            self.assertEqual(chain.get_chainwork(height), work)
        for key, chain in manager.blockchains.items():
            self.assertEqual(key, chain.get_id())
            self.assertEqual(chain.path().stat().st_size, chain._offset(chain.height() + 1))
            if chain.parent:
                self.assertEqual(chain.parent.get_hash(chain.forkpoint - 1), chain._prev_hash)
                self.assertLess(chain.parent.forkpoint, chain.forkpoint)

    def test_every_promotion_commit_boundary_survives_restart(self):
        for scenario in ('shorter', 'equal', 'empty', 'nested'):
            with self.subTest(scenario=scenario):
                initial = self.root / scenario
                manager, candidate = self.fixture(initial, scenario)
                candidate_id = candidate.get_id()
                histories = self.histories(manager)
                expected_states = [self.files(initial)]
                expected_root = self.root / (scenario + '-expected')
                shutil.copytree(initial, expected_root)
                expected_manager = self.restart(expected_root)
                expected_candidate = expected_manager.blockchains[candidate_id]
                while expected_candidate._swap_with_parent():
                    expected_states.append(self.files(expected_root))
                    self.assert_histories(expected_manager, histories)
                with disk_boundaries() as events:
                    candidate.swap_with_parent()
                self.assertEqual(self.files(initial), expected_states[-1])
                self.assert_histories(manager, histories)
                # Build every crash image from the same pre-transaction state.
                for boundary in range(1, len(events) + 1):
                    with self.subTest(boundary=boundary, operation=events[boundary - 1]):
                        root = self.root / f'{scenario}-crash-{boundary}'
                        root.mkdir()
                        (root / 'forks').mkdir()
                        for name, data in expected_states[0].items():
                            (root / name).write_bytes(data)
                        interrupted = self.restart(root)
                        with self.assertRaises(Interrupted), disk_boundaries(boundary):
                            interrupted.blockchains[candidate_id].swap_with_parent()
                        with self.assertRaises(header_storage.HeaderStorageError):
                            interrupted.get_best_chain().read_header(0)
                        recovered = self.restart(root)
                        self.assertIn(self.files(root), expected_states)
                        self.assert_histories(recovered, histories)
                        self.assertFalse((root / '.header-swap').exists())
                        # Reopening a second time must be a no-op.
                        before = self.files(root)
                        self.assert_histories(self.restart(root), histories)
                        self.assertEqual(self.files(root), before)

    def test_equal_work_does_not_promote(self):
        manager, candidate = self.fixture(self.root / 'tie', 'tie')
        before = self.files(manager.headers_dir)
        self.assertEqual(candidate.get_chainwork(), manager.get_best_chain().get_chainwork())
        with disk_boundaries() as events:
            candidate.swap_with_parent()
        self.assertEqual(events, [])
        self.assertEqual(self.files(manager.headers_dir), before)

    def test_shared_prefix_header_resolves_to_owning_chain(self):
        manager, winner = self.fixture(self.root / 'shorter-winner', 'shorter')
        main = winner.parent
        self.assertEqual(6, main.height())
        self.assertEqual(4, winner.height())
        self.assertGreater(winner.get_chainwork(), main.get_chainwork())

        inherited_header = main.read_header(2)
        # Prefer the descendant in iteration order to ensure ownership is
        # determined by its forkpoint, rather than inherited header lookup.
        manager.blockchains = {winner.get_id(): winner, main.get_id(): main}
        self.assertTrue(winner.check_header(inherited_header))
        self.assertIs(manager.check_header(inherited_header), main)

    def test_nested_empty_suffixes_retire_stale_writers(self):
        root = self.root / 'empty-nested'
        root.mkdir()
        manager = self.restart(root)
        parent = manager.get_best_chain()
        parent.save_header(self.genesis())
        self.extend(parent, 1, fast=True, marker=100)
        middle = self.branch(parent, 2, 3, fast=True, marker=200)
        candidate = self.branch(middle, 4, 5, fast=True, marker=300)
        histories = self.histories(manager)
        candidate.swap_with_parent()
        self.assertEqual(list(manager.blockchains.values()), [candidate])
        self.assert_histories(manager, histories)
        before = self.files(root)
        for retired in (parent, middle):
            with self.assertRaises(header_storage.HeaderStorageError):
                retired.write(serialize_header(self.genesis()), 0)
        self.assertEqual(self.files(root), before)
        self.assert_histories(self.restart(root), histories)

    def interrupted_overwrite(self, root):
        manager, candidate = self.fixture(root, 'shorter')
        histories = self.histories(manager)
        original = header_storage._copy_bytes

        def copy(source, destination, size, digest=None):
            if destination is not None and Path(destination.name).name == 'blockchain_headers':
                destination.write(source.read(17))
                destination.flush()
                raise Interrupted('partial parent header')
            return original(source, destination, size, digest)

        with self.assertRaises(Interrupted), patch.object(header_storage, '_copy_bytes', copy):
            candidate.swap_with_parent()
        return histories

    def test_recovery_is_itself_interruptible_at_every_boundary(self):
        crashed = self.root / 'crashed'
        histories = self.interrupted_overwrite(crashed)
        reference = self.root / 'reference'
        shutil.copytree(crashed, reference)
        with disk_boundaries() as events:
            recovered = self.restart(reference)
        self.assert_histories(recovered, histories)
        expected = self.files(reference)
        for boundary in range(1, len(events) + 1):
            with self.subTest(boundary=boundary, operation=events[boundary - 1]):
                root = self.root / f'recovery-{boundary}'
                shutil.copytree(crashed, root)
                with self.assertRaises(Interrupted), disk_boundaries(boundary):
                    self.restart(root)
                self.assert_histories(self.restart(root), histories)
                self.assertEqual(self.files(root), expected)

    def test_corrupt_journal_fails_closed_before_touching_headers(self):
        root = self.root / 'corrupt'
        self.interrupted_overwrite(root)
        journal = root / '.header-swap'
        data = bytearray(journal.read_bytes())
        data[-1] ^= 1
        journal.write_bytes(data)
        before = self.files(root)
        with self.assertRaises(header_storage.HeaderStorageError):
            self.restart(root)
        self.assertEqual(self.files(root), before)
        self.assertTrue(journal.exists())

    def test_invalid_transaction_is_rejected_before_journal_publication(self):
        root = self.root / 'overlap'
        manager, candidate = self.fixture(root, 'shorter')
        before = self.files(root)
        with self.assertRaises(header_storage.HeaderStorageError):
            header_storage.promote(headers_dir=root, network=constants.net.NET_NAME,
                                   parent_path=candidate.parent.path(), child_path=candidate.path(),
                                   demoted_path=candidate.path(),
                                   parent_offset=candidate.parent._offset(candidate.forkpoint))
        self.assertEqual(self.files(root), before)
        self.assertFalse((root / '.header-swap').exists())

    def test_process_exit_during_partial_parent_write(self):
        root = self.root / 'process'
        manager, candidate = self.fixture(root, 'shorter')
        histories = self.histories(manager)
        # os._exit skips exception handlers, file context managers, and atexit.
        code = '''
import os, sys
from pathlib import Path
from electrum import constants, header_storage
from electrum.blockchain import BlockchainManager
from tests.test_btg_header_storage import StorageTestNetwork
constants.net = StorageTestNetwork
manager = BlockchainManager(headers_dir=Path(sys.argv[1]))
original = header_storage._copy_bytes
def copy(source, destination, size, digest=None):
    if destination is not None and Path(destination.name).name == 'blockchain_headers':
        destination.write(source.read(17))
        destination.flush()
        os._exit(73)
    return original(source, destination, size, digest)
header_storage._copy_bytes = copy
manager.blockchains[sys.argv[2]].swap_with_parent()
'''
        result = subprocess.run([sys.executable, '-c', code, str(root), candidate.get_id()],
                                capture_output=True, timeout=30)
        self.assertEqual(result.returncode, 73, result.stderr.decode())
        self.assert_histories(self.restart(root), histories)

    def test_wrong_genesis_is_rejected_on_startup(self):
        constants.net = constants.BTGRegtest
        root = self.root / 'wrong-genesis'
        root.mkdir()
        forged = self.genesis()
        forged['merkle_root'] = '00' * 32
        forged['nonce'] = 0
        while int(hash_header(forged), 16) > Blockchain.bits_to_target(forged['bits']):
            forged['nonce'] += 1
        (root / 'blockchain_headers').write_bytes(serialize_header(forged))
        self.assertEqual(self.restart(root).get_best_chain().height(), -1)
        self.assertEqual((root / 'blockchain_headers').stat().st_size, 0)

    def test_large_suffix_and_bounded_startup_validation(self):
        root = self.root / 'large'
        root.mkdir()
        manager = self.restart(root)
        parent = manager.get_best_chain()
        parent.save_header(self.genesis())
        self.extend(parent, 2, fast=True, marker=100)
        child = self.branch(parent, 3, 3, fast=False, marker=200)
        epoch = self.genesis()['timestamp']
        # Keep the four-block retarget at the easy limit, while retaining full
        # PoW/target/MTP verification. The suffix exceeds the RPC batch limit.
        for height in range(4, 2100):
            header = self.mine(child, height, epoch + height * 800, 200 + height)
            raw = serialize_header(header)
            child.write(raw, child._offset(height), fsync=False)
        large_data = child.path().read_bytes()
        child.write(large_data, 0)  # internal writes must accept >2016 records
        with self.assertRaises(blockchain.InvalidHeader):
            blockchain.split_headers(large_data, 3)  # the network limit still applies
        histories = self.histories(manager)
        child.swap_with_parent()  # >2016-record promotion without splitting/materializing
        self.assert_histories(manager, histories)
        seen = []
        target_for_height = Blockchain.get_target_for_height

        def target(chain, height, timestamp=None, headers=None):
            if headers is not None:
                seen.append(len(headers))
            return target_for_height(chain, height, timestamp, headers)

        with patch.object(Blockchain, 'get_target_for_height', target):
            recovered = self.restart(root)
        self.assert_histories(recovered, histories)
        self.assertGreater(len(seen), 2016)
        bound = max(StorageTestNetwork.DIGI_AVERAGING_WINDOW + 11,
                    StorageTestNetwork.LWMA_AVERAGING_WINDOW + 1, 11)
        self.assertLessEqual(max(seen), bound)

    def test_chainwork_cache_is_bounded_and_single_header_sync_is_linear(self):
        root = self.root / 'cache'
        root.mkdir()
        manager = self.restart(root)
        chain = manager.get_best_chain()
        chain.save_header(self.genesis())
        epoch = self.genesis()['timestamp']
        original = blockchain.deserialize_header
        with patch.object(blockchain, '_CHAINWORK_CACHE_SIZE', 8):
            for height in range(1, 80):
                header = self.mine(chain, height, epoch + height * 800, height)
                chain.save_header(header)
                with patch.object(blockchain, 'deserialize_header', wraps=original) as decode:
                    self.assertEqual(chain.get_chainwork(), 2 * (height + 1))
                self.assertLessEqual(decode.call_count, 4)
                self.assertLessEqual(len(blockchain._CHAINWORK_CACHE), 8)
        # Cache eviction changes performance, never the computed work.
        self.assertEqual(chain.get_chainwork(10), 22)

    def test_concurrent_reader_cannot_observe_partial_promotion(self):
        manager, candidate = self.fixture(self.root / 'concurrent', 'shorter')
        parent = candidate.parent
        expected = parent.read_header(3)
        writing, release, reading, finished = (threading.Event() for _ in range(4))
        original = header_storage._copy_bytes

        def copy(source, destination, size, digest=None):
            if destination is not None and Path(destination.name).name == 'blockchain_headers':
                source_offset, destination_offset = source.tell(), destination.tell()
                destination.write(source.read(17))
                destination.flush()
                writing.set()
                if not release.wait(5):
                    raise AssertionError('promotion test timed out')
                source.seek(source_offset)
                destination.seek(destination_offset)
            return original(source, destination, size, digest)

        def read():
            reading.set()
            result = parent.read_header(3)
            finished.set()
            return result

        with ThreadPoolExecutor(max_workers=2) as executor, \
                patch.object(header_storage, '_copy_bytes', copy):
            promotion = executor.submit(candidate.swap_with_parent)
            try:
                self.assertTrue(writing.wait(5))
                reader = executor.submit(read)
                self.assertTrue(reading.wait(5))
                self.assertFalse(finished.wait(0.05))
            finally:
                release.set()
            promotion.result(timeout=5)
            self.assertEqual(reader.result(timeout=5), expected)

    def test_best_chain_lookup_waits_for_promotion(self):
        manager, candidate = self.fixture(self.root / 'manager-lookup', 'shorter')
        removed, release, reading, finished = (threading.Event() for _ in range(4))

        class PausedMap(dict):
            def pop(self, key, *args):
                value = super().pop(key, *args)
                if key == constants.net.GENESIS:
                    removed.set()
                    if not release.wait(5):
                        raise AssertionError('promotion test timed out')
                return value

        manager.blockchains = PausedMap(manager.blockchains)

        def read():
            reading.set()
            try:
                return manager.get_best_chain()
            finally:
                finished.set()

        with ThreadPoolExecutor(max_workers=2) as executor:
            promotion = executor.submit(candidate.swap_with_parent)
            try:
                self.assertTrue(removed.wait(5))
                reader = executor.submit(read)
                self.assertTrue(reading.wait(5))
                self.assertFalse(finished.wait(0.05))
            finally:
                release.set()
            promotion.result(timeout=5)
            self.assertIs(reader.result(timeout=5), candidate)
        self.assertIs(manager.get_best_chain(), candidate)

    def test_target_lookback_is_not_copied(self):
        root = self.root / 'lookback'
        root.mkdir()
        chain = self.restart(root).get_best_chain()

        class NoCopy(dict):
            def keys(self):
                raise AssertionError('copied lookback')

            def __iter__(self):
                raise AssertionError('iterated lookback')

        headers = NoCopy({0: self.genesis()})
        self.assertEqual(chain.get_target_for_height(1, headers=headers),
                         Blockchain.bits_to_target(self.genesis()['bits']))

    def test_suffix_byte_framing_crosses_both_mainnet_sizes(self):
        # A framing/storage test, separate from the mined-history restart tests:
        # reproduce the exact 141/1487/241-byte layouts at small test heights.
        class EraNetwork(StorageTestNetwork):
            BTG_HEIGHT = 3
            EQUIHASH_FORK_HEIGHT = 5

        constants.net = EraNetwork
        root = self.root / 'eras'
        root.mkdir()
        (root / 'forks').mkdir()

        def records(marker, start, end):
            result = []
            for height in range(start, end):
                header = dict(self.genesis(), block_height=height, merkle_root=f'{marker:064x}',
                              solution='00' * blockchain._solution_size(height) if height >= 3 else '')
                result.append(serialize_header(header))
            return result

        parent_records, child_records = records(1, 0, 8), records(2, 2, 7)
        parent = root / 'blockchain_headers'
        child = root / 'forks' / ('fork2_2_' + '1' * 64 + '_' + '2' * 64)
        demoted = root / 'forks' / ('fork2_2_' + '1' * 64 + '_' + '3' * 64)
        parent.write_bytes(b''.join(parent_records))
        child.write_bytes(b''.join(child_records))
        old_parent = parent.read_bytes()
        prefix_length = blockchain._headers_byte_length(0, 2)
        original = header_storage._copy_bytes

        def copy(source, destination, size, digest=None):
            if destination is not None and Path(destination.name) == parent:
                destination.write(source.read(1500))  # tear inside the larger era
                destination.flush()
                raise Interrupted('partial era transition')
            return original(source, destination, size, digest)

        with self.assertRaises(Interrupted), patch.object(header_storage, '_copy_bytes', copy):
            header_storage.promote(headers_dir=root, network=constants.net.NET_NAME,
                                   parent_path=parent, child_path=child, demoted_path=demoted,
                                   parent_offset=prefix_length)
        header_storage.recover(headers_dir=root, network=constants.net.NET_NAME)
        expected = parent_records[:2] + child_records
        self.assertEqual(parent.read_bytes(), b''.join(expected))
        self.assertEqual(demoted.read_bytes(), old_parent[prefix_length:])
        self.assertEqual([len(h) for h in expected], [141, 141, 141, 1487, 1487, 241, 241])
        self.assertEqual(blockchain._stored_header_count(0, parent.stat().st_size), 7)
        self.assertEqual(blockchain._stored_header_count(2, demoted.stat().st_size), 6)
        for height, raw in enumerate(expected):
            self.assertEqual(blockchain.deserialize_header(raw, height)['block_height'], height)
