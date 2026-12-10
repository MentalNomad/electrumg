import asyncio
import json
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock

from electrum import constants
from electrum.bitcoin import hash_decode, hash_encode
from electrum.blockchain import Blockchain, _solution_size, deserialize_header, hash_header
from electrum.crypto import sha256d
from electrum.interface import GracefulDisconnect, Interface, RequestCorrupted
from electrum.simple_config import SimpleConfig
from electrum.transaction import (
    PartialTransaction, PartialTxInput, PartialTxOutput, Transaction, TxOutpoint,
)
from electrum.util import TxMinedInfo
from electrum.verifier import (
    MerkleRootMismatch, MerkleVerificationFailure, SPV,
    TransactionBodyUnavailable, TransactionOrderMismatch,
    verify_transaction_spend_order, verify_tx_is_in_block,
)
from tests import ElectrumTestCase, restore_wallet_from_text__for_unittest


DATA = Path(__file__).parent / 'data' / 'btg-spv'
HEADER_DATA = Path(__file__).parent / 'data' / 'btg-headers'


class BTGSPVHeaderProofTests(unittest.TestCase):
    """A real retained BTG header and one-tx block, not a server simulation."""

    def setUp(self):
        self.old_net = constants.net
        constants.net = constants.BTGTestnet

    def tearDown(self):
        constants.net = self.old_net

    def _header(self, filename, height):
        path = DATA / filename
        if not path.exists():
            path = HEADER_DATA / filename
        raw = bytes.fromhex(path.read_text(encoding='ascii').strip())
        return deserialize_header(raw, height)

    def test_real_variable_size_btg_header_authenticates_transaction(self):
        fixture = json.loads((DATA / 'testnet-v3-height-6048-single-tx.json')
                             .read_text(encoding='ascii'))
        self.assertEqual(fixture['height'], 6048)
        parent = self._header('testnet-v3-height-6047.hex', 6047)
        header = self._header('testnet-v3-height-6048.hex', 6048)
        tx = Transaction(fixture['raw_tx'])
        tx.deserialize()

        # These are retained real headers and a real one-transaction block.
        # Validate both PoW proofs and the child link before trusting its root.
        Blockchain.verify_header(parent, parent['prev_block_hash'],
                                 Blockchain.bits_to_target(parent['bits']))
        Blockchain.verify_header(header, hash_header(parent),
                                 Blockchain.bits_to_target(header['bits']))
        self.assertEqual(header['merkle_root'], tx.txid())
        verify_tx_is_in_block(tx.txid(), fixture['merkle'], fixture['tx_pos'],
                              header, fixture['height'])

    def test_real_btg_header_rejects_wrong_root_and_leaf_position(self):
        fixture = json.loads((DATA / 'testnet-v3-height-6048-single-tx.json')
                             .read_text(encoding='ascii'))
        header = self._header('testnet-v3-height-6048.hex', 6048)
        tx = Transaction(fixture['raw_tx'])
        tx.deserialize()

        wrong_root = dict(header, merkle_root='00' * 32)
        with self.assertRaises(MerkleRootMismatch):
            verify_tx_is_in_block(tx.txid(), fixture['merkle'], fixture['tx_pos'],
                                  wrong_root, fixture['height'])
        with self.assertRaises(MerkleVerificationFailure):
            verify_tx_is_in_block(tx.txid(), fixture['merkle'], fixture['tx_pos'] + 1,
                                  header, fixture['height'])


class BTGHistoryAndReorgTrustTests(ElectrumTestCase):
    """Synthetic wallet/RPC boundary cases; these do not simulate a live server."""

    TESTNET = True

    def setUp(self):
        super().setUp()
        self.old_net = constants.net
        constants.net = constants.BTGTestnet
        self.config = SimpleConfig({'electrum_path': self.electrum_path})

    def tearDown(self):
        constants.net = self.old_net
        super().tearDown()

    async def _wallet_with_parent_and_spender(self, *, include_bodies=True):
        wallet = restore_wallet_from_text__for_unittest(
            'cross end slow expose giraffe fuel track awake turtle capital ranch pulp',
            path=None, gap_limit=5, config=self.config)['wallet']
        wallet.db.put('stored_height', 1010)
        address = wallet.get_receiving_addresses()[0]
        # Reuse an upstream wallet-test funding tx so the generated
        # wallet/address relationship is known and stable.
        parent = Transaction(
            '0200000000010132515e6aade1b79ec7dd3bac0896d8b32c56195d23d07d48e21659cef2430156'
            '0100000000fdffffff0112841e000000000016001477fe6d2a27e8860c278d4d2cd90bad716bb9521a'
            '02473044022041ed68ef7ef122813ac6a5e996b8284f645c53fbe6823b8e430604a8915a867802203'
            '233f5f4d347a687eb19b2aa570829ab12aeeb29a24cc6d6d20b8b3d79e971ae012102bee0ee043817e'
            '50ac1bb31132770f7c41e35946ccdcb771750fb9696bdd1b307ad951d00')
        parent.deserialize()
        assert parent.outputs()[0].address == address, (parent.outputs()[0].address, address)

        txin = PartialTxInput(prevout=TxOutpoint.from_str(parent.txid() + ':0'))
        txin.utxo = parent
        txout = PartialTxOutput.from_address_and_value(address, 1_900_000)
        signed_child = PartialTransaction.from_io([txin], [txout], version=1, BIP69_sort=False)
        wallet.sign_transaction(signed_child, password=None)
        assert signed_child.is_complete()
        child = Transaction(signed_child.serialize())
        if include_bodies:
            wallet.adb.receive_tx_callback(parent, tx_height=0)
            wallet.adb.receive_tx_callback(child, tx_height=0)
        return wallet, address, parent, child

    @staticmethod
    def _synthetic_header(height, merkle_root):
        # Synthetic test-only header whose serialized width matches the active
        # BTG testnet era. These cases test wallet state transitions, not PoW.
        return {
            'version': 1,
            'prev_block_hash': '00' * 32,
            'merkle_root': merkle_root,
            'block_height': height,
            'reserved': '00' * 28,
            'timestamp': 1_700_000_000 + height,
            'bits': 0x1d00ffff,
            'nonce': '00' * 32,
            'solution': '00' * _solution_size(height),
        }

    async def _wallet_without_transaction_bodies(self, *, parent_height, child_height):
        wallet, address, parent, child = await self._wallet_with_parent_and_spender(
            include_bodies=False)
        wallet.adb.receive_history_callback(
            address, [(parent.txid(), parent_height), (child.txid(), child_height)], {})
        self.assertIsNone(wallet.db.get_transaction(parent.txid()))
        self.assertIsNone(wallet.db.get_transaction(child.txid()))
        return wallet, address, parent, child

    def _make_spv(self, wallet, proof_by_txid, headers, *, old_chain=None):
        chain = SimpleNamespace(
            height=lambda: max(headers),
            read_header=lambda height: headers.get(height),
        )
        network = SimpleNamespace(
            config=SimpleNamespace(NETWORK_SKIPMERKLECHECK=False),
            bhi_lock=asyncio.Lock(),
            blockchain=lambda: chain,
        )

        class StubInterface:
            async def get_merkle_for_transaction(self, txid, _height):
                return proof_by_txid[txid]

        class ImmediateTaskGroup:
            async def spawn(self, coro, *args):
                return await coro(*args)

        spv = object.__new__(SPV)
        spv.wallet = wallet.adb
        spv.network = network
        spv.blockchain = old_chain or chain
        spv.interface = StubInterface()
        spv.taskgroup = ImmediateTaskGroup()
        spv._network_request_semaphore = asyncio.Semaphore(1)
        spv._requests_sent = 0
        spv._requests_answered = 0
        spv.merkle_roots = {}
        spv.requested_merkle = set()
        spv.deferred_merkle = set()
        spv.logger = Mock()
        return spv, chain

    async def _deliver_deferred_pair(self, *, proof_order, body_order,
                                     parent_height=101, child_height=100,
                                     same_block=False):
        wallet, _address, parent, child = await self._wallet_without_transaction_bodies(
            parent_height=parent_height, child_height=child_height)
        if same_block:
            filler = 'f0' * 32
            parent_wire = hash_decode(parent.txid())
            child_wire = hash_decode(child.txid())
            filler_wire = hash_decode(filler)
            left = sha256d(filler_wire + child_wire)
            right = sha256d(parent_wire + parent_wire)
            root = hash_encode(sha256d(left + right))
            proofs = {
                parent.txid(): {'block_height': 100, 'pos': 2,
                                'merkle': [parent.txid(), hash_encode(left)]},
                child.txid(): {'block_height': 100, 'pos': 1,
                               'merkle': [filler, hash_encode(right)]},
            }
            headers = {100: self._synthetic_header(100, root)}
        else:
            proofs = {
                parent.txid(): {'block_height': parent_height, 'pos': 0,
                                'merkle': []},
                child.txid(): {'block_height': child_height, 'pos': 0,
                               'merkle': []},
            }
            headers = {
                parent_height: self._synthetic_header(parent_height, parent.txid()),
                child_height: self._synthetic_header(child_height, child.txid()),
            }
        spv, _chain = self._make_spv(wallet, proofs, headers)

        # Both proof replies race ahead of raw tx downloads.
        for tx in proof_order:
            await spv._request_and_verify_single_proof(
                tx.txid(), proofs[tx.txid()]['block_height'])
        self.assertEqual({parent.txid(), child.txid()}, spv.deferred_merkle)
        self.assertIsNone(wallet.db.get_verified_tx(parent.txid()))
        self.assertIsNone(wallet.db.get_verified_tx(child.txid()))
        await spv._request_proofs()
        self.assertFalse(spv.requested_merkle)
        self.assertEqual({parent.txid(), child.txid()}, spv.deferred_merkle)

        errors = []
        for tx in body_order:
            wallet.adb.receive_tx_callback(tx)
            try:
                # The live scheduler retries deferred IDs only after the body
                # arrives; the immediate task group exercises that path.
                await spv._request_proofs()
            except GracefulDisconnect as e:
                self.assertIsInstance(e.__cause__, TransactionOrderMismatch)
                errors.append(tx.txid())
        self.assertTrue(errors, 'impossible spend order was accepted in both directions')
        self.assertFalse(wallet.db.get_verified_tx(parent.txid())
                         and wallet.db.get_verified_tx(child.txid()))
        return wallet, parent, child, spv

    async def test_history_before_raw_tx_defers_order_checks_in_all_arrival_orders(self):
        wallet, _address, parent, child = await self._wallet_with_parent_and_spender()
        del wallet
        # Four interleavings: either proof reply order crossed with either raw
        # body arrival order. The impossible child@100, parent@101 pair must
        # always fail once a body reveals the spend edge.
        for proof_order in ((parent, child), (child, parent)):
            for body_order in ((parent, child), (child, parent)):
                with self.subTest(proofs=tuple(x.txid() for x in proof_order),
                                  bodies=tuple(x.txid() for x in body_order)):
                    await self._deliver_deferred_pair(
                        proof_order=proof_order, body_order=body_order)

    async def test_same_block_parent_after_child_is_rejected_in_both_proof_orders(self):
        wallet, _address, parent, child = await self._wallet_with_parent_and_spender()
        del wallet
        for proof_order in ((parent, child), (child, parent)):
            with self.subTest(proofs=tuple(x.txid() for x in proof_order)):
                await self._deliver_deferred_pair(
                    proof_order=proof_order, body_order=(parent, child),
                    parent_height=100, child_height=100, same_block=True)

    async def test_valid_delayed_body_delivery_remains_verifiable(self):
        wallet, _address, parent, child = await self._wallet_without_transaction_bodies(
            parent_height=100, child_height=101)
        proofs = {
            parent.txid(): {'block_height': 100, 'pos': 0, 'merkle': []},
            child.txid(): {'block_height': 101, 'pos': 0, 'merkle': []},
        }
        headers = {
            100: self._synthetic_header(100, parent.txid()),
            101: self._synthetic_header(101, child.txid()),
        }
        spv, _chain = self._make_spv(wallet, proofs, headers)
        await spv._request_and_verify_single_proof(parent.txid(), 100)
        await spv._request_and_verify_single_proof(child.txid(), 101)
        wallet.adb.receive_tx_callback(child)
        await spv._request_proofs()
        wallet.adb.receive_tx_callback(parent)
        await spv._request_proofs()
        self.assertIsNotNone(wallet.db.get_verified_tx(parent.txid()))
        self.assertIsNotNone(wallet.db.get_verified_tx(child.txid()))

    async def test_spend_order_helper_does_not_silently_accept_missing_body(self):
        wallet, _address, parent, _child = await self._wallet_without_transaction_bodies(
            parent_height=100, child_height=101)
        with self.assertRaises(TransactionBodyUnavailable):
            verify_transaction_spend_order(parent.txid(), 100, 0, wallet.adb)

    async def test_pending_reply_cannot_restore_history_that_returned_to_mempool(self):
        for include_bodies in (False, True):
            with self.subTest(include_bodies=include_bodies):
                wallet, address, parent, child = await self._wallet_without_transaction_bodies(
                    parent_height=100, child_height=101)
                if include_bodies:
                    wallet.adb.receive_tx_callback(parent)
                    wallet.adb.receive_tx_callback(child)
                proof = {'block_height': 100, 'pos': 0, 'merkle': []}
                spv, _ = self._make_spv(
                    wallet, {parent.txid(): proof},
                    {100: self._synthetic_header(100, parent.txid())})
                started, reply = asyncio.Event(), asyncio.Event()

                class DelayedInterface:
                    def __init__(self, started, reply, proof):
                        self.started, self.reply, self.proof = started, reply, proof

                    async def get_merkle_for_transaction(self, _txid, _height):
                        self.started.set()
                        await self.reply.wait()
                        return self.proof

                spv.interface = DelayedInterface(started, reply, proof)
                spv.requested_merkle.add(parent.txid())
                task = asyncio.create_task(spv._request_and_verify_single_proof(parent.txid(), 100))
                await started.wait()
                wallet.adb.receive_history_callback(
                    address, [(parent.txid(), 0), (child.txid(), 0)], {})
                reply.set()
                await task
                wallet.adb.receive_tx_callback(parent)
                wallet.adb.receive_tx_callback(child)
                await spv._request_proofs()
                self.assertIsNone(wallet.db.get_verified_tx(parent.txid()))
                self.assertFalse(spv.deferred_merkle)
                self.assertTrue(spv.is_up_to_date())

    async def test_deferred_reply_is_pruned_when_history_changes(self):
        for next_history in ('mempool', 'removed'):
            with self.subTest(next_history=next_history):
                wallet, address, parent, child = await self._wallet_without_transaction_bodies(
                    parent_height=100, child_height=101)
                spv, _ = self._make_spv(
                    wallet, {parent.txid(): {'block_height': 100, 'pos': 0, 'merkle': []}},
                    {100: self._synthetic_header(100, parent.txid())})
                await spv._request_and_verify_single_proof(parent.txid(), 100)
                self.assertEqual({parent.txid()}, spv.deferred_merkle)
                history = [(parent.txid(), 0), (child.txid(), 0)] if next_history == 'mempool' else []
                wallet.adb.receive_history_callback(address, history, {})
                await spv._request_proofs()
                self.assertFalse(spv.deferred_merkle)
                self.assertTrue(spv.is_up_to_date())

    async def test_reply_waiting_for_chain_lock_observes_changed_history(self):
        wallet, address, parent, child = await self._wallet_with_parent_and_spender()
        wallet.adb.receive_history_callback(
            address, [(parent.txid(), 100), (child.txid(), 101)], {})
        spv, _ = self._make_spv(
            wallet, {parent.txid(): {'block_height': 100, 'pos': 0, 'merkle': []}},
            {100: self._synthetic_header(100, parent.txid())})
        async with spv.network.bhi_lock:
            task = asyncio.create_task(spv._request_and_verify_single_proof(parent.txid(), 100))
            await asyncio.sleep(0)
            self.assertFalse(task.done())
            wallet.adb.receive_history_callback(
                address, [(parent.txid(), 0), (child.txid(), 0)], {})
        await task
        self.assertIsNone(wallet.db.get_verified_tx(parent.txid()))
        self.assertTrue(spv.is_up_to_date())

    async def test_reply_reconciles_reorg_before_comparing_spend_order(self):
        wallet, address, parent, child = await self._wallet_with_parent_and_spender()
        wallet.adb.receive_history_callback(
            address, [(child.txid(), 100), (parent.txid(), 101)], {})
        wallet.adb.add_verified_tx(parent.txid(), TxMinedInfo(
            _height=101, timestamp=1, txpos=1, header_hash='11' * 32))
        proof = {'block_height': 100, 'pos': 0, 'merkle': []}
        header = self._synthetic_header(100, child.txid())
        new_chain = SimpleNamespace(
            height=lambda: 100,
            read_header=lambda height: header if height == 100 else None,
            get_height_of_last_common_block_with_chain=lambda _old: 99,
        )
        old_chain = SimpleNamespace(height=lambda: 101, read_header=lambda _height: None)
        spv, _ = self._make_spv(wallet, {child.txid(): proof}, {100: header},
                                old_chain=old_chain)
        active_chain = {'value': old_chain}
        spv.network.blockchain = lambda: active_chain['value']

        class SwitchDuringRequest:
            async def get_merkle_for_transaction(self, _txid, _height):
                # Model the normal chain selector moving under the same lock
                # while this proof request is outstanding.
                async with spv.network.bhi_lock:
                    active_chain['value'] = new_chain
                return proof

        spv.interface = SwitchDuringRequest()

        await spv._request_and_verify_single_proof(child.txid(), 100)
        self.assertNotIn(parent.txid(), wallet.db.list_verified_tx())
        self.assertIsNotNone(wallet.db.get_verified_tx(child.txid()))

    async def test_server_history_cannot_confirm_spender_before_known_parent(self):
        wallet, address, parent, child = await self._wallet_with_parent_and_spender()
        # A syntactically valid, sorted Electrum history can still contradict
        # known spend edges: child at 100, its parent at 101.
        wallet.adb.receive_history_callback(
            address, [(child.txid(), 100), (parent.txid(), 101)], {})
        wallet.adb.add_verified_tx(parent.txid(), TxMinedInfo(
            _height=101, timestamp=1, txpos=1, header_hash='01' * 32))
        header = self._synthetic_header(100, child.txid())
        chain = SimpleNamespace(read_header=lambda _height: header)
        network = SimpleNamespace(
            config=SimpleNamespace(NETWORK_SKIPMERKLECHECK=False),
            bhi_lock=asyncio.Lock(), blockchain=lambda: chain)

        class StubInterface:
            async def get_merkle_for_transaction(self, _txid, _height):
                return {'block_height': 100, 'pos': 0, 'merkle': []}

        spv = object.__new__(SPV)
        spv.wallet = wallet.adb
        spv.network = network
        spv.blockchain = chain
        spv.interface = StubInterface()
        spv._network_request_semaphore = asyncio.Semaphore(1)
        spv._requests_sent = 0
        spv._requests_answered = 0
        spv.merkle_roots = {}
        spv.requested_merkle = set()
        spv.deferred_merkle = set()
        spv.logger = Mock()
        with self.assertRaises(GracefulDisconnect) as caught:
            await spv._request_and_verify_single_proof(child.txid(), 100)
        self.assertIsInstance(caught.exception.__cause__, TransactionOrderMismatch)

    async def test_parent_proof_cannot_follow_verified_same_block_spender(self):
        wallet, _address, parent, child = await self._wallet_with_parent_and_spender()
        wallet.adb.add_verified_tx(child.txid(), TxMinedInfo(
            _height=100, timestamp=1, txpos=1, header_hash='02' * 32))
        with self.assertRaises(TransactionOrderMismatch):
            verify_transaction_spend_order(parent.txid(), 100, 2, wallet.adb)
        # Parent first, then spender later in the block is valid.
        verify_transaction_spend_order(parent.txid(), 100, 0, wallet.adb)

    async def test_server_history_rejects_duplicate_ids_and_decreasing_heights(self):
        class StubSession:
            response = None

            async def send_request(self, _method, _params):
                return self.response

        class StubInterface:
            active_protocol_tuple = (1, 6)
            session = StubSession()

        stub = StubInterface()
        tx1, tx2 = '01' * 32, '02' * 32
        stub.session.response = [
            {'tx_hash': tx1, 'height': 10}, {'tx_hash': tx1, 'height': 11}]
        with self.assertRaises(RequestCorrupted):
            await Interface.get_history_for_scripthash(stub, '03' * 32)
        stub.session.response = [
            {'tx_hash': tx1, 'height': 11}, {'tx_hash': tx2, 'height': 10}]
        with self.assertRaises(RequestCorrupted):
            await Interface.get_history_for_scripthash(stub, '03' * 32)

    async def test_reorg_drops_stale_proof_and_updates_wallet_confirmation_state(self):
        wallet, _address, parent, child = await self._wallet_with_parent_and_spender()
        wallet.adb.remove_transaction(child.txid())
        txid = parent.txid()
        wallet.adb.add_verified_tx(txid, TxMinedInfo(
            _height=1001, timestamp=1_700_000_001, txpos=7, header_hash='04' * 32))
        self.assertEqual(1_999_890, wallet.get_balance()[0])
        funding_outpoint = txid + ':0'
        self.assertEqual({funding_outpoint},
                         {coin.prevout.to_str() for coin in wallet.get_spendable_coins()})

        previous_chain = Mock()
        new_chain = Mock()
        new_chain.get_height_of_last_common_block_with_chain.return_value = 1000
        new_chain.read_header.return_value = None
        network = Mock()
        network.blockchain.return_value = new_chain
        spv = object.__new__(SPV)
        spv.wallet = wallet.adb
        spv.network = network
        spv.blockchain = previous_chain
        spv.merkle_roots = {txid: '05' * 32}
        spv.requested_merkle = set()
        spv.deferred_merkle = set()
        spv.logger = Mock()
        network.bhi_lock = asyncio.Lock()

        await spv._maybe_undo_verifications()
        self.assertNotIn(txid, spv.merkle_roots)
        self.assertNotIn(txid, wallet.db.list_verified_tx())
        self.assertEqual(0, wallet.adb.get_tx_height(txid).height())
        self.assertEqual((0, 1_999_890, 0), wallet.get_balance())
        coin = wallet.get_utxos()[0]
        self.assertEqual(0, coin.block_height)
        self.assertEqual(-1, coin.block_txpos)
        self.assertEqual({funding_outpoint},
                         {coin.prevout.to_str() for coin in wallet.get_spendable_coins()})


if __name__ == '__main__':
    unittest.main()
