import logging
from unittest import mock
import asyncio
import copy
import dataclasses
import threading
from types import SimpleNamespace
import os

from aiorpcx import timeout_after

import electrum.fee_policy
from electrum import keystore, wallet, lnutil, descriptor
from electrum import SimpleConfig
from electrum import util
from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
from electrum.transaction import (Transaction, PartialTransaction, PartialTxInput,
                                  PartialTxOutput, TxOutpoint, tx_from_any)
from electrum.logging import console_stderr_handler, Logger
from electrum.submarine_swaps import SwapManager, SwapData
from electrum.lnsweep import SweepInfo, KeepWatchingTXO, sweep_ctx_anchor
from electrum.fee_policy import FeeTimeEstimates, FeePolicy
from electrum.txbatcher import TxBatch, TxBatchFailure, TxBatcher
from electrum.lnwatcher import LNWatcher
from electrum.wallet_db import WalletDB
from electrum.storage import WalletStorage

from . import ElectrumTestCase
from .test_wallet_vertical import WalletIntegrityHelper, read_test_vector

WALLET_DATA = read_test_vector('cause_carbon_wallet.json')

class MockNetwork(Logger):

    def __init__(self, config):
        Logger.__init__(self)
        self.config = config
        self.fee_estimates = FeeTimeEstimates()
        self.asyncio_loop = util.get_asyncio_loop()
        self.interface = None
        self.relay_fee = 1000
        self.wallets = []
        self._tx_queue = asyncio.Queue()
        self.local_height = 42

    def get_local_height(self):
        return self.local_height

    def blockchain(self):
        class BlockchainMock:
            def is_tip_stale(self):
                return True
        return BlockchainMock()

    async def try_broadcasting(self, tx, name):
        for w in self.wallets:
            w.adb.receive_tx_callback(tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        self._tx_queue.put_nowait(tx)
        return tx.txid()

    async def next_tx(self):
        tx = await util.wait_for2(self._tx_queue.get(), timeout=10)
        return tx

    def is_connected(self):
        return True


SWAP_FUNDING_TX = "01000000000101500e9d67647481864edfb020b5c45e1c40d90f06b0130f9faed1a5149c6d26450000000000ffffffff0226080300000000002200205059c44bf57534303ab8f090f06b7bde58f5d2522440247a1ff6b41bdca9348df312c20100000000160014021d4f3b17921d790e1c022367a5bb078ce4deb402483045022100d41331089a2031396a1db8e4dec6dda9cacefe1288644b92f8e08a23325aa19b02204159230691601f7d726e4e6e0b7124d3377620f400d699a01095f0b0a09ee26a012102d60315c72c0cefd41c6d07883c20b88be3fc37aac7912f0052722a95de0de71600000000"
SWAP_CLAIM_TX = "02000000000101f9db8580febd5c0f85b6f1576c83f7739109e3a2d772743e3217e9537fea7e89000000000001000000017005030000000000160014b113a47f3718da3fd161339a6681c150fef2cfe30347304402204c6d40103589b1a8177a37a824f0c66a3a7b22bc570b14c9e07965b56f6ace8f02203a35cffe0ab10de00f3e15ecf5aafdd2c7f6c62da11edd9054a1bce7a9e1455c0120f1939b5723155713855d7ebea6e174f77d41d669269e7f138856c3de190e7a366a8201208763a914d7a62ef0270960fe23f0f351b28caadab62c21838821030bfd61153816df786036ea293edce851d3a4b9f4a1c66bdc1a17f00ffef3d6b167750334ef24b1752102fc8128f17f9e666ea281c702171ab16c1dd2a4337b71f08970f5aa10c608a93268ac00000000"

SWAPDATA = SwapData(
    is_reverse=True,
    locktime=2420532,
    onchain_amount=198694,
    lightning_amount=200000,
    redeem_script=bytes.fromhex('8201208763a914d7a62ef0270960fe23f0f351b28caadab62c21838821030bfd61153816df786036ea293edce851d3a4b9f4a1c66bdc1a17f00ffef3d6b167750334ef24b1752102fc8128f17f9e666ea281c702171ab16c1dd2a4337b71f08970f5aa10c608a93268ac'),
    preimage=bytes.fromhex('f1939b5723155713855d7ebea6e174f77d41d669269e7f138856c3de190e7a36'),
    prepay_hash=None,
    privkey=bytes.fromhex('58fd0018a9a2737d1d6b81d380df96bf0c858473a9592015508a270a7c9b1d8d'),
    lockup_address='tb1q2pvugjl4w56rqw4c7zg0q6mmmev0t5jjy3qzg7sl766phh9fxjxsrtl77t',
    claim_to_output=None,
    funding_txid='897eea7f53e917323e7472d7a2e3099173f7836c57f1b6850f5cbdfe8085dbf9',
    spending_txid=None,
    is_redeemed=False,
)

txin = PartialTxInput(
    prevout=TxOutpoint(txid=bytes.fromhex(SWAPDATA.funding_txid), out_idx=0),
)
txin._trusted_value_sats = SWAPDATA.onchain_amount
txin, locktime = SwapManager.create_claim_txin(txin=txin, swap=SWAPDATA)
SWAP_SWEEP_INFO = SweepInfo(
    txin=txin,
    our_cltv_abs=locktime,
    txout=None,
    name='swap claim',
    can_be_batched=True,
    dust_override=False,
)


def test_unsigned_swap_claim_psbt_roundtrip():
    # TxBatcher saves a swap claim before its witness is signed. Its input must
    # not advertise a final scriptSig at that point.
    txin = copy.deepcopy(SWAP_SWEEP_INFO.txin)
    txin.witness_utxo = Transaction(SWAP_FUNDING_TX).outputs()[0]
    assert txin.script_sig is None
    txout = PartialTxOutput(scriptpubkey=b'\x51', value=txin.value_sats() - 1000)
    tx = PartialTransaction.from_io([txin], [txout], version=2)
    parsed = tx_from_any(str(tx), sanitize=False)
    assert parsed.inputs()[0].script_sig is None
    assert parsed.inputs()[0].witness_utxo == txin.witness_utxo


anchor_chan_ctx = Transaction(
    "02000000000101d24af3b7adefff5a068f736d64842c18da7087b41ba43ab5b999c545c5f1606501000000008d0d5d8"
    "0024a010000000000002200207b95cb2555b3f8fc246d26ac38023ec8edf423d70b41dfe17efc89baa6e0cc72740003"
    "000000000022002075f8af76a5b5c4b25e4aee3a4f96a190a168bde5d9761de8d45d3e49cd6f1d82040047304402200"
    "6524eb2f467bf1eacd2116ea79a80c182eb95e18d0fa24fc5c600581ec4aa5f02206f50bdfc3577ca3bc9892eade7d8"
    "1a9b06b9a8803296fad689af9fee9375191d0147304402202112d08ffa79010b1d698ca9fb0790119a42f7b70e183a2"
    "a05dbf79c32806d3b022001cd3e3aec8c1142c8689e9e679c684ea82dcde8c86cf8e55466c743b3647b1f0147522103"
    "0551e6017a0e9dbffd468c2a08ecf8446b532f0a6d5db291eb77026f2ef3deb421034f986fd43561d52a96b19fbdd0c"
    "296f0442034d3f3f63fc394320a95750d42a852ae08572d20"
)
chan_multisig_key = lnutil.Keypair(
    privkey="4c8b2c19d6528f54a4c900d87b3d8dbf746314925d126e0abf8e2ed965a9302f",
    pubkey="034f986fd43561d52a96b19fbdd0c296f0442034d3f3f63fc394320a95750d42a8",
)
anchor_txin = sweep_ctx_anchor(ctx=anchor_chan_ctx, multisig_key=chan_multisig_key)
ANCHOR_SWEEP_INFO = SweepInfo(
    name='local_anchor',
    our_cltv_abs=None,
    txin=anchor_txin,
    txout=None,
    can_be_batched=True,
    dust_override=True,
)


class TestTxBatcher(ElectrumTestCase):

    TESTNET = True

    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        console_stderr_handler.setLevel(logging.DEBUG)

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.config.FEE_POLICY = 'feerate:5000'

    @staticmethod
    def _give_wallet_stub_real_adb_lock(wallet_stub):
        wallet_stub.adb.lock = threading.RLock()
        return wallet_stub

    def _create_settled_lightning_wallet_file(self, path):
        channel_id = f'funding:{os.path.basename(path)}'
        batch_id = 'confirmed-recovery-batch'
        batch_key = f'lnwatcher:{channel_id}'
        spend_tx = Transaction(SWAP_CLAIM_TX)
        txid = spend_tx.txid()
        outpoint = spend_tx.inputs()[0].prevout.to_str()
        storage = WalletStorage(path)
        db = WalletDB('', storage=storage, upgrade=False)
        db.put('tx_batches', {batch_key: {
            'fee_policy_name': 'lnwatcher', 'txids': [txid],
            'prevout': f'{0x91:02x}' * 32 + ':0',
            'batch_key': batch_key, 'lightning_budget_id': channel_id,
            'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
        }})
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'pending': {batch_id: 600},
            'outpoints': {outpoint: [batch_id]},
            'txids': {batch_id: [txid]},
            'candidate_inputs': {batch_id: {txid: [outpoint]}},
        }})
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
        wallet_stub.save_db = db.write
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=1, height=lambda: 42)
        wallet_stub.adb.get_transaction.side_effect = lambda wanted: spend_tx if wanted == txid else None
        batcher = TxBatcher(wallet_stub)
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            batcher.finalize_lightning_fee_batch(
                channel_id, batch_id, actual_fee=500, txid=txid)
        batch = batcher.tx_batches[batch_key]
        batch._start_new_batch(None)
        db.write()
        return channel_id, batch_id, txid, outpoint, spend_tx, batch_key

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.network = MockNetwork(self.config)

    def create_standard_wallet_from_seed(self, seed_words, *, config=None, gap_limit=2):
        if config is None:
            config = self.config
        ks = keystore.from_seed(seed_words, passphrase='', for_multisig=False)
        return WalletIntegrityHelper.create_standard_wallet(ks, gap_limit=gap_limit, config=config)

    def _create_wallet(self):
        wallet = self.create_standard_wallet_from_seed(WALLET_DATA["seed"])
        wallet.start_network(self.network)
        wallet.txbatcher.SLEEP_INTERVAL = 0.01
        self.network.wallets.append(wallet)
        return wallet

    def test_btg_batch_fee_policies_use_declared_defaults_and_saved_overrides(self):
        wallet_stub = mock.Mock(config=self.config)

        def policy(name):
            batch = TxBatch(wallet_stub, {'txids': [], 'fee_policy_name': name})
            return batch.fee_policy

        self.assertFalse(self.config.is_set('fee_policy.lnwatcher'))
        self.assertEqual('feerate:5000', policy('default').get_descriptor())
        self.assertEqual('feerate:5000', policy('lnwatcher').get_descriptor())
        self.assertEqual(600, policy('lnwatcher').estimate_fee(120, network=None))

        self.config.FEE_POLICY = 'feerate:7000'
        self.assertEqual('feerate:7000', policy('default').get_descriptor())
        self.assertEqual('feerate:5000', policy('lnwatcher').get_descriptor())
        self.config.FEE_POLICY_LIGHTNING = 'feerate:8000'
        self.assertEqual('feerate:8000', policy('lnwatcher').get_descriptor())
        self.config.FEE_POLICY_SWAPS = 'feerate:9000'
        self.assertEqual('feerate:9000', policy('swaps').get_descriptor())

    def test_lightning_sweep_fee_budget_is_persisted_and_reorg_conservative(self):
        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock())
        wallet_stub.db = db
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=1, height=lambda: 42)
        confirmed_input = mock.Mock()
        confirmed_input.prevout.to_str.return_value = 'sweep:0'
        confirmed_tx = mock.Mock()
        confirmed_tx.inputs.return_value = [confirmed_input]
        wallet_stub.adb.get_transaction.return_value = confirmed_tx
        batcher = TxBatcher(wallet_stub)
        channel_id = 'funding:0'
        self.assertEqual(10_000, batcher.lightning_fee_cap(2_000_000))
        self.assertEqual(1_000, batcher.lightning_fee_cap(100_000))

        # A maliciously high quote is rejected; ordinary recovery remains allowed.
        batch_id = 'channel-batch-1'
        self.assertFalse(batcher.reserve_lightning_fee(
            channel_id, batch_id, 10_001, 10_000, txid='over-cap-tx',
            candidate_inputs=['sweep:0']))
        before_patch_count = len(db.pending_changes)
        self.assertTrue(batcher.reserve_lightning_fee(
            channel_id, batch_id, 6_000, 10_000, txid='low-fee-tx',
            outpoints=['sweep:0'],
            candidate_inputs=['sweep:0']))
        self.assertEqual(before_patch_count + 1, len(db.pending_changes))
        # RBF replaces the reservation instead of counting both transactions.
        self.assertTrue(batcher.reserve_lightning_fee(
            channel_id, batch_id, 9_000, 10_000, replacement=True, txid='high-fee-tx',
            outpoints=['sweep:0'],
            candidate_inputs=['sweep:0'], prior_txids=['low-fee-tx']))
        self.assertFalse(batcher.reserve_lightning_fee(
            channel_id, 'channel-batch-2', 1_001, 10_000, txid='other-over-cap-tx',
            candidate_inputs=['other-sweep:0']))
        self.assertEqual(
            {'spent': 0, 'pending': {batch_id: 9_000}, 'outpoints': {'sweep:0': [batch_id]},
             'txids': {batch_id: ['low-fee-tx', 'high-fee-tx']},
             'candidate_inputs': {batch_id: {'low-fee-tx': ['sweep:0'],
                                             'high-fee-tx': ['sweep:0']}},
             'settled': {}},
            db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id])

        # A new TxBatcher sees the same DB entry after restart. If fee data is
        # missing, retain the reservation instead of claiming it was spent.
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub.db = db
        restarted = TxBatcher(wallet_stub)
        restarted.finalize_lightning_fee_batch(channel_id, batch_id, actual_fee=None, txid='high-fee-tx')
        self.assertEqual(
            {'spent': 0, 'pending': {batch_id: 9_000}, 'outpoints': {'sweep:0': [batch_id]},
             'txids': {batch_id: ['low-fee-tx', 'high-fee-tx']},
             'candidate_inputs': {batch_id: {'low-fee-tx': ['sweep:0'],
                                             'high-fee-tx': ['sweep:0']}},
             'settled': {}},
            db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id])
        # A spender with a different txid cannot settle our reservation.
        restarted.finalize_lightning_fee_batch(
            channel_id, batch_id, actual_fee=8_000, txid='remote-spender')
        self.assertEqual(0, db.get_stored_item(
            'ln_lightning_sweep_fee_budgets', {})[channel_id]['spent'])
        # An older, lower-fee RBF version can confirm. Charge its actual fee,
        # not the maximum reserved for the replacement chain.
        before_patch_count = len(db.pending_changes)
        restarted.finalize_lightning_fee_batch(
            channel_id, batch_id, actual_fee=6_000, txid='low-fee-tx')
        self.assertEqual(before_patch_count + 1, len(db.pending_changes))
        self.assertEqual(
            {'spent': 6_000, 'reorg_reserve': 3_000,
             'pending': {}, 'outpoints': {}, 'txids': {}, 'candidate_inputs': {},
             'settled': {batch_id: {
                 'txid': 'low-fee-tx', 'height': 42, 'outpoints': ['sweep:0'],
             }}},
            db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id])
        # Keep the unmined replacement's 3,000-sat high-water difference so a
        # reorg cannot combine that version with a later independent sweep.
        self.assertFalse(restarted.reserve_lightning_fee(
            channel_id, 'channel-batch-2', 4_000, 10_000, txid='other-high-tx',
            candidate_inputs=['other-sweep:0']))
        self.assertTrue(restarted.reserve_lightning_fee(
            channel_id, 'channel-batch-2', 1_000, 10_000, txid='independent-low-fee',
            candidate_inputs=['sweep:2']))
        self.assertFalse(restarted.reserve_lightning_fee(channel_id, 'zero-cap', 0, 0))

        release_channel_id = 'funding-release:0'
        release_id = 'channel-batch-release'
        self.assertTrue(restarted.reserve_lightning_fee(
            release_channel_id, release_id, 5_000, 10_000, outpoints=['sweep:0'],
            txid='release-low-fee', candidate_inputs=['sweep:0']))
        previous_fee, previous_outpoints, previous_txids = restarted.get_lightning_fee_reservation_snapshot(
            release_channel_id, release_id, ['sweep:0', 'sweep:1'])
        self.assertTrue(restarted.reserve_lightning_fee(
            release_channel_id, release_id, 8_000, 10_000, replacement=True,
            outpoints=['sweep:0', 'sweep:1'], txid='release-high-fee',
            candidate_inputs=['sweep:0', 'sweep:1'], prior_txids=['release-low-fee']))
        restarted.release_lightning_fee_reservation(
            release_channel_id, release_id, previous_fee=previous_fee,
            previous_outpoints=previous_outpoints, previous_txids=previous_txids)
        release_entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[release_channel_id]
        self.assertEqual(5_000, release_entry['pending'][release_id])
        self.assertEqual([release_id], release_entry['outpoints']['sweep:0'])
        self.assertNotIn('sweep:1', release_entry['outpoints'])

    def test_disjoint_signed_candidates_cannot_share_replacement_allowance(self):
        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = mock.Mock(db=db)
        batcher = TxBatcher(wallet_stub)
        channel_id = 'funding:disjoint'
        batch_id = 'same-logical-batch'
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            self.assertTrue(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000,
                txid='signed-A', candidate_inputs=['outpoint-A:0']))
            # A disjoint candidate is an independent exposure, even if a
            # caller mistakenly presents it under the prior batch ID.
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, replacement=True,
                txid='signed-B', candidate_inputs=['outpoint-B:0'],
                prior_txids=['signed-A']))
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, 'independent-B', 600, 1_000,
                txid='signed-B', candidate_inputs=['outpoint-B:0']))
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600}, dict(entry['pending']))
        self.assertEqual({batch_id: ['signed-A']}, dict(entry['txids']))
        self.assertEqual({batch_id: {'signed-A': ['outpoint-A:0']}},
                         dict(entry['candidate_inputs']))

    def test_legacy_fee_reservation_without_input_proof_fails_closed_after_restart(self):
        channel_id = 'funding:old-format'
        batch_id = 'legacy-batch'
        db = WalletDB('', storage=None, upgrade=False)
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0,
            'pending': {batch_id: 600},
            'outpoints': {},
            'txids': {batch_id: ['signed-A']},
        }})
        # Exercise the old entry as loaded from a wallet file, where the new
        # candidate input map does not exist and the caller has no txids in
        # its reconstructed batch yet.
        reopened_db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = mock.Mock(db=reopened_db)
        batcher = TxBatcher(wallet_stub)
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, replacement=True,
                txid='disjoint-B', candidate_inputs=['outpoint-B:0'],
                prior_txids=[]))
        entry = reopened_db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600}, dict(entry['pending']))
        self.assertEqual({batch_id: ['signed-A']}, dict(entry['txids']))
        self.assertNotIn('candidate_inputs', entry)

    def test_incomplete_legacy_transaction_cannot_create_fee_reservation(self):
        channel_id = 'funding:incomplete-legacy'
        batch_id = 'same-logical-batch'
        legacy_input = PartialTxInput(
            prevout=TxOutpoint(bytes.fromhex('31' * 32), 0))
        legacy_input.script_descriptor = descriptor.get_singlesig_descriptor_from_legacy_leaf(
            pubkey='02e61d176da16edd1d258a200ad9759ef63adf8e14cd97f53227bae35cdb84d2f6',
            script_type='p2pkh')
        legacy_tx = PartialTransaction.from_io(
            [legacy_input], [PartialTxOutput(scriptpubkey=b'\x51', value=1_000)], version=2)
        self.assertIsNone(legacy_tx.txid())

        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = mock.Mock(db=db)
        batcher = TxBatcher(wallet_stub)
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            # No reservation is allowed until this legacy-input transaction
            # has a stable ID that can be tied to its persisted input proof.
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, txid=legacy_tx.txid(),
                candidate_inputs=[legacy_input.prevout.to_str()]))

        reopened_db = WalletDB(db.dump(), storage=None, upgrade=False)
        reopened_batcher = TxBatcher(mock.Mock(db=reopened_db))
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            # A disjoint retry can reserve the allowance only after supplying
            # a stable transaction ID; the rejected legacy candidate left no
            # pending charge behind across the database restart.
            self.assertTrue(reopened_batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, replacement=True,
                txid='stable-disjoint-retry', candidate_inputs=['retry:0'],
                prior_txids=[]))
        entry = reopened_db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600}, dict(entry['pending']))
        self.assertEqual({batch_id: ['stable-disjoint-retry']}, dict(entry['txids']))
        self.assertEqual({batch_id: {'stable-disjoint-retry': ['retry:0']}},
                         dict(entry['candidate_inputs']))

    def test_failed_replacement_signing_restores_conflict_proof(self):
        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = mock.Mock(db=db)
        batcher = TxBatcher(wallet_stub)
        channel_id = 'funding:failed-replacement'
        batch_id = 'same-logical-batch'
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            self.assertTrue(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000,
                txid='signed-A', candidate_inputs=['outpoint-A:0']))
            snapshot = batcher.get_lightning_fee_reservation_snapshot(
                channel_id, batch_id, ['outpoint-A:0', 'outpoint-B:0'])
            # This candidate genuinely conflicts with A, so its tentative
            # higher allowance can be reserved before signing.
            self.assertTrue(batcher.reserve_lightning_fee(
                channel_id, batch_id, 700, 1_000, replacement=True,
                txid='unsigned-overlap-B', candidate_inputs=['outpoint-A:0', 'outpoint-B:0'],
                prior_txids=['signed-A']))
            # Signing failed before the candidate entered TxBatch.txids.
            previous_fee, previous_outpoints, previous_txids = snapshot
            batcher.release_lightning_fee_reservation(
                channel_id, batch_id, previous_fee=previous_fee,
                previous_outpoints=previous_outpoints, previous_txids=previous_txids)
            entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
            self.assertEqual({batch_id: 600}, dict(entry['pending']))
            self.assertEqual({batch_id: ['signed-A']}, dict(entry['txids']))
            self.assertEqual({batch_id: {'signed-A': ['outpoint-A:0']}},
                             dict(entry['candidate_inputs']))
            # The restored proof still prevents fee sharing with a disjoint
            # candidate after the failed signing attempt.
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, replacement=True,
                txid='disjoint-B', candidate_inputs=['outpoint-B:0'],
                prior_txids=['signed-A']))

    async def test_run_iteration_keeps_conflict_proof_after_signing_failure(self):
        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = mock.Mock()
        wallet_stub.db = db
        wallet_stub.txbatcher = TxBatcher(wallet_stub)
        wallet_stub.save_db = mock.Mock()
        wallet_stub.adb.add_transaction = mock.Mock()
        wallet_stub.adb.remove_transaction = mock.Mock()
        wallet_stub.network.try_broadcasting = mock.AsyncMock(return_value=True)
        channel_id = 'funding:sign-failure'
        batch_id = 'same-logical-batch'
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            self.assertTrue(wallet_stub.txbatcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, txid='candidate-A',
                candidate_inputs=[f'{0x11:02x}' * 32 + ':0']))
            batch = TxBatch(wallet_stub, {
                'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                'batch_key': f'lnwatcher:{channel_id}',
                'lightning_budget_id': channel_id, 'lightning_fee_cap': 1_000,
                'lightning_fee_batch_id': batch_id,
            }, batch_key=f'lnwatcher:{channel_id}')
            batch.find_base_tx = mock.AsyncMock(return_value=None)
            batch.sign_transaction = mock.AsyncMock(return_value=None)
            batch._new_base_tx = mock.Mock()

            def candidate(txid, fee, inputs):
                tx = mock.Mock()
                tx.add_info_from_wallet = mock.Mock()
                tx.txid.return_value = txid
                tx.get_fee.return_value = fee
                tx.inputs.return_value = [
                    PartialTxInput(prevout=TxOutpoint(bytes.fromhex(
                        f'{value:02x}' * 32), 0)) for value in inputs
                ]
                return tx

            # The overlapping candidate reserves tentatively, then signing
            # fails before _new_base_tx persists its txid. Rollback must keep
            # A's prior persisted candidate proof intact.
            batch.create_next_transaction = mock.Mock(
                return_value=candidate('unsigned-overlap-B', 700, [0x11, 0x22]))
            await batch.run_iteration()
            entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
            self.assertEqual({batch_id: 600}, dict(entry['pending']))
            self.assertEqual({batch_id: ['candidate-A']}, dict(entry['txids']))
            self.assertEqual({batch_id: {'candidate-A': [
                f'{0x11:02x}' * 32 + ':0']}}, dict(entry['candidate_inputs']))
            self.assertEqual([], batch._batch_txids)

            # A disjoint candidate then fails before signing; the restored
            # candidate-A proof continues to protect the high-water allowance.
            batch.create_next_transaction = mock.Mock(
                return_value=candidate('disjoint-B', 600, [0x22]))
            await batch.run_iteration()
            batch.sign_transaction.assert_awaited_once()
            wallet_stub.network.try_broadcasting.assert_not_awaited()
            entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
            self.assertEqual({batch_id: 600}, dict(entry['pending']))
            self.assertEqual({batch_id: ['candidate-A']}, dict(entry['txids']))

    def test_recreated_lightning_batch_gets_a_fresh_pending_fee_id(self):
        wallet_stub = mock.Mock()
        wallet_stub.db = WalletDB('', storage=None, upgrade=False)
        batcher = TxBatcher(wallet_stub)
        first = TxBatch(wallet_stub, {'txids': [], 'prevout': None, 'fee_policy_name': 'lnwatcher'},
                        batch_key='lnwatcher:funding:0')
        first.set_lightning_fee_budget('funding:0', 2_000_000)
        self.assertTrue(batcher.reserve_lightning_fee(
            'funding:0', first._lightning_fee_batch_id, 6_000, 10_000,
            txid='first-batch-tx', candidate_inputs=['first-input:0']))
        second = TxBatch(wallet_stub, {'txids': [], 'prevout': None, 'fee_policy_name': 'lnwatcher'},
                         batch_key='lnwatcher:funding:0')
        second.set_lightning_fee_budget('funding:0', 2_000_000)
        self.assertNotEqual(first._lightning_fee_batch_id, second._lightning_fee_batch_id)
        self.assertTrue(batcher.reserve_lightning_fee(
            'funding:0', second._lightning_fee_batch_id, 4_000, 10_000,
            txid='second-batch-tx', candidate_inputs=['second-input:0']))
        pending = wallet_stub.db.get_stored_item(
            'ln_lightning_sweep_fee_budgets', {})['funding:0']['pending']
        self.assertEqual({first._lightning_fee_batch_id: 6_000,
                          second._lightning_fee_batch_id: 4_000}, dict(pending))

        stale_storage = {
            'txids': [], 'prevout': 'old-input:0', 'fee_policy_name': 'lnwatcher',
            'lightning_budget_id': 'funding:0', 'lightning_fee_cap': 10_000,
            'batch_key': 'lnwatcher:funding:0',
        }
        stale = TxBatch(wallet_stub, stale_storage, batch_key='lnwatcher:funding:0')
        prior_id = stale._lightning_fee_batch_id
        stale._start_new_batch(None)
        self.assertIsNone(stale_storage['prevout'])
        self.assertNotEqual(prior_id, stale._lightning_fee_batch_id)

    async def test_lightning_batch_survives_transient_iteration_failure_and_restarts(self):
        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = mock.Mock()
        wallet_stub.db = db
        wallet_stub.config = self.config
        wallet_stub.network.is_connected.return_value = True
        wallet_stub.adb.get_local_height.return_value = 42
        wallet_stub.adb.db.get_spent_outpoint.return_value = None
        batcher = TxBatcher(wallet_stub)
        wallet_stub.txbatcher = batcher
        batcher.SLEEP_INTERVAL = 0.001

        channel_id = 'funding:0'
        batch_key = f'lnwatcher:{channel_id}'
        txin = PartialTxInput(prevout=TxOutpoint(bytes.fromhex('11' * 32), 0))
        sweep = SweepInfo(
            name='recovery', our_cltv_abs=None, txin=txin, txout=None,
            can_be_batched=True, dust_override=True,
        )
        first_failure = asyncio.Event()
        retry_started = asyncio.Event()
        wait_for_retry_to_stop = asyncio.Event()
        calls = 0

        async def fail_once_then_wait():
            nonlocal calls
            calls += 1
            if calls == 1:
                first_failure.set()
                raise OSError('temporary wallet database error')
            retry_started.set()
            await wait_for_retry_to_stop.wait()

        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            batcher.add_sweep_input(
                'lnwatcher', sweep,
                lightning_channel_id=channel_id, lightning_capacity=100_000,
            )
            batch = batcher.tx_batches[batch_key]
            batch_id = batch._lightning_fee_batch_id
            self.assertEqual(1_000, batch._lightning_fee_cap)
            self.assertTrue(batcher.reserve_lightning_fee(
                channel_id, batch_id, 600, 1_000, txid='unbroadcast-low-fee',
                candidate_inputs=[txin.prevout.to_str()]))
            batch.run_iteration = fail_once_then_wait

            task = asyncio.create_task(batcher.run_batch(batch_key, batch))
            await asyncio.wait_for(first_failure.wait(), timeout=1)
            try:
                await asyncio.wait_for(retry_started.wait(), timeout=3)
            except asyncio.TimeoutError:
                # The old loop breaks after the exception, and run_batch then
                # removes this unfinished persisted recovery batch.
                pass
            if not task.done():
                task.cancel()
                with self.assertRaises(asyncio.CancelledError):
                    await task

            self.assertIn(batch_key, db.get_stored_item('tx_batches', {}))
            self.assertTrue(task.cancelled() or task.exception() is None)

            # TxBatchFailure also ends batch.run(). The outer batch runner
            # must retain an unfinished batch and retry it with backoff.
            batch_failure_retry = asyncio.Event()
            batch_failure_release = asyncio.Event()
            batch_failure_calls = 0

            async def fail_with_batch_error_once_then_wait():
                nonlocal batch_failure_calls
                batch_failure_calls += 1
                if batch_failure_calls == 1:
                    raise TxBatchFailure('temporary parent transaction lookup failure')
                batch_failure_retry.set()
                await batch_failure_release.wait()

            batch.run_iteration = fail_with_batch_error_once_then_wait
            failure_task = asyncio.create_task(batcher.run_batch(batch_key, batch))
            await asyncio.wait_for(batch_failure_retry.wait(), timeout=3)
            failure_task.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await failure_task
            self.assertIn(batch_key, db.get_stored_item('tx_batches', {}))

            # A wallet restart reconstructs the batch and the watcher queues
            # the still-unspent recovery input again.
            db = WalletDB(db.dump(), storage=None, upgrade=False)
            wallet_stub.db = db
            wallet_stub.adb.db.get_spent_outpoint.return_value = None
            restarted_batcher = TxBatcher(wallet_stub)
            wallet_stub.txbatcher = restarted_batcher
            restarted_batcher.SLEEP_INTERVAL = 0.001
            restarted = restarted_batcher.tx_batches[batch_key]
            self.assertEqual(batch_id, restarted._lightning_fee_batch_id)
            self.assertTrue(restarted._awaiting_lightning_sweep_replay)
            # The batch runner may start before the watcher reconstructs its
            # volatile inputs. It must not delete the persisted fee ID first.
            restarted.run_iteration = mock.AsyncMock(return_value=None)
            runner_first = asyncio.create_task(restarted_batcher.run_batch(batch_key, restarted))
            await asyncio.sleep(0.02)
            self.assertFalse(runner_first.done())
            self.assertIn(batch_key, restarted_batcher.tx_batches)
            self.assertIn(batch_key, db.get_stored_item('tx_batches', {}))
            runner_first.cancel()
            with self.assertRaises(asyncio.CancelledError):
                await runner_first
            restarted_batcher.add_sweep_input(
                'lnwatcher', sweep,
                lightning_channel_id=channel_id, lightning_capacity=100_000,
            )
            restarted.run_iteration = TxBatch.run_iteration.__get__(restarted, TxBatch)
            self.assertFalse(restarted._awaiting_lightning_sweep_replay)
            self.assertIn(txin.prevout, restarted.batch_inputs)

            async def sign(tx):
                return tx

            async def broadcast(tx, name):
                return True

            def remember_base(tx):
                restarted._batch_txids.append(tx.txid())
                restarted.storage['txids'] = restarted._batch_txids

            restarted.find_base_tx = mock.AsyncMock(return_value=None)
            restarted._new_base_tx = mock.Mock(side_effect=remember_base)
            restarted.sign_transaction = mock.AsyncMock(side_effect=sign)
            wallet_stub.save_db = mock.Mock()
            wallet_stub.adb.add_transaction = mock.Mock()
            wallet_stub.adb.remove_transaction = mock.Mock()
            wallet_stub.network.try_broadcasting = mock.AsyncMock(side_effect=broadcast)

            def tx_at_fee(fee, txid):
                tx = mock.Mock()
                tx.add_info_from_wallet = mock.Mock()
                tx.get_fee.return_value = fee
                tx.txid.return_value = txid
                tx.inputs.return_value = [txin]
                return tx

            # A higher quote above the per-channel cap remains blocked.
            restarted.create_next_transaction = mock.Mock(return_value=tx_at_fee(1_001, 'over-cap'))
            await restarted.run_iteration()
            wallet_stub.network.try_broadcasting.assert_not_awaited()
            pending = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]['pending']
            self.assertEqual({batch_id: 600}, dict(pending))

            # A within-cap dynamic fee increase reuses the reserved batch ID;
            # the transaction is broadcast once after restart.
            restarted.create_next_transaction = mock.Mock(return_value=tx_at_fee(800, 'recovered-fee'))
            await restarted.run_iteration()
            wallet_stub.network.try_broadcasting.assert_awaited_once()
            self.assertEqual(batch_id, restarted._lightning_fee_batch_id)
            pending = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]['pending']
            self.assertEqual({batch_id: 800}, dict(pending))

    async def test_confirmed_replay_settles_and_finishes_restored_batch(self):
        channel_id = 'funding:confirmed-replay'
        batch_id = 'confirmed-batch'
        batch_key = f'lnwatcher:{channel_id}'
        closing_tx = Transaction(SWAP_FUNDING_TX)
        closing_tx.is_complete = mock.Mock(return_value=True)
        spend_tx = Transaction(SWAP_CLAIM_TX)
        txid = spend_tx.txid()
        outpoint = spend_tx.inputs()[0].prevout.to_str()
        db = WalletDB('', storage=None, upgrade=False)
        db.put('tx_batches', {batch_key: {
            'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
            'batch_key': batch_key, 'lightning_budget_id': channel_id,
            'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
        }})
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'pending': {batch_id: 600},
            'outpoints': {outpoint: [batch_id]},
            'txids': {batch_id: [txid]},
            'candidate_inputs': {batch_id: {txid: [outpoint]}},
        }})
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
        wallet_stub.network.is_connected.return_value = True
        batcher = TxBatcher(wallet_stub)
        wallet_stub.txbatcher = batcher
        batcher.SLEEP_INTERVAL = 0.001
        batch = batcher.tx_batches[batch_key]
        batch.run_iteration = mock.AsyncMock(return_value=None)
        self.assertTrue(batch._awaiting_lightning_sweep_replay)

        # Start the batch runner before LNWatcher processes the confirmed
        # spender. The persisted reservation must remain until that pass.
        runner = asyncio.create_task(batcher.run_batch(batch_key, batch))
        await asyncio.sleep(0.02)
        self.assertFalse(runner.done())
        self.assertIn(batch_key, db.get_stored_item('tx_batches', {}))

        batcher.actual_lightning_fee = mock.Mock(return_value=500)

        # Exercise LNWatcher's real ordering: maybe_redeem sees a confirmed
        # spender first and TxBatch.add_sweep_input returns early; the watcher
        # then settles that spender and completes the full output pass.
        watcher = object.__new__(LNWatcher)
        watcher.logger = mock.Mock()
        watcher.adb = wallet_stub.adb
        watcher.adb.get_local_height.return_value = 100
        watcher.adb.get_spender.return_value = txid
        watcher.adb.db.get_spent_outpoint.return_value = txid
        watcher.adb.is_deeply_mined.return_value = False
        watcher.adb.get_tx_height.return_value = SimpleNamespace(conf=1, height=lambda: 1)
        watcher.adb.get_transaction.side_effect = lambda wanted: {
            closing_tx.txid(): closing_tx, txid: spend_tx,
        }.get(wanted)
        watcher._pending_force_closes = {}
        watcher.lnworker = mock.Mock()
        watcher.lnworker.wallet = wallet_stub
        channel = mock.Mock()
        channel.funding_outpoint.to_str.return_value = channel_id
        channel.get_id_for_log.return_value = 'test-channel'
        channel.get_ctx_sweep_info.return_value = (
            False, {outpoint: SWAP_SWEEP_INFO._replace(dust_override=True)})
        channel.maybe_sweep_htlcs.return_value = {}
        watcher.lnworker.channel_by_txo.return_value = channel
        watcher._get_channel_capacity = mock.Mock(return_value=100_000)
        watcher.maybe_extract_preimage = mock.Mock()
        watcher.maybe_add_accounting_address = mock.Mock()
        watcher.maybe_add_pending_forceclose = mock.Mock()
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            await watcher.sweep_commitment_transaction(channel_id, closing_tx)
        self.assertFalse(batch._awaiting_lightning_sweep_replay)
        await asyncio.wait_for(runner, timeout=2)
        self.assertNotIn(batch_key, db.get_stored_item('tx_batches', {}))
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({}, dict(entry['pending']))
        self.assertEqual(500, entry['spent'])
        self.assertEqual(100, entry['reorg_reserve'])
        # The settled transaction's high-water remainder remains reserved in
        # case the confirmation is later reorganized.
        self.assertFalse(batcher.reserve_lightning_fee(
            channel_id, 'reorg-over-cap', 401, 1_000,
            txid='reorg-candidate', candidate_inputs=[outpoint]))

    async def test_expired_replay_finishes_batch_without_refunding_candidate(self):
        channel_id = 'funding:expired-replay'
        batch_id = 'expired-batch'
        batch_key = f'lnwatcher:{channel_id}'
        txin = PartialTxInput(prevout=TxOutpoint(bytes.fromhex('44' * 32), 0))
        outpoint = txin.prevout.to_str()
        candidate_txid = 'possibly-signed-candidate'
        db = WalletDB('', storage=None, upgrade=False)
        db.put('tx_batches', {batch_key: {
            'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
            'batch_key': batch_key, 'lightning_budget_id': channel_id,
            'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
        }})
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'pending': {batch_id: 600},
            'outpoints': {outpoint: [batch_id]},
            'txids': {batch_id: [candidate_txid]},
            'candidate_inputs': {batch_id: {candidate_txid: [outpoint]}},
        }})
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
        wallet_stub.network.is_connected.return_value = True
        wallet_stub.adb.get_local_height.return_value = 100
        batcher = TxBatcher(wallet_stub)
        wallet_stub.txbatcher = batcher
        batcher.SLEEP_INTERVAL = 0.001
        batch = batcher.tx_batches[batch_key]
        batch.run_iteration = mock.AsyncMock(return_value=None)
        runner = asyncio.create_task(batcher.run_batch(batch_key, batch))
        await asyncio.sleep(0.02)
        self.assertFalse(runner.done())

        expired_sweep = SweepInfo(
            name='expired recovery', our_cltv_abs=None, txin=txin, txout=None,
            can_be_batched=True, dust_override=True, expiry_height=100)
        batcher.add_sweep_input(
            'lnwatcher', expired_sweep,
            lightning_channel_id=channel_id, lightning_capacity=100_000)
        self.assertTrue(batch._awaiting_lightning_sweep_replay)
        # LNWatcher completes a full, error-free commitment output pass. Expiry
        # ends the replay wait but does not prove the persisted candidate was
        # never signed or broadcast, so its fee state must remain charged.
        batcher.complete_lightning_sweep_replay(channel_id, [])
        self.assertTrue(batch._awaiting_lightning_sweep_replay)
        self.assertFalse(runner.done())
        # A verified terminal output counts as replayed; only then may the
        # empty batch record be removed. The fee ledger remains untouched.
        batcher.complete_lightning_sweep_replay(channel_id, [outpoint])
        await asyncio.wait_for(runner, timeout=2)
        self.assertNotIn(batch_key, db.get_stored_item('tx_batches', {}))
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600}, dict(entry['pending']))
        self.assertEqual({batch_id: [candidate_txid]}, dict(entry['txids']))
        self.assertEqual({batch_id: {candidate_txid: [outpoint]}},
                         dict(entry['candidate_inputs']))

    async def test_unverified_spender_report_does_not_finish_recovery_batch(self):
        channel_id = 'funding:unverified-spender'
        batch_id = 'recovered-batch'
        batch_key = f'lnwatcher:{channel_id}'
        sweep_info = SWAP_SWEEP_INFO._replace(dust_override=True)
        outpoint = sweep_info.txin.prevout.to_str()
        candidate_txid = 'persisted-possibly-signed-candidate'
        db = WalletDB('', storage=None, upgrade=False)
        db.put('tx_batches', {batch_key: {
            'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
            'batch_key': batch_key, 'lightning_budget_id': channel_id,
            'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
        }})
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'pending': {batch_id: 600},
            'outpoints': {outpoint: [batch_id]},
            'txids': {batch_id: [candidate_txid]},
            'candidate_inputs': {batch_id: {candidate_txid: [outpoint]}},
        }})
        # Exercise reconstruction from the actual serialized wallet state.
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = mock.Mock(db=db)
        wallet_stub.network.is_connected.return_value = True
        wallet_stub.adb.get_local_height.return_value = 100
        wallet_stub.adb.db.get_spent_outpoint.return_value = 'unverified-spender'
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=0, height=lambda: 123)
        batcher = TxBatcher(wallet_stub)
        wallet_stub.txbatcher = batcher
        batcher.SLEEP_INTERVAL = 0.001
        batch = batcher.tx_batches[batch_key]
        batch.run_iteration = mock.AsyncMock(return_value=None)
        runner = asyncio.create_task(batcher.run_batch(batch_key, batch))
        await asyncio.sleep(0.02)
        self.assertFalse(runner.done())
        self.assertTrue(batch._awaiting_lightning_sweep_replay)

        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            # A positive ADB height with zero confirmations is an unverified
            # server report: skip queuing this pass, but do not complete replay.
            self.assertFalse(batcher.add_sweep_input(
                'lnwatcher', sweep_info,
                lightning_channel_id=channel_id, lightning_capacity=100_000))
            self.assertEqual({}, dict(batch.batch_inputs))
            self.assertTrue(batch._awaiting_lightning_sweep_replay)

            # When that report disappears, retry on the same restored batch
            # identity and retain the original fee reservation.
            wallet_stub.adb.db.get_spent_outpoint.return_value = None
            self.assertTrue(batcher.add_sweep_input(
                'lnwatcher', sweep_info,
                lightning_channel_id=channel_id, lightning_capacity=100_000))
        self.assertIs(batch, batcher.tx_batches[batch_key])
        self.assertEqual(batch_id, batch._lightning_fee_batch_id)
        self.assertIn(sweep_info.txin.prevout, batch.batch_inputs)
        self.assertFalse(batch._awaiting_lightning_sweep_replay)
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600}, dict(entry['pending']))
        runner.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await runner

    async def test_replay_completion_keeps_saved_prevout_tracking_active(self):
        channel_id = 'funding:saved-transaction'
        batch_id = 'saved-batch'
        batch_key = f'lnwatcher:{channel_id}'
        db = WalletDB('', storage=None, upgrade=False)
        db.put('tx_batches', {batch_key: {
            'fee_policy_name': 'lnwatcher', 'txids': [],
            'prevout': f'{0x77:02x}' * 32 + ':0',
            'batch_key': batch_key, 'lightning_budget_id': channel_id,
            'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
        }})
        saved_outpoint = f'{0x78:02x}' * 32 + ':0'
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'pending': {batch_id: 600},
            'outpoints': {saved_outpoint: [batch_id]},
            'txids': {batch_id: []},
            'candidate_inputs': {batch_id: {}},
        }})
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
        wallet_stub.network.is_connected.return_value = True
        batcher = TxBatcher(wallet_stub)
        wallet_stub.txbatcher = batcher
        batcher.SLEEP_INTERVAL = 0.001
        batch = batcher.tx_batches[batch_key]
        batch.find_base_tx = mock.AsyncMock(return_value=None)
        batch.create_next_transaction = mock.Mock(return_value=None)
        runner = asyncio.create_task(batcher.run_batch(batch_key, batch))
        await asyncio.sleep(0.02)
        batcher.complete_lightning_sweep_replay(channel_id, [saved_outpoint])
        await asyncio.sleep(0.02)
        self.assertGreater(batch.find_base_tx.await_count, 0)
        self.assertFalse(runner.done())
        self.assertFalse(batch._awaiting_lightning_sweep_replay)
        self.assertIn(batch_key, db.get_stored_item('tx_batches', {}))
        self.assertEqual(f'{0x77:02x}' * 32 + ':0', batch._prevout)
        self.assertEqual([], batch._batch_txids)
        runner.cancel()
        with self.assertRaises(asyncio.CancelledError):
            await runner

    async def test_replay_completion_requires_every_persisted_sweep_outpoint(self):
        channel_id = 'funding:secondary-replay'
        batch_id = 'secondary-batch'
        batch_key = f'lnwatcher:{channel_id}'
        top_outpoint = f'{0x81:02x}' * 32 + ':0'
        secondary_outpoint = f'{0x82:02x}' * 32 + ':1'
        legacy_outpoint = f'{0x83:02x}' * 32 + ':2'
        candidate_txid = 'candidate-with-secondary'
        legacy_batch_id = 'legacy-deferred-batch'
        legacy_batch_key = f'lnwatcher:{channel_id}:legacy'
        db = WalletDB('', storage=None, upgrade=False)
        db.put('tx_batches', {
            batch_key: {
                'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                'batch_key': batch_key, 'lightning_budget_id': channel_id,
                'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
            },
            legacy_batch_key: {
                'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                'batch_key': legacy_batch_key, 'lightning_budget_id': channel_id,
                'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': legacy_batch_id,
            },
        })
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'pending': {batch_id: 600, legacy_batch_id: 200},
            'outpoints': {
                top_outpoint: [batch_id], secondary_outpoint: [batch_id],
                legacy_outpoint: [legacy_batch_id],
            },
            'txids': {batch_id: [candidate_txid], legacy_batch_id: ['legacy-candidate']},
            'candidate_inputs': {
                batch_id: {candidate_txid: [top_outpoint, secondary_outpoint]},
                legacy_batch_id: {'legacy-candidate': [legacy_outpoint]},
            },
        }})
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
        batcher = TxBatcher(wallet_stub)
        batch = batcher.tx_batches[batch_key]
        self.assertTrue(batch._awaiting_lightning_sweep_replay)
        # A top-level pass that never discovers the secondary HTLC output is
        # insufficient, even if every output it did see was handled.
        batcher.complete_lightning_sweep_replay(channel_id, {top_outpoint})
        self.assertTrue(batch._awaiting_lightning_sweep_replay)
        self.assertTrue(batcher.tx_batches[legacy_batch_key]._awaiting_lightning_sweep_replay)
        # Once the secondary output is explicitly replayed, the wait can end;
        # its candidate reservation remains charged.
        batcher.complete_lightning_sweep_replay(
            channel_id, {top_outpoint, secondary_outpoint})
        self.assertFalse(batch._awaiting_lightning_sweep_replay)
        # The unrelated deferred/legacy output does not pin a fully proved
        # batch, but its own reservation remains waiting and charged.
        self.assertTrue(batcher.tx_batches[legacy_batch_key]._awaiting_lightning_sweep_replay)
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600, legacy_batch_id: 200}, dict(entry['pending']))

    async def test_settled_replay_proof_survives_wallet_storage_reopen(self):
        wallet_path = os.path.join(self.electrum_path, 'settled-replay-wallet')
        channel_id, old_batch_id, txid, outpoint, spend_tx, batch_key = (
            self._create_settled_lightning_wallet_file(wallet_path))

        # A distinct WalletStorage and WalletDB instance models a process
        # restart after fee settlement and batch ID rotation but before delete.
        reopened_storage = WalletStorage(wallet_path)
        reopened_db = WalletDB(reopened_storage.read(), storage=reopened_storage, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=reopened_db))
        wallet_stub.txbatcher = None
        wallet_stub.network.is_connected.return_value = True
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=1, height=lambda: 42)
        wallet_stub.adb.get_transaction.side_effect = lambda wanted: spend_tx if wanted == txid else None
        batcher = TxBatcher(wallet_stub)
        wallet_stub.txbatcher = batcher
        batcher.SLEEP_INTERVAL = 0.001
        batch = batcher.tx_batches[batch_key]
        batch.run_iteration = mock.AsyncMock(return_value=None)
        self.assertNotEqual(old_batch_id, batch._lightning_fee_batch_id)
        self.assertEqual([old_batch_id], list(batch.storage['lightning_settled_batch_ids']))
        self.assertTrue(batch._awaiting_lightning_sweep_replay)

        runner = asyncio.create_task(batcher.run_batch(batch_key, batch))
        await asyncio.sleep(0.02)
        self.assertFalse(runner.done())
        batcher.complete_lightning_sweep_replay(channel_id, [outpoint])
        self.assertFalse(batch._awaiting_lightning_sweep_replay)
        await asyncio.wait_for(runner, timeout=2)
        self.assertNotIn(batch_key, reopened_db.get_stored_item('tx_batches', {}))

        entry = reopened_db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual(500, entry['spent'])
        self.assertEqual(100, entry['reorg_reserve'])
        self.assertEqual({}, dict(entry['pending']))
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, 'independent-over-cap', 401, 1_000,
                txid='independent-candidate', candidate_inputs=['other:0']))
        self.assertEqual(500, entry['spent'])
        self.assertEqual(100, entry['reorg_reserve'])

    async def test_reorged_settlement_proof_does_not_clear_replay_or_refund(self):
        wallet_path = os.path.join(self.electrum_path, 'reorged-settled-replay-wallet')
        channel_id, _, txid, outpoint, spend_tx, batch_key = (
            self._create_settled_lightning_wallet_file(wallet_path))
        reopened_storage = WalletStorage(wallet_path)
        reopened_db = WalletDB(reopened_storage.read(), storage=reopened_storage, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=reopened_db))
        wallet_stub.network.is_connected.return_value = True
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=0, height=lambda: 42)  # server still reports height, but SPV no longer confirms it
        wallet_stub.adb.get_transaction.side_effect = lambda wanted: spend_tx if wanted == txid else None
        batcher = TxBatcher(wallet_stub)
        batch = batcher.tx_batches[batch_key]
        current_batch_id = batch._lightning_fee_batch_id
        retry_outpoint = f'{0xa2:02x}' * 32 + ':1'
        entry = batcher._copy_lightning_fee_entry(
            reopened_db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id])
        entry['pending'][current_batch_id] = 200
        entry['outpoints'][retry_outpoint] = [current_batch_id]
        entry['txids'][current_batch_id] = ['new-candidate']
        entry['candidate_inputs'][current_batch_id] = {'new-candidate': [retry_outpoint]}
        budgets = dict(reopened_db.get_stored_item('ln_lightning_sweep_fee_budgets', {}))
        budgets[channel_id] = entry
        reopened_db.put('ln_lightning_sweep_fee_budgets', budgets)
        batcher.complete_lightning_sweep_replay(channel_id, [outpoint, retry_outpoint])
        self.assertTrue(batch._awaiting_lightning_sweep_replay)
        entry = reopened_db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual(500, entry['spent'])
        self.assertEqual(100, entry['reorg_reserve'])
        self.assertEqual({current_batch_id: 200}, dict(entry['pending']))
        self.assertEqual(txid, entry['settled']['confirmed-recovery-batch']['txid'])
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            self.assertFalse(batcher.reserve_lightning_fee(
                channel_id, 'independent-over-cap', 401, 1_000,
                txid='independent-candidate', candidate_inputs=['other:0']))

    async def test_legacy_or_corrupt_settlement_reference_fails_closed(self):
        txid = 'confirmed-txid'
        outpoint = f'{0xa1:02x}' * 32 + ':0'
        for channel_id, settled in (
            ('funding:legacy-settled', {}),
            ('funding:corrupt-settled', {'old-batch': {
                'txid': txid, 'height': 42, 'outpoints': 'malformed',
            }}),
        ):
            with self.subTest(channel_id=channel_id):
                batch_id = 'new-current-batch'
                batch_key = f'lnwatcher:{channel_id}'
                db = WalletDB('', storage=None, upgrade=False)
                db.put('tx_batches', {batch_key: {
                    'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                    'batch_key': batch_key, 'lightning_budget_id': channel_id,
                    'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
                    'lightning_settled_batch_ids': ['old-batch'],
                }})
                db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
                    'spent': 500, 'reorg_reserve': 100, 'pending': {},
                    'outpoints': {}, 'txids': {}, 'candidate_inputs': {},
                    'settled': settled,
                }})
                db = WalletDB(db.dump(), storage=None, upgrade=False)
                wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
                wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
                    conf=1, height=lambda: 42)
                wallet_stub.adb.get_transaction.return_value = mock.Mock(
                    inputs=mock.Mock(return_value=[mock.Mock(prevout=mock.Mock(
                        to_str=mock.Mock(return_value=outpoint)))]))
                batcher = TxBatcher(wallet_stub)
                batch = batcher.tx_batches[batch_key]
                batcher.complete_lightning_sweep_replay(channel_id, [outpoint])
                self.assertTrue(batch._awaiting_lightning_sweep_replay)
                entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
                self.assertEqual(500, entry['spent'])
                self.assertEqual(100, entry['reorg_reserve'])

    def test_falsey_wrong_type_settlement_references_fail_closed(self):
        for invalid_references in ('', 0, None):
            with self.subTest(invalid_references=invalid_references):
                channel_id = f'funding:bad-settlement-ref:{invalid_references!r}'
                batch_id = 'pending-batch'
                batch_key = f'lnwatcher:{channel_id}'
                outpoint = f'{0xb1:02x}' * 32 + ':0'
                db = WalletDB('', storage=None, upgrade=False)
                db.put('tx_batches', {batch_key: {
                    'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                    'batch_key': batch_key, 'lightning_budget_id': channel_id,
                    'lightning_fee_cap': 1_000, 'lightning_fee_batch_id': batch_id,
                    'lightning_settled_batch_ids': invalid_references,
                }})
                db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
                    'spent': 0, 'pending': {batch_id: 600},
                    'outpoints': {outpoint: [batch_id]},
                    'txids': {batch_id: ['candidate']},
                    'candidate_inputs': {batch_id: {'candidate': [outpoint]}},
                    'settled': {},
                }})
                db = WalletDB(db.dump(), storage=None, upgrade=False)
                wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
                batcher = TxBatcher(wallet_stub)
                batch = batcher.tx_batches[batch_key]
                batcher.complete_lightning_sweep_replay(channel_id, [outpoint])
                self.assertTrue(batch._awaiting_lightning_sweep_replay)

    def test_non_btg_finalization_does_not_change_lightning_ledger(self):
        db = WalletDB('', storage=None, upgrade=False)
        wallet_stub = mock.Mock(db=db)
        batcher = TxBatcher(wallet_stub)
        entry = {'spent': 10, 'reorg_reserve': 20, 'pending': {'batch': 30}}
        db.put('ln_lightning_sweep_fee_budgets', {'funding:non-btg': entry})
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=False):
            batcher.finalize_lightning_fee_batch(
                'funding:non-btg', 'batch', actual_fee=25, txid='confirmed')
        self.assertEqual(entry, db.get_stored_item(
            'ln_lightning_sweep_fee_budgets', {})['funding:non-btg'])

    def test_unverified_height_cannot_finalize_lightning_fee_batch(self):
        channel_id = 'funding:unverified-finalization'
        batch_id = 'candidate-batch'
        outpoint = 'sweep:0'
        txid = 'server-claimed-confirmed-tx'
        db = WalletDB('', storage=None, upgrade=False)
        db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
            'spent': 0, 'reorg_reserve': 0,
            'pending': {batch_id: 600},
            'outpoints': {outpoint: [batch_id]},
            'txids': {batch_id: [txid]},
            'candidate_inputs': {batch_id: {txid: [outpoint]}},
        }})
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock(db=db))
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=0, height=lambda: 123)
        txin = mock.Mock()
        txin.prevout.to_str.return_value = outpoint
        confirmed_tx = mock.Mock()
        confirmed_tx.inputs.return_value = [txin]
        wallet_stub.adb.get_transaction.return_value = confirmed_tx
        batcher = TxBatcher(wallet_stub)
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
            batcher.finalize_lightning_fee_batch(
                channel_id, batch_id, actual_fee=500, txid=txid)
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual({batch_id: 600}, dict(entry['pending']))
        self.assertEqual(0, entry['spent'])
        self.assertEqual(0, entry['reorg_reserve'])
        self.assertNotIn('settled', entry)

    def test_settlement_and_replay_preserve_adb_then_db_lock_order(self):
        tx = Transaction(SWAP_CLAIM_TX)
        txid = tx.txid()
        outpoint = tx.inputs()[0].prevout.to_str()

        def run_lock_order_regression(operation_name):
            channel_id = f'funding:lock-{operation_name}'
            old_batch_id = 'old-batch'
            current_batch_id = old_batch_id if operation_name == 'finalize' else 'current-batch'
            batch_key = f'lnwatcher:{channel_id}'
            db = WalletDB('', storage=None, upgrade=False)
            db.put('tx_batches', {batch_key: {
                'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                'batch_key': batch_key, 'lightning_budget_id': channel_id,
                'lightning_fee_cap': 1_000,
                'lightning_fee_batch_id': current_batch_id,
                'lightning_settled_batch_ids': ([old_batch_id]
                                                 if operation_name == 'complete' else []),
            }})
            if operation_name == 'finalize':
                db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
                    'spent': 0, 'pending': {old_batch_id: 600},
                    'outpoints': {outpoint: [old_batch_id]},
                    'txids': {old_batch_id: [txid]},
                    'candidate_inputs': {old_batch_id: {txid: [outpoint]}},
                }})
            else:
                db.put('ln_lightning_sweep_fee_budgets', {channel_id: {
                    'spent': 500, 'reorg_reserve': 100, 'pending': {},
                    'outpoints': {}, 'txids': {}, 'candidate_inputs': {},
                    'settled': {old_batch_id: {
                        'txid': txid, 'height': 42, 'outpoints': [outpoint],
                    }},
                }})

            adb_lock = threading.RLock()
            adb = SimpleNamespace(lock=adb_lock)
            adb.get_tx_height = lambda wanted: get_height_with_adb_lock(wanted)
            adb.get_transaction = lambda wanted: get_transaction_with_adb_lock(wanted)

            def get_height_with_adb_lock(_wanted):
                with adb_lock:
                    db.get_stored_item('lock-order-probe', {})
                    return SimpleNamespace(conf=1, height=lambda: 42)

            def get_transaction_with_adb_lock(wanted):
                with adb_lock:
                    db.get_stored_item('lock-order-probe', {})
                    return tx if wanted == txid else None

            wallet_stub = SimpleNamespace(
                db=db, adb=adb, save_db=lambda: None)
            batcher = TxBatcher(wallet_stub)
            db_read_entered = threading.Event()
            original_get_stored_item = db.get_stored_item

            def get_stored_item_with_signal(name, default=None):
                db_read_entered.set()
                return original_get_stored_item(name, default)

            # Keep the actual WalletDB RLock. The wrapper only signals when
            # either worker reaches a DB read; it does not replace the lock.
            db.get_stored_item = get_stored_item_with_signal
            adb_held = threading.Event()
            operation_started = threading.Event()
            errors = []

            def ordinary_adb_reader():
                with adb_lock:
                    adb_held.set()
                    db_read_entered.wait(0.25)
                    try:
                        db.get_stored_item('ordinary-adb-read', {})
                    except Exception as e:
                        errors.append(e)

            def settlement_or_replay_worker():
                operation_started.set()
                try:
                    if operation_name == 'finalize':
                        batcher.finalize_lightning_fee_batch(
                            channel_id, old_batch_id, actual_fee=500, txid=txid)
                    else:
                        batcher.complete_lightning_sweep_replay(channel_id, [outpoint])
                except Exception as e:
                    errors.append(e)

            reader_thread = threading.Thread(target=ordinary_adb_reader, daemon=True)
            worker_thread = threading.Thread(target=settlement_or_replay_worker, daemon=True)
            reader_thread.start()
            self.assertTrue(adb_held.wait(1))
            worker_thread.start()
            self.assertTrue(operation_started.wait(1))
            reader_thread.join(2)
            worker_thread.join(2)
            self.assertFalse(reader_thread.is_alive(), f'{operation_name}: ADB reader deadlocked')
            self.assertFalse(worker_thread.is_alive(), f'{operation_name}: settlement/replay deadlocked')
            self.assertEqual([], errors)

        run_lock_order_regression('finalize')
        run_lock_order_regression('complete')

    async def test_lnwatcher_completes_replay_only_after_full_output_pass(self):
        closing_tx = Transaction(SWAP_CLAIM_TX)
        closing_tx.is_complete = mock.Mock(return_value=True)
        outpoint = SWAP_SWEEP_INFO.txin.prevout.to_str()

        def make_watcher(*, parent_exists=True, output_fails=False, sweep_info_dict=None):
            watcher = object.__new__(LNWatcher)
            watcher.logger = mock.Mock()
            watcher.adb = mock.Mock()
            watcher.adb.is_deeply_mined.return_value = False
            watcher.adb.get_transaction.side_effect = lambda txid: (
                mock.Mock() if parent_exists or txid == closing_tx.txid() else None)
            watcher._pending_force_closes = {}
            watcher.lnworker = mock.Mock()
            watcher.lnworker.wallet.set_default_label = mock.Mock()
            watcher.lnworker.channel_by_txo.return_value.get_ctx_sweep_info.return_value = (
                False, {outpoint: SWAP_SWEEP_INFO} if sweep_info_dict is None else sweep_info_dict)
            watcher.lnworker.channel_by_txo.return_value.get_id_for_log.return_value = 'test-channel'
            if output_fails:
                watcher._sweep_ctx_output = mock.Mock(side_effect=RuntimeError('transient output error'))
            elif not parent_exists:
                watcher._sweep_ctx_output = mock.Mock(return_value=(False, set(), []))
            else:
                watcher._sweep_ctx_output = mock.Mock(return_value=(False, {outpoint}, []))
            return watcher

        complete = make_watcher()
        await complete.sweep_commitment_transaction('funding:watcher-pass', closing_tx)
        complete.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:watcher-pass', {outpoint})

        incomplete_parent = make_watcher(parent_exists=False)
        await incomplete_parent.sweep_commitment_transaction('funding:missing-parent', closing_tx)
        incomplete_parent.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:missing-parent', set())

        failed_output = make_watcher(output_fails=True)
        await failed_output.sweep_commitment_transaction('funding:failed-output', closing_tx)
        failed_output.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:failed-output', set())

        no_sweeps = make_watcher(sweep_info_dict={})
        await no_sweeps.sweep_commitment_transaction('funding:no-sweeps', closing_tx)
        no_sweeps.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:no-sweeps', set())

        expired_watch = KeepWatchingTXO(name='pending output', until_height=100)
        watch_only = make_watcher(sweep_info_dict={outpoint: expired_watch})
        watch_only.adb.get_local_height.return_value = 100
        watch_only._sweep_ctx_output = LNWatcher._sweep_ctx_output.__get__(watch_only, LNWatcher)
        await watch_only.sweep_commitment_transaction('funding:watch-only', closing_tx)
        watch_only.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:watch-only', {outpoint})

        unresolved_watch = make_watcher(sweep_info_dict={
            outpoint: KeepWatchingTXO(name='future output', until_height=101)})
        unresolved_watch.adb.get_local_height.return_value = 100
        unresolved_watch._sweep_ctx_output = mock.Mock(return_value=(False, set(), []))
        await unresolved_watch.sweep_commitment_transaction('funding:unresolved-watch', closing_tx)
        unresolved_watch.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:unresolved-watch', set())

        deferred = make_watcher()
        deferred.adb.get_local_height.return_value = 100
        deferred.adb.get_spender.return_value = None
        deferred._sweep_ctx_output = LNWatcher._sweep_ctx_output.__get__(deferred, LNWatcher)
        deferred._get_channel_capacity = mock.Mock(return_value=100_000)
        deferred.lnworker.wallet.txbatcher._is_btg_network.return_value = True
        deferred.lnworker.wallet.txbatcher.add_sweep_input.side_effect = util.BelowDustLimit
        deferred.lnworker.channel_by_txo.return_value.get_id_for_log.return_value = 'test-channel'
        await deferred.sweep_commitment_transaction('funding:dust-deferred', closing_tx)
        deferred.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:dust-deferred', set())

        no_fee_estimates = make_watcher()
        no_fee_estimates.adb.get_local_height.return_value = 100
        no_fee_estimates.adb.get_spender.return_value = None
        no_fee_estimates._sweep_ctx_output = LNWatcher._sweep_ctx_output.__get__(
            no_fee_estimates, LNWatcher)
        no_fee_estimates._get_channel_capacity = mock.Mock(return_value=100_000)
        no_fee_estimates.lnworker.wallet.txbatcher._is_btg_network.return_value = True
        no_fee_estimates.lnworker.wallet.txbatcher.add_sweep_input.side_effect = util.NoDynamicFeeEstimates
        no_fee_estimates.lnworker.channel_by_txo.return_value.get_id_for_log.return_value = 'test-channel'
        await no_fee_estimates.sweep_commitment_transaction('funding:no-fee-estimates', closing_tx)
        no_fee_estimates.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:no-fee-estimates', set())

        confirmed_deferred = make_watcher()
        confirmed_deferred.adb.get_local_height.return_value = 100
        confirmed_deferred.adb.get_spender.return_value = 'confirmed-spender'
        confirmed_deferred.adb.get_tx_height.return_value = SimpleNamespace(conf=1, height=lambda: 1)
        confirmed_deferred._sweep_ctx_output = LNWatcher._sweep_ctx_output.__get__(
            confirmed_deferred, LNWatcher)
        confirmed_channel = confirmed_deferred.lnworker.channel_by_txo.return_value
        confirmed_channel.maybe_sweep_htlcs.return_value = {}
        confirmed_channel.get_id_for_log.return_value = 'test-channel'
        confirmed_deferred.maybe_redeem = mock.Mock(return_value=(True, False))
        confirmed_deferred.maybe_extract_preimage = mock.Mock()
        confirmed_deferred.maybe_add_accounting_address = mock.Mock()
        confirmed_deferred.maybe_add_pending_forceclose = mock.Mock()
        await confirmed_deferred.sweep_commitment_transaction('funding:confirmed-deferred', closing_tx)
        confirmed_deferred.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
            'funding:confirmed-deferred', {outpoint})

    async def test_nested_htlc_output_states_block_replay_completion(self):
        closing_tx = Transaction(SWAP_FUNDING_TX)
        closing_tx.is_complete = mock.Mock(return_value=True)
        spender_tx = Transaction(SWAP_CLAIM_TX)
        top_outpoint = SWAP_SWEEP_INFO.txin.prevout.to_str()

        async def run_with_nested(
            nested_info, *, secondary_parent_exists=True, expected_observed={top_outpoint},
        ):
            watcher = object.__new__(LNWatcher)
            watcher.logger = mock.Mock()
            watcher.adb = mock.Mock()
            watcher.adb.get_local_height.return_value = 100
            watcher.adb.is_deeply_mined.return_value = False
            secondary_outpoint = next(iter(nested_info))
            secondary_txid = secondary_outpoint.split(':')[0]
            transactions = {
                closing_tx.txid(): closing_tx,
                top_outpoint.split(':')[0]: closing_tx,
                spender_tx.txid(): spender_tx,
            }
            if secondary_parent_exists:
                transactions[secondary_txid] = closing_tx
            watcher.adb.get_transaction.side_effect = transactions.get
            watcher.adb.get_spender.side_effect = lambda outpoint: (
                spender_tx.txid() if outpoint == top_outpoint else None)
            watcher.adb.get_tx_height.return_value = SimpleNamespace(conf=1, height=lambda: 1)
            watcher._pending_force_closes = {}
            watcher.lnworker = mock.Mock()
            watcher.lnworker.wallet.set_default_label = mock.Mock()
            channel = watcher.lnworker.channel_by_txo.return_value
            channel.funding_outpoint.to_str.return_value = 'funding:nested'
            channel.get_id_for_log.return_value = 'nested-channel'
            channel.get_ctx_sweep_info.return_value = (
                False, {top_outpoint: SWAP_SWEEP_INFO._replace(dust_override=True)})
            channel.maybe_sweep_htlcs.return_value = nested_info
            watcher.maybe_redeem = mock.Mock(return_value=(True, True))
            watcher.maybe_extract_preimage = mock.Mock()
            watcher.maybe_add_accounting_address = mock.Mock()
            watcher.maybe_add_pending_forceclose = mock.Mock()

            await watcher.sweep_commitment_transaction('funding:nested', closing_tx)
            # The fully observed top-level input may complete its own batch;
            # the missing/future nested outpoint is absent from this proof.
            watcher.lnworker.wallet.txbatcher.complete_lightning_sweep_replay.assert_called_once_with(
                'funding:nested', expected_observed)

        await run_with_nested({
            'future:0': KeepWatchingTXO(name='future HTLC', until_height=101),
        })

        missing_parent_info = SWAP_SWEEP_INFO._replace(
            txin=PartialTxInput(prevout=TxOutpoint(bytes.fromhex('66' * 32), 0)),
            dust_override=True)
        await run_with_nested({'missing-parent:0': missing_parent_info},
                              secondary_parent_exists=False)

        await run_with_nested({'unknown:0': SimpleNamespace(name='unknown HTLC state')},
                              expected_observed=set())

    async def test_run_iteration_checks_lightning_fee_before_signing_or_broadcast(self):
        async def run_at_fee(fee, *, should_sign=True, save_fails=False):
            events = []
            db = WalletDB('', storage=None, upgrade=False)
            wallet_stub = mock.Mock()
            wallet_stub.db = db
            def save_db():
                events.append('save')
                if save_fails:
                    raise OSError('wallet save failed')
            wallet_stub.save_db = mock.Mock(side_effect=save_db)
            wallet_stub.txbatcher = TxBatcher(wallet_stub)
            wallet_stub.txbatcher.reserve_lightning_fee = mock.Mock(
                wraps=wallet_stub.txbatcher.reserve_lightning_fee)
            async def broadcast(tx, name):
                events.append('broadcast')
                return True
            wallet_stub.network.try_broadcasting = mock.AsyncMock(side_effect=broadcast)
            wallet_stub.adb.add_transaction = mock.Mock()
            wallet_stub.adb.remove_transaction = mock.Mock()

            tx = mock.Mock()
            tx.get_fee.return_value = fee
            tx.txid.return_value = f'tx-{fee}'
            tx.inputs.return_value = [PartialTxInput(
                prevout=TxOutpoint(bytes.fromhex('55' * 32), 0))]
            batch = TxBatch(wallet_stub, {
                'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': None,
                'batch_key': 'lnwatcher:funding:0',
                'lightning_budget_id': 'funding:0', 'lightning_fee_cap': 10_000,
            }, batch_key='lnwatcher:funding:0')
            batch.find_base_tx = mock.AsyncMock(return_value=None)
            batch.create_next_transaction = mock.Mock(return_value=tx)
            async def sign(tx):
                events.append('sign')
                return tx if should_sign else None
            batch.sign_transaction = mock.AsyncMock(side_effect=sign)
            batch._new_base_tx = mock.Mock()
            error = None
            with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True):
                try:
                    await batch.run_iteration()
                except OSError as e:
                    error = e
            return wallet_stub, batch, db, events, error

        high_wallet, _, _, high_events, _ = await run_at_fee(10_001)
        high_wallet.txbatcher.reserve_lightning_fee.assert_called_once()
        high_wallet.adb.add_transaction.assert_not_called()
        high_wallet.network.try_broadcasting.assert_not_called()
        self.assertEqual([], high_events)

        low_wallet, low_batch, low_db, low_events, _ = await run_at_fee(6_000)
        low_wallet.txbatcher.reserve_lightning_fee.assert_called_once()
        low_batch.sign_transaction.assert_awaited_once()
        low_wallet.network.try_broadcasting.assert_awaited_once()
        self.assertEqual(['save', 'sign', 'save', 'broadcast'], low_events)
        low_pending = low_db.get_stored_item('ln_lightning_sweep_fee_budgets', {})['funding:0']['pending']
        self.assertEqual(6_000, low_pending[low_batch._lightning_fee_batch_id])

        canceled_wallet, canceled_batch, canceled_db, canceled_events, _ = await run_at_fee(
            6_000, should_sign=False)
        canceled_batch.sign_transaction.assert_awaited_once()
        canceled_wallet.network.try_broadcasting.assert_not_called()
        self.assertEqual(['save', 'sign', 'save'], canceled_events)
        canceled_pending = canceled_db.get_stored_item(
            'ln_lightning_sweep_fee_budgets', {})['funding:0']['pending']
        self.assertNotIn(canceled_batch._lightning_fee_batch_id, canceled_pending)

        failed_save_wallet, failed_save_batch, _, failed_save_events, save_error = await run_at_fee(
            6_000, save_fails=True)
        self.assertIsInstance(save_error, OSError)
        failed_save_batch.sign_transaction.assert_not_awaited()
        failed_save_wallet.network.try_broadcasting.assert_not_awaited()
        self.assertEqual(['save'], failed_save_events)

    async def test_legacy_unbudgeted_lightning_batch_cannot_rebroadcast_or_bump(self):
        wallet_stub = mock.Mock()
        batch = TxBatch(
            wallet_stub,
            {'fee_policy_name': 'lnwatcher', 'txids': [], 'prevout': 'input:0'},
            batch_key='lnwatcher',
        )
        self.assertTrue(batch._legacy_unbudgeted_lightning)
        await batch.run_iteration()
        wallet_stub.network.try_broadcasting.assert_not_called()

    async def test_legacy_lightning_sweep_persists_fee_before_signing(self):
        events = []
        wallet_stub = mock.Mock()
        wallet_stub.db = WalletDB('', storage=None, upgrade=False)
        wallet_stub.save_db.side_effect = lambda: events.append('save')
        wallet_stub.network.get_local_height.return_value = 100
        async def broadcast(tx, name):
            events.append('broadcast')
            return True
        wallet_stub.network.try_broadcasting = mock.AsyncMock(side_effect=broadcast)
        wallet_stub.adb.db.get_spent_outpoint.return_value = None
        wallet_stub.adb.add_transaction = mock.Mock()
        wallet_stub.sign_transaction.side_effect = lambda *args, **kwargs: events.append('sign')
        batcher = TxBatcher(wallet_stub)
        tx = mock.Mock()
        tx.get_fee.return_value = 500
        tx.txid.return_value = 'legacy-sweep-txid'
        sweep = SimpleNamespace(
            csv_delay=0, our_cltv_abs=0, name='legacy htlc',
            txin=SimpleNamespace(prevout=SimpleNamespace(to_str=lambda: 'legacy-prevout:0')),
            txout=mock.Mock(),
        )
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True), \
                mock.patch('electrum.txbatcher.PartialTransaction.from_io', return_value=tx):
            await batcher._maybe_redeem_legacy_htlcs(sweep, 'funding:0', 1_000_000)
        self.assertEqual(['save', 'sign', 'broadcast'], events)
        entry = wallet_stub.db.get_stored_item('ln_lightning_sweep_fee_budgets', {})['funding:0']
        self.assertEqual(500, entry['pending']['legacy:legacy-prevout:0'])

    def test_lightning_sweep_fee_budget_is_btg_only(self):
        budgets = {}
        wallet_stub = mock.Mock()
        wallet_stub.db.get_stored_item.side_effect = lambda name, default: budgets if name == 'ln_lightning_sweep_fee_budgets' else {}
        batcher = TxBatcher(wallet_stub)
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=False):
            self.assertTrue(batcher.reserve_lightning_fee('funding:0', 'batch', 1_000_000, 1))
            self.assertEqual({}, budgets)

    async def test_lightning_sweep_batches_are_isolated_by_channel(self):
        wallet_stub = mock.Mock()
        wallet_stub.db.get_stored_item.return_value = {}
        batcher = TxBatcher(wallet_stub)
        batch_stub = mock.Mock()
        created = []
        def create_batch(key, fee_policy_name):
            created.append((key, fee_policy_name))
            return batch_stub
        sweep = SimpleNamespace(
            txin=SimpleNamespace(prevout=SimpleNamespace(to_str=lambda: 'sweep:0')),
            txout=None, name='recovery', csv_delay=1, can_be_batched=True,
        )
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=True), \
                mock.patch.object(batcher, '_maybe_create_new_batch', side_effect=create_batch):
            batcher.add_sweep_input('lnwatcher', sweep,
                                    lightning_channel_id='funding-a:0', lightning_capacity=2_000_000)
            batcher.add_sweep_input('lnwatcher', sweep,
                                    lightning_channel_id='funding-b:0', lightning_capacity=2_000_000)
        self.assertEqual(['lnwatcher:funding-a:0', 'lnwatcher:funding-b:0'], [x[0] for x in created])
        self.assertEqual(['lnwatcher', 'lnwatcher'], [x[1] for x in created])
        created.clear()
        with mock.patch.object(TxBatcher, '_is_btg_network', return_value=False), \
                mock.patch.object(batcher, '_maybe_create_new_batch', side_effect=create_batch):
            batcher.add_sweep_input('lnwatcher', sweep,
                                    lightning_channel_id='funding-a:0', lightning_capacity=2_000_000)
            batcher.add_sweep_input('lnwatcher', sweep,
                                    lightning_channel_id='funding-b:0', lightning_capacity=2_000_000)
        self.assertEqual(['lnwatcher', 'lnwatcher'], [x[0] for x in created])

    def test_lightning_sweep_budget_can_derive_backup_capacity_from_funding_output(self):
        watcher = object.__new__(LNWatcher)
        watcher.adb = mock.Mock()
        watcher.logger = mock.Mock()
        watcher.adb.get_transaction.return_value.outputs.return_value = [
            SimpleNamespace(value=250_000), SimpleNamespace(value=50_000),
        ]
        chan = mock.Mock()
        chan.get_capacity.return_value = 900_000  # address delta polluted by reuse
        chan.is_backup.return_value = True
        chan.funding_outpoint.txid = 'funding-txid'
        chan.funding_outpoint.output_index = 1
        self.assertEqual(50_000, watcher._get_channel_capacity(chan))
        self.assertEqual(500, TxBatcher.lightning_fee_cap(watcher._get_channel_capacity(chan)))

        watcher.adb.get_transaction.return_value = None
        self.assertIsNone(watcher._get_channel_capacity(chan))
        watcher.logger.warning.assert_called_once()

    async def test_actual_fee_for_reloaded_raw_sweep_uses_wallet_prevout_value(self):
        db = WalletDB('', storage=None, upgrade=False)
        parent_tx = Transaction(SWAP_FUNDING_TX)
        spend_tx = Transaction(SWAP_CLAIM_TX)
        db.add_transaction(parent_tx.txid(), parent_tx)
        parent_output = parent_tx.outputs()[0]
        db.add_txo_addr(parent_tx.txid(), parent_output.address, 0, parent_output.value, False)
        # Reopen the real wallet DB to exercise fee recovery from persisted raw
        # parent transactions rather than an injected input amount.
        db = WalletDB(db.dump(), storage=None, upgrade=False)
        wallet_stub = self._give_wallet_stub_real_adb_lock(mock.Mock())
        wallet_stub.db = db
        wallet_stub.adb.get_tx_height.return_value = SimpleNamespace(
            conf=1, height=lambda: 42)
        wallet_stub.adb.get_transaction.return_value = spend_tx
        def add_input_info(txin, **kwargs):
            txin.utxo = db.get_transaction(txin.prevout.txid.hex())
        wallet_stub.add_input_info.side_effect = add_input_info
        batcher = TxBatcher(wallet_stub)
        fee = batcher.actual_lightning_fee(spend_tx)
        expected_fee = parent_tx.outputs()[0].value - spend_tx.outputs()[0].value
        self.assertEqual(694, expected_fee)
        self.assertEqual(expected_fee, fee)
        channel_id = 'funding-channel:0'
        batch_id = 'persisted-batch'
        prevout = spend_tx.inputs()[0].prevout.to_str()
        self.assertTrue(batcher.reserve_lightning_fee(
            channel_id, batch_id, fee, 10_000, outpoints=[prevout], txid=spend_tx.txid(),
            candidate_inputs=[txin.prevout.to_str() for txin in spend_tx.inputs()]))
        batcher.confirm_lightning_sweep(
            channel_id, prevout, mock.Mock(txid=lambda: 'unrelated-spender'))
        self.assertEqual(0, db.get_stored_item(
            'ln_lightning_sweep_fee_budgets', {})[channel_id]['spent'])
        batcher.confirm_lightning_sweep(channel_id, prevout, spend_tx)
        entry = db.get_stored_item('ln_lightning_sweep_fee_budgets', {})[channel_id]
        self.assertEqual(694, entry['spent'])
        self.assertEqual({}, entry['pending'])

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_payments(self, mock_save_db):
        # output 1:     tx1(o1) ---------------
        #                                      \
        # output 2:     tx1'(o1,o2)             ----> tx2(tx1|o2)
        #
        # tx1 is broadcast, and replaced by tx1'
        # tx1 gets mined
        # txbatcher creates a new transaction tx2, child of tx1
        #
        OUTGOING_ADDRESS = 'tb1q7rl9cxr85962ztnsze089zs8ycv52hk43f3m9n'
        wallet = self._create_wallet()
        # fund wallet
        funding_tx = Transaction(WALLET_DATA["funding_tx"])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        assert wallet.adb.get_transaction(funding_tx.txid()) is not None
        self.logger.info(f'wallet balance {wallet.get_balance()}')
        # payment 1 -> tx1(output1)
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        assert output1 in tx1.outputs()
        # payment 2 -> tx2(output1, output2)
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        assert wallet.adb.get_transaction(tx1_prime.txid()) is not None
        assert len(tx1_prime.outputs()) == 3
        assert output1 in tx1_prime.outputs()
        assert output2 in tx1_prime.outputs()
        # tx1 gets confirmed, tx2 gets removed
        wallet.adb.receive_tx_callback(tx1, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx1.txid())
        wallet.adb.add_verified_tx(tx1.txid(), dataclasses.replace(tx_mined_status, conf=1))
        assert wallet.adb.get_transaction(tx1.txid()) is not None
        assert wallet.adb.get_transaction(tx1_prime.txid()) is None
        # txbatcher creates tx2
        tx2 = await self.network.next_tx()
        assert output1 in tx1.outputs()
        assert output2 in tx2.outputs()
        # check that tx2 is child of tx1
        assert len(tx2.inputs()) == 1
        assert tx2.inputs()[0].prevout.txid.hex() == tx1.txid()
        # payment 3 -> tx2'(o2, o3), still child of tx1
        output3 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000)
        wallet.txbatcher.add_payment_output('default', output3)
        tx2_prime = await self.network.next_tx()
        assert output2 in tx2_prime.outputs()
        assert output3 in tx2_prime.outputs()
        assert tx2_prime.inputs()[0].prevout.txid.hex() == tx1.txid()


    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_payments__parent_replaced_in_mempool(self, mock_save_db):
        # output 1:     tx1(o1)
        # output 2:     tx1'(o1,o2)     broadcast, but the server has not told us yet
        # output 3:     tx1''(o1,o2,o3)
        #
        # adb still has tx1, so txbatcher creates a child of tx1, which cannot be broadcast.
        # when we learn about tx1', txbatcher must not pay o2 again.
        OUTGOING_ADDRESS = 'tb1q7rl9cxr85962ztnsze089zs8ycv52hk43f3m9n'
        wallet = self._create_wallet()
        funding_tx = Transaction(WALLET_DATA["funding_tx"])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        output1 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        # the server lags behind the mempool
        broadcast = self.network.try_broadcasting
        async def try_broadcasting_lagging(tx, name):
            self.network._tx_queue.put_nowait(tx)
            return tx.txid()
        self.network.try_broadcasting = try_broadcasting_lagging
        output2 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx1_prime = await self.network.next_tx()
        assert output2 in tx1_prime.outputs()
        assert wallet.adb.get_transaction(tx1.txid()) is not None
        assert wallet.adb.get_transaction(tx1_prime.txid()) is None
        # the mempool rejects transactions that conflict with tx1', or spend from tx1
        async def try_broadcasting_rejected(tx, name):
            return None
        self.network.try_broadcasting = try_broadcasting_rejected
        output3 = PartialTxOutput.from_address_and_value(OUTGOING_ADDRESS, 30_000)
        wallet.txbatcher.add_payment_output('default', output3)
        await asyncio.sleep(10 * wallet.txbatcher.SLEEP_INTERVAL)
        # the server tells us about tx1'
        self.network.try_broadcasting = broadcast
        wallet.adb.receive_tx_callback(tx1_prime, tx_height=TX_HEIGHT_UNCONFIRMED)
        assert wallet.adb.get_transaction(tx1.txid()) is None
        # txbatcher must not pay o2 again
        # txbatcher creates tx2, child of tx1', paying only o3
        tx1_prime_prime = await self.network.next_tx()
        assert output2 in tx1_prime_prime.outputs()
        assert output3 in tx1_prime_prime.outputs()
        # tx1_prime_prime and tx1_prime spend the same input
        assert tx1_prime_prime.inputs()[0].prevout == tx1_prime.inputs()[0].prevout

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_rbf_batching__cannot_batch_as_would_need_to_use_ismine_outputs_of_basetx(self, mock_save_db):
        """Wallet history contains unconf tx1 that spends all its coins to two ismine outputs,
        one 'recv' address (20k sats) and one 'change' (80k sats).
        The user tries to create tx2, that pays an invoice for 90k sats.
        The tx batcher fails  to batch, and should create a child transaction
        """
        wallet = self._create_wallet()
        # fund wallet
        funding_tx = Transaction(WALLET_DATA['funding_tx'])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        assert wallet.adb.get_transaction(funding_tx.txid()) is not None
        self.logger.info(f'wallet balance1 {wallet.get_balance()}')

        # to_self_payment tx1
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        assert len(tx1.outputs()) == 2
        assert output1 in tx1.outputs()

        # outgoing payment tx2
        output2 = PartialTxOutput.from_address_and_value("tb1qkfn0fude7z789uys2u7sf80kd4805zpvs3na0h", 90_000)
        wallet.txbatcher.add_payment_output('default', output2)
        # before tx1 gets confirmed, txbatch.create_transaction will raise notenoughfunds
        await asyncio.sleep(wallet.txbatcher.SLEEP_INTERVAL)

        # tx1 gets confirmed
        wallet.adb.receive_tx_callback(tx1, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx1.txid())
        wallet.adb.add_verified_tx(tx1.txid(), dataclasses.replace(tx_mined_status, conf=1))

        tx2 = await self.network.next_tx()
        assert len(tx2.outputs()) == 2
        assert output2 in tx2.outputs()

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_replacement_of_base_tx_with_outputs_not_in_batch(self, mock_save_db):
        """We follow a replacement of the base tx only if all its outputs are ours or in the batch,
        otherwise our next replacement would pay its other outputs too.
        """
        wallet = self._create_wallet()
        # fund wallet
        funding_tx = Transaction(WALLET_DATA['funding_tx'])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        output1 = PartialTxOutput.from_address_and_value('tb1q7rl9cxr85962ztnsze089zs8ycv52hk43f3m9n', 10_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx1 = await self.network.next_tx()
        batch = wallet.txbatcher.tx_batches['default']

        # tx1 is replaced by a fee bump: it becomes the base tx
        tx1_bumped = wallet.make_unsigned_transaction(outputs=[], fee_policy=FeePolicy('feerate:10000'), base_tx=tx1)
        wallet.sign_transaction(tx1_bumped, password=None)
        wallet.adb.receive_tx_callback(tx1_bumped, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertEqual(tx1_bumped.txid(), (await batch.find_base_tx()).txid())

        # tx1_bumped is replaced by a tx that also pays someone else: we start a new batch
        output_other = PartialTxOutput.from_address_and_value('tb1qkfn0fude7z789uys2u7sf80kd4805zpvs3na0h', 30_000)
        tx1_other = wallet.make_unsigned_transaction(outputs=[output_other], fee_policy=FeePolicy('feerate:20000'), base_tx=tx1_bumped)
        wallet.sign_transaction(tx1_other, password=None)
        wallet.adb.receive_tx_callback(tx1_other, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertIsNone(await batch.find_base_tx())

        # the next payment does not replace tx1_other, so output_other is not paid by us,
        # and output1, paid by tx1_other, is not paid again
        output2 = PartialTxOutput.from_address_and_value('tb1q7rl9cxr85962ztnsze089zs8ycv52hk43f3m9n', 20_000)
        wallet.txbatcher.add_payment_output('default', output2)
        tx2 = await self.network.next_tx()
        self.assertIn(output2, tx2.outputs())
        self.assertNotIn(output_other, tx2.outputs())
        self.assertNotIn(output1, tx2.outputs())
        self.assertIsNotNone(wallet.adb.get_transaction(tx1_other.txid()))

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_replacement_of_base_tx_with_txout_of_sweep_input(self, mock_save_db):
        """The txout of a sweep input is a batch output of a replacement only if it spends that input."""
        wallet = self._create_wallet()
        # fund wallet
        funding_tx = Transaction(WALLET_DATA['funding_tx'])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = tx = Transaction(SWAP_FUNDING_TX)
        wallet.adb.receive_tx_callback(tx, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx.txid())
        wallet.adb.add_verified_tx(tx.txid(), dataclasses.replace(tx_mined_status, conf=1))
        # a sweep input paired with an output, like a first-stage htlc tx
        sweep_txout = PartialTxOutput.from_address_and_value('tb1qy6xmdj96v5dzt3j08hgc05yk3kltqsnmw4r6ry', SWAPDATA.onchain_amount)
        sweep_info = SWAP_SWEEP_INFO._replace(txout=sweep_txout)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        tx1 = await self.network.next_tx()
        self.assertIn(sweep_txout, tx1.outputs())
        batch = wallet.txbatcher.tx_batches['default']

        # without the sweep input, the txout is not a batch output
        tx1_without_sweep = PartialTransaction.from_io(
            [txin for txin in tx1.inputs() if txin.prevout != sweep_info.txin.prevout], tx1.outputs())
        self.assertFalse(batch.has_only_batch_outputs(tx1_without_sweep))

        # tx1 is replaced by a fee bump that spends the sweep input: it becomes the base tx
        tx1_bumped = wallet.make_unsigned_transaction(outputs=[], fee_policy=FeePolicy('feerate:10000'), base_tx=tx1)
        wallet.sign_transaction(tx1_bumped, password=None)
        wallet.adb.receive_tx_callback(tx1_bumped, tx_height=TX_HEIGHT_UNCONFIRMED)
        self.assertEqual(tx1_bumped.txid(), (await batch.find_base_tx()).txid())


    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_sweep_from_submarine_swap(self, mock_save_db):
        self.maxDiff = None
        # create wallet
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = tx = Transaction(SWAP_FUNDING_TX)
        wallet.adb.receive_tx_callback(tx, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx.txid())
        wallet.adb.add_verified_tx(tx.txid(), dataclasses.replace(tx_mined_status, conf=1))
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        tx = await self.network.next_tx()
        txid = tx.txid()
        self.assertEqual(SWAP_CLAIM_TX, str(tx))
        # add a new payment, reusing the same input
        # this tests that txin.make_witness() can be called more than once
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        new_tx = await self.network.next_tx()
        # check that we batched with previous tx
        assert new_tx.inputs()[0].prevout == tx.inputs()[0].prevout == txin.prevout
        assert output1 in new_tx.outputs()

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_sweep_with_use_change_disabled(self, mock_save_db):
        """A sweep tx has no txo of its own, so it needs a change output, even if the
        'use_change' option is disabled. Also, the change of a batch must never be sent
        back to the address of a sweep input, as that address is not ismine.
        """
        wallet = self._create_wallet()
        wallet.use_change = False
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = tx = Transaction(SWAP_FUNDING_TX)
        wallet.adb.receive_tx_callback(tx, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx.txid())
        wallet.adb.add_verified_tx(tx.txid(), dataclasses.replace(tx_mined_status, conf=1))
        # sweep-only batch: the swept funds end up in the (forced) change output
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        tx = await self.network.next_tx()
        self.assertEqual(1, len(tx.outputs()))
        self.assertTrue(wallet.is_mine(tx.outputs()[0].address))
        # add a payment to the batch. the batch now has a txo, but the change still must
        # not be sent to the address of the sweep input
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        new_tx = await self.network.next_tx()
        self.assertIn(output1, new_tx.outputs())
        self.assertEqual(2, len(new_tx.outputs()))
        for txout in new_tx.outputs():
            if txout == output1:
                continue
            self.assertTrue(wallet.is_mine(txout.address), f'change sent to {txout.address}')

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_batch_sweep_and_payment_with_use_change_disabled(self, mock_save_db):
        """A batch that combines a sweep input with a payment output must not send its
        change back to the address of the sweep input, as that address is not ismine.
        """
        wallet = self._create_wallet()
        wallet.use_change = False
        wallet.txbatcher.SLEEP_INTERVAL = 100  # we drive the batch manually
        # fund wallet
        funding_tx = Transaction(WALLET_DATA['funding_tx'])
        await self.network.try_broadcasting(funding_tx, 'funding')
        await self.network.next_tx()
        # add the swap funding tx
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = tx = Transaction(SWAP_FUNDING_TX)
        wallet.adb.receive_tx_callback(tx, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx.txid())
        wallet.adb.add_verified_tx(tx.txid(), dataclasses.replace(tx_mined_status, conf=1))
        # the batch contains both a sweep input and a payment output
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        output1 = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output1)
        tx = wallet.txbatcher.tx_batches['default'].create_next_transaction(None)
        self.assertIn(output1, tx.outputs())
        self.assertEqual(2, len(tx.outputs()))
        for txout in tx.outputs():
            if txout == output1:
                continue
            self.assertTrue(wallet.is_mine(txout.address), f'change sent to {txout.address}')

    async def test_to_sweep_after_anchor_sweep_conditions(self):
        # create wallet
        wallet = self._create_wallet()
        wallet.txbatcher.add_sweep_input('lnwatcher', ANCHOR_SWEEP_INFO)
        anchor_batch = wallet.txbatcher.tx_batches['lnwatcher']

        # does not return sweep info if prev_tx is not in db
        to_sweep_no_tx = anchor_batch._to_sweep_after(tx=None)
        self.assertFalse(to_sweep_no_tx)

        # returns sweep input if anchor_chan_ctx conf < 1
        wallet.adb.db.transactions[anchor_chan_ctx.txid()] = anchor_chan_ctx
        to_sweep_no_conf = anchor_batch._to_sweep_after(tx=None)
        self.assertEqual(to_sweep_no_conf[anchor_txin.prevout], ANCHOR_SWEEP_INFO)
        self.assertEqual(len(to_sweep_no_conf), 1)

        # does not return sweep input if ctx fee is already higher than target fee
        with mock.patch.object(wallet.adb, 'get_tx_fee', return_value=2000), \
                mock.patch.object(electrum.fee_policy.FeePolicy, 'estimate_fee', return_value=1000):
            to_sweep_high_fee = anchor_batch._to_sweep_after(tx=None)
        self.assertFalse(to_sweep_high_fee)

        # after the ctx is confirmed the anchor claim shouldn't be broadcast anymore
        wallet.adb.receive_tx_callback(anchor_chan_ctx, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(anchor_chan_ctx.txid())
        wallet.adb.add_verified_tx(anchor_chan_ctx.txid(), dataclasses.replace(tx_mined_status, conf=1))
        self.assertIn(anchor_txin.prevout, anchor_batch.batch_inputs)
        to_sweep_ctx_conf = anchor_batch._to_sweep_after(tx=None)
        self.assertFalse(to_sweep_ctx_conf)
        self.assertFalse(anchor_batch.batch_inputs)
        self.assertEqual(wallet.txbatcher.tx_batches['lnwatcher'], anchor_batch)

    async def test_add_sweep_input_ignores_expired_sweep_info(self):
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = Transaction(SWAP_FUNDING_TX)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        self.assertFalse(wallet.txbatcher.tx_batches['default'].batch_inputs)

    async def test_to_sweep_after_drops_expired_input(self):
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = Transaction(SWAP_FUNDING_TX)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']

        # one block before the expiry height we still want to sweep
        to_sweep = batch._to_sweep_after(tx=None)
        self.assertEqual({sweep_info.txin.prevout: sweep_info}, to_sweep)

        # at the expiry height we give up on the input
        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(tx=None))
        self.assertFalse(batch.batch_inputs)

    async def test_to_sweep_after_drops_expired_input_whose_prev_tx_is_missing(self):
        """Giving up on an expired input must not depend on having its prev tx in the db,
        otherwise the input lingers in batch_inputs forever."""
        wallet = self._create_wallet()
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']
        self.assertIn(sweep_info.txin.prevout, batch.batch_inputs)

        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(tx=None))
        self.assertFalse(batch.batch_inputs)

    async def test_add_sweep_input_works_again_after_expired_input_was_dropped(self):
        """After we gave up on an expired input, the same prevout can be added to the
        batch again, e.g. by _claim_swap re-adding a swap claim without expiry because
        the preimage became public."""
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = Transaction(SWAP_FUNDING_TX)
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']

        # the input expires and is dropped
        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(tx=None))
        self.assertFalse(batch.batch_inputs)

        # the same prevout is added again, this time without expiry
        wallet.txbatcher.add_sweep_input('default', SWAP_SWEEP_INFO)
        self.assertIn(SWAP_SWEEP_INFO.txin.prevout, batch.batch_inputs)

    @mock.patch.object(wallet.Abstract_Wallet, 'save_db')
    async def test_to_sweep_after_keeps_expired_input_of_current_batch_tx(self, mock_save_db):
        """We don't drop an expired sweep if the current batch tx already spends it"""
        wallet = self._create_wallet()
        wallet.adb.db.transactions[SWAPDATA.funding_txid] = tx = Transaction(SWAP_FUNDING_TX)
        wallet.adb.receive_tx_callback(tx, tx_height=1)
        tx_mined_status = wallet.adb.get_tx_height(tx.txid())
        wallet.adb.add_verified_tx(tx.txid(), dataclasses.replace(tx_mined_status, conf=1))
        sweep_info = SWAP_SWEEP_INFO._replace(expiry_height=self.network.local_height + 1)
        wallet.txbatcher.add_sweep_input('default', sweep_info)
        batch = wallet.txbatcher.tx_batches['default']
        claim_tx = await self.network.next_tx()
        self.assertEqual(sweep_info.txin.prevout, claim_tx.inputs()[0].prevout)

        # the expiry height is reached while our tx is still unconfirmed
        self.network.local_height = sweep_info.expiry_height
        self.assertFalse(batch._to_sweep_after(claim_tx))
        self.assertIn(sweep_info.txin.prevout, batch.batch_inputs)

        # we can still create and sign a replacement of the tx that spends the input
        output = PartialTxOutput.from_address_and_value("tb1qyfnv3y866ufedugxxxfksyratv4pz3h78g9dad", 20_000)
        wallet.txbatcher.add_payment_output('default', output)
        new_tx = await self.network.next_tx()
        self.assertEqual(sweep_info.txin.prevout, new_tx.inputs()[0].prevout)
        self.assertIn(output, new_tx.outputs())

    async def _wait_for_base_tx(self, txbatch, should_be_none=False):
        async with timeout_after(10):
            while True:
                base_tx = txbatch._base_tx
                if (base_tx is not None) ^ should_be_none:
                    return base_tx
                await asyncio.sleep(0.1)
