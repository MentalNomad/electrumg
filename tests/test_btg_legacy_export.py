"""Reject authentic old partial exports and exercise direct modern recovery."""
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

from electrum import transaction
from electrum.fee_policy import FixedFeePolicy
from electrum.storage import WalletStorage
from electrum.transaction import PartialTransaction, PartialTxOutput
from electrum.wallet import Wallet
from electrum.wallet_db import WalletDB

from .test_wallet import WalletTestCase


DATA = Path(__file__).parent / 'data' / 'btg-transactions'
FIXTURE = DATA / 'legacy-partial-3.2.1.hex'
MANIFEST = json.loads((DATA / 'manifest.json').read_text(encoding='utf-8'))
RECOVERY = ('If this is an ElectrumG 3.2.1 partial export, open or migrate the original wallet '
            'directly in ElectrumG, rebuild the unsigned transaction, and export it as a modern PSBT. '
            'Verify every output and the fee before cosigning.')


class TestBTGLegacyPartialRecovery(WalletTestCase):
    def test_released_321_unprefixed_partial_is_rejected_with_recovery_guidance(self):
        raw = FIXTURE.read_text(encoding='ascii').strip()
        self.assertEqual(hashlib.sha256(FIXTURE.read_bytes()).hexdigest(), MANIFEST['sha256'])
        with self.assertRaises(transaction.SerializationError) as ctx:
            transaction.tx_from_any(raw)
        self.assertIn('Failed to recognise tx encoding', str(ctx.exception))
        self.assertIn(RECOVERY, str(ctx.exception))
        self.assertNotIn('EPTF', str(ctx.exception))

    def test_eptf_rejection_has_direct_recovery_guidance(self):
        with self.assertRaises(transaction.SerializationError) as ctx:
            transaction.tx_from_any((b'EPTF\xff' + bytes(32)).hex())
        self.assertIn('no longer supported', str(ctx.exception))
        self.assertIn(RECOVERY, str(ctx.exception))

    def test_cli_deserialize_rejects_released_partial_and_prints_recovery(self):
        launcher = Path(__file__).resolve().parents[1] / 'run_electrum'
        raw = FIXTURE.read_text(encoding='ascii').strip()
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(launcher), '--offline', '--mainnet', '-D', directory,
                 'deserialize', raw], capture_output=True, text=True, timeout=30)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn(RECOVERY, result.stderr + result.stdout)

    async def test_migrated_synthetic_wallet_can_rebuild_a_modern_unsigned_psbt(self):
        # The matching release fixture contains synthetic history and keys only.
        wallet_path = Path(self.electrum_path) / 'direct-recovery.wallet'
        shutil.copyfile(Path(__file__).parent / 'data' / 'electrumg321' / 'standard_history.wallet', wallet_path)
        storage = WalletStorage(str(wallet_path))
        db = WalletDB(storage.read(), storage=storage, upgrade=True)
        wallet = Wallet(db, config=self.config)
        try:
            # Recover through normal wallet coin selection, respecting the
            # fixture's recorded spend instead of reusing its spent funding.
            coins = wallet.get_spendable_coins(confirmed_only=False)
            change_txid = '92a0543619ffb3e27a94c445892b718ecc0dc80b9b35e2f19c85174a24db7542'
            self.assertEqual([coin.prevout.to_str() for coin in coins], [f'{change_txid}:0'])
            rebuilt = wallet.make_unsigned_transaction(
                coins=coins,
                outputs=[PartialTxOutput.from_address_and_value(
                    wallet.get_receiving_addresses()[1], 980000)],
                fee_policy=FixedFeePolicy(10000))
            self.assertEqual(rebuilt.get_fee(), 10000)
            self.assertFalse(rebuilt.is_complete())
            self.assertIsNotNone(rebuilt.inputs()[0].utxo)
            self.assertEqual(rebuilt.inputs()[0].utxo.txid(), change_txid)
            psbt = rebuilt.serialize_as_bytes(force_psbt=True)
            self.assertTrue(psbt.startswith(b'psbt\xff'))
            parsed = transaction.tx_from_any(psbt)
            self.assertIsInstance(parsed, PartialTransaction)
            self.assertEqual(parsed.serialize_as_bytes(force_psbt=True), psbt)
        finally:
            await wallet.stop()

