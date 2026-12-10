"""Direct migration of public synthetic files written by ElectrumG 3.2.1."""
import hashlib
import json
from pathlib import Path
import shutil
from unittest.mock import patch

from electrum import bitcoin, constants
from electrum.storage import WalletStorage
from electrum.util import InvalidPassword, WalletFileException
from electrum.wallet import Wallet
from electrum.wallet_db import FINAL_SEED_VERSION, WalletDB, WalletRequiresUpgrade

from .test_wallet import WalletTestCase


FIXTURES = Path(__file__).parent / 'data' / 'electrumg321'
MANIFEST = json.loads((FIXTURES / 'manifest.json').read_text(encoding='utf-8'))


class TestElectrumG321Migration(WalletTestCase):
    async def test_existing_btg_version_73_wallet_upgrades_without_losing_metadata(self):
        previous = WalletDB((FIXTURES / 'standard.wallet').read_text(encoding='utf-8'),
                            storage=None, upgrade=True)
        data = json.loads(previous.dump())
        data['seed_version'] = 73  # ElectrumG's 4.8.2 wallet format
        upgraded = WalletDB(json.dumps(data), storage=None, upgrade=True)
        self.assertEqual(75, upgraded.get_seed_version())
        saved = json.loads(upgraded.dump())
        for key in ('wallet_chain_id', 'genesis_blockhash', 'keystore', 'addresses',
                    'labels', 'contacts', 'frozen_addresses'):
            self.assertEqual(data.get(key), saved.get(key), key)
        self.assertEqual('bitcoin-gold:mainnet', upgraded.get('wallet_chain_id'))

    async def test_direct_migration_and_reopen(self):
        for name, expected in MANIFEST['wallets'].items():
            with self.subTest(wallet=name):
                fixture = FIXTURES / expected['file']
                self.assertEqual(hashlib.sha256(fixture.read_bytes()).hexdigest(), expected['sha256'])
                path = Path(self.electrum_path) / fixture.name
                shutil.copyfile(fixture, path)
                password = MANIFEST['password'] if expected['encrypted'] else None
                original_bytes = path.read_bytes()
                storage = WalletStorage(str(path))
                if password:
                    storage.decrypt(password)
                original = json.loads(storage.read())
                self.assertEqual(original['seed_version'], 16)
                with self.assertRaises(WalletRequiresUpgrade):
                    WalletDB(storage.read(), storage=storage, upgrade=False)
                self.assertEqual(path.read_bytes(), original_bytes)
                db = WalletDB(storage.read(), storage=storage, upgrade=True)
                self.assertEqual(db.get_seed_version(), FINAL_SEED_VERSION)
                self.assertEqual(db.get('wallet_chain_id'), 'bitcoin-gold:mainnet')
                backups = list(path.parent.glob(path.name + '.pre-electrumg-*.backup'))
                self.assertEqual(len(backups), 1)
                self.assertEqual(backups[0].read_bytes(), original_bytes)
                wallet = Wallet(db, config=self.config)
                try:
                    self.assertEqual(wallet.is_watching_only(), expected['watch_only'])
                    addresses = expected['addresses']
                    if isinstance(addresses, dict):
                        # Opening can extend the address gap; existing indices must stay intact.
                        self.assertEqual(wallet.get_receiving_addresses()[:len(addresses['receiving'])], addresses['receiving'])
                        self.assertEqual(wallet.get_change_addresses()[:len(addresses['change'])], addresses['change'])
                        if 'xpub' in expected:
                            self.assertEqual(wallet.keystore.get_master_public_key(), expected['xpub'])
                        else:
                            self.assertEqual(wallet.get_master_public_keys(), expected['xpubs'])
                        self.assertEqual(dict(db.get('labels', {})), original.get('labels', {}))
                        self.assertEqual({k: list(v) for k, v in db.get('contacts', {}).items()}, original.get('contacts', {}))
                        if original.get('frozen_addresses'):
                            self.assertTrue(wallet.is_frozen_address(addresses['receiving'][0]))
                        first = addresses['receiving'][0]
                    else:
                        self.assertEqual(wallet.get_addresses(), addresses)
                        first = addresses[0]
                    if 'private_keys_0' in expected:
                        self.assertEqual([ks.get_private_key((0, 0), password)[0].hex() for ks in wallet.get_keystores()],
                                         expected['private_keys_0'])
                    elif not expected['watch_only']:
                        wif = wallet.export_private_key(first, password)
                        self.assertEqual(bitcoin.deserialize_privkey(wif)[1].hex(), expected['private_key_0'])
                    if history := expected.get('history'):
                        self.assert_preserved_history(wallet, original, history)
                    wallet.save_db()
                finally:
                    await wallet.stop()
                reopened = WalletStorage(str(path))
                self.assertEqual(reopened.is_encrypted(), expected['encrypted'])
                if password:
                    reopened.decrypt(password)
                db2 = WalletDB(reopened.read(), storage=reopened, upgrade=False)
                self.assertEqual(db2.get_seed_version(), FINAL_SEED_VERSION)
                self.assertEqual(list(path.parent.glob(path.name + '.pre-electrumg-*.backup')), backups)
                wallet2 = Wallet(db2, config=self.config)
                try:
                    self.assertEqual(wallet2.get_addresses(), wallet.get_addresses())
                    if not expected['watch_only']:
                        wallet2.check_password(password)
                    if history := expected.get('history'):
                        self.assert_preserved_history(wallet2, original, history)
                finally:
                    await wallet2.stop()

    def assert_preserved_history(self, wallet, original, history):
        db = wallet.db
        for txid, raw in zip(history['txids'], history['raw']):
            self.assertEqual(db.get_transaction(txid).serialize_to_network(), raw)
            self.assertEqual(wallet.get_label_for_txid(txid), original['labels'][txid])
            # Old three-field SPV caches cannot authenticate modern headers.
            # Preserve history and transactions, then reverify confirmations.
            self.assertIsNone(db.get_verified_tx(txid))
        for address, entries in original['addr_history'].items():
            self.assertEqual([list(item) for item in db.get_addr_history(address)], entries)
        self.assertEqual(db.get('fiat_value'), original['fiat_value'])
        self.assertEqual(wallet.adb.get_tx_fee(history['txids'][1]), 10000)
        received = wallet.adb.get_history(wallet.get_addresses())
        self.assertEqual(len(received), 2)
        self.assertEqual(sum(item.delta for item in received), history['remaining_value'])

    async def test_wrong_password_preserves_original(self):
        fixture = FIXTURES / 'standard_encrypted.wallet'
        path = Path(self.electrum_path) / fixture.name
        shutil.copyfile(fixture, path)
        before = path.read_bytes()
        storage = WalletStorage(str(path))
        with self.assertRaises(InvalidPassword):
            storage.decrypt('wrong public test password')
        self.assertEqual(path.read_bytes(), before)

    async def test_chain_identity_distinguishes_shared_genesis(self):
        db = WalletDB('', storage=None)
        self.assertEqual(db.get('wallet_chain_id'), 'bitcoin-gold:mainnet')
        self.assertGreater(db.get_seed_version(), 72)
        btc = {'seed_version': 72, 'genesis_blockhash': constants.net.GENESIS,
               'wallet_type': 'standard', 'addresses': {'receiving': [], 'change': []}}
        with self.assertRaisesRegex(WalletFileException, 'no ElectrumG chain identity'):
            WalletDB(json.dumps(btc), storage=None, upgrade=True)
        with self.assertRaisesRegex(WalletFileException, 'different network/chain'):
            WalletDB(json.dumps({**btc, 'wallet_chain_id': 'bitcoin:mainnet'}), storage=None, upgrade=True)
        bound = json.loads(db.dump())
        for missing in (('wallet_chain_id',), ('genesis_blockhash',), ('wallet_chain_id', 'genesis_blockhash')):
            with self.subTest(missing=missing):
                stripped = {k: v for k, v in bound.items() if k not in missing}
                with self.assertRaisesRegex(WalletFileException, 'missing its required chain identity'):
                    WalletDB(json.dumps(stripped), storage=None, upgrade=False)

    async def test_interrupted_backup_keeps_original_and_upgrade_retries(self):
        path = Path(self.electrum_path) / 'interrupted.wallet'
        shutil.copyfile(FIXTURES / 'standard_encrypted.wallet', path)
        before = path.read_bytes()
        storage = WalletStorage(str(path))
        storage.decrypt(MANIFEST['password'])
        with patch('electrum.storage.os.replace', side_effect=OSError('injected interruption')):
            with self.assertRaisesRegex(OSError, 'injected interruption'):
                WalletDB(storage.read(), storage=storage, upgrade=True)
        self.assertEqual(path.read_bytes(), before)
        retry = WalletStorage(str(path))
        retry.decrypt(MANIFEST['password'])
        db = WalletDB(retry.read(), storage=retry, upgrade=True)
        self.assertEqual(db.get_seed_version(), FINAL_SEED_VERSION)
        backup = list(path.parent.glob(path.name + '.pre-electrumg-*.backup'))
        self.assertEqual(len(backup), 1)
        self.assertEqual(backup[0].read_bytes(), before)

    async def test_wrong_chain_change_or_imported_address_is_not_pruned(self):
        data = json.loads((FIXTURES / 'standard.wallet').read_text(encoding='utf-8'))
        data['addresses']['change'].append('1BoatSLRHtKNngkdXEeobR76b53LETtpyT')
        with self.assertRaisesRegex(WalletFileException, 'different network/chain'):
            WalletDB(json.dumps(data), storage=None, upgrade=True)
        imported = json.loads((FIXTURES / 'watch_address.wallet').read_text(encoding='utf-8'))
        imported['addresses']['1BoatSLRHtKNngkdXEeobR76b53LETtpyT'] = {}
        with self.assertRaisesRegex(WalletFileException, 'different network/chain'):
            WalletDB(json.dumps(imported), storage=None, upgrade=True)
