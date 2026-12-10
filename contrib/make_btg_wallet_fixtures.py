#!/usr/bin/env python3
"""Generate public, unfunded fixtures with the released ElectrumG 3.2.1 code.

Usage: python contrib/make_btg_wallet_fixtures.py /path/to/BTCGPU-electrum-3.2.1
Requires ecdsa, pyaes, pbkdf2, requests. The donor checkout is read-only.
The loader skips application/plugin startup, but executes the original keystore,
address derivation, password encryption and WalletStorage writer unchanged.
These seeds and passwords are public test data. Never send money to them.
"""
import argparse
import hashlib
import importlib
import json
from pathlib import Path
import subprocess
import sys
import threading
import types


PIN = '9ccaacedfe8f0fe378348a16ff19292bd3c05808'
SEED = 'cycle rocket west magnet parrot shuffle foot correct salt library feed song'
SEGWIT_SEED = 'bitter grass shiver impose acquire brush forget axis eager alone wine silver'
PASSWORD = 'public ElectrumG migration test password'


def load_release(path):
    revision = subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != PIN:
        raise SystemExit(f'Expected released 3.2.1 {PIN}, got {revision}')
    # Do not create __pycache__ in the read-only reference checkout.
    sys.dont_write_bytecode = True
    package = types.ModuleType('_electrumg321')
    package.__path__ = [str(path / 'lib')]
    sys.modules[package.__name__] = package
    plugins = types.ModuleType('_electrumg321.plugins')
    plugins.run_hook = lambda *args, **kwargs: None
    plugins.plugin_loaders = {}
    sys.modules[plugins.__name__] = plugins
    # Python 3.14 removed these deprecated spellings used by the old writer.
    if not hasattr(threading, 'currentThread'):
        threading.currentThread = threading.current_thread
    if not hasattr(threading.Thread, 'isDaemon'):
        threading.Thread.isDaemon = lambda self: self.daemon
    return tuple(importlib.import_module('_electrumg321.' + name)
                 for name in ('bitcoin', 'keystore', 'storage', 'transaction'))


def generate(donor, output, *, network='mainnet', only=None):
    bitcoin, keystore, storage, transaction = load_release(donor)
    networks = importlib.import_module('_electrumg321.constants')
    getattr(networks, 'set_' + network)()
    output.mkdir(parents=True, exist_ok=True)
    manifest = {'source_commit': PIN, 'source': 'https://github.com/BTCGPU/electrum',
                'network': network,
                'password': PASSWORD, 'warning': 'Public synthetic keys. Never fund these wallets.',
                'wallets': {}}

    def write(name, data, *, password=None, expected=None):
        if only and name not in only:
            return
        path = output / (name + '.wallet')
        if path.exists():
            raise SystemExit(f'Refusing to overwrite existing fixture: {path}')
        store = storage.WalletStorage(str(path))
        for key, value in data.items():
            store.put(key, value)
        if password:
            store.set_password(password, storage.STO_EV_USER_PW)
        store.write()
        # Verify through the released reader, including BIE1 decryption.
        reopened = storage.WalletStorage(str(path))
        if password:
            reopened.decrypt(password)
        if reopened.get('seed_version') != 16:
            raise AssertionError('Unexpected released storage version')
        manifest['wallets'][name] = {'file': path.name, 'sha256': hashlib.sha256(path.read_bytes()).hexdigest(),
                                      'encrypted': bool(password), **(expected or {})}

    def deterministic(name, ks, script_type, *, password=None, watch_only=False, history=False):
        if only and name not in only:
            return
        addresses = {branch: [bitcoin.pubkey_to_address(script_type, ks.derive_pubkey(change, i))
                              for i in range(3)]
                     for branch, change in (('receiving', 0), ('change', 1))}
        first = addresses['receiving'][0]
        expected = {'addresses': addresses, 'xpub': ks.xpub, 'watch_only': watch_only,
                    'script_type': script_type, 'derivation': ks.dump().get('derivation')}
        if not watch_only:
            expected['private_key_0'] = ks.get_private_key((0, 0), None)[0].hex()
        if password:
            ks.update_password(None, password)
        data = {'wallet_type': 'standard', 'keystore': ks.dump(), 'addresses': addresses,
                'gap_limit': 3, 'use_encryption': bool(password),
                'labels': {first: '3.2.1 receiving label'},
                'contacts': {first: ['address', 'Synthetic contact']},
                'frozen_addresses': [first]}
        if history:
            # Synthetic history written and parsed by the released transaction
            # implementation. It is a migration fixture, not real chain evidence.
            funding = transaction.Transaction.from_io(
                [{'type': 'coinbase', 'prevout_hash': '00' * 32, 'prevout_n': 0xffffffff,
                  'scriptSig': '020101', 'sequence': 0xffffffff}],
                [(bitcoin.TYPE_ADDRESS, first, 1000000)])
            pubkey = ks.derive_pubkey(0, 0)
            spending = transaction.Transaction.from_io(
                [{'type': 'p2pkh', 'prevout_hash': funding.txid(), 'prevout_n': 0,
                  'address': first, 'value': 1000000, 'num_sig': 1,
                  'pubkeys': [pubkey], 'x_pubkeys': [pubkey], 'signatures': [None]}],
                [(bitcoin.TYPE_ADDRESS, addresses['change'][0], 990000)])
            spending.sign({pubkey: ks.get_private_key((0, 0), None)})
            txids = [funding.txid(), spending.txid()]
            raw = [funding.serialize(), spending.serialize()]
            assert all(transaction.Transaction(value).txid() == txid for txid, value in zip(txids, raw))
            data.update({
                'transactions': dict(zip(txids, raw)),
                'addr_history': {first: [[txids[0], 500000], [txids[1], 500101]],
                                 addresses['change'][0]: [[txids[1], 500101]]},
                'txi': {txids[1]: {first: [[txids[0] + ':0', 1000000]]}},
                'txo': {txids[0]: {first: [[0, 1000000, True]]},
                        txids[1]: {addresses['change'][0]: [[0, 990000, False]]}},
                'verified_tx3': {txids[0]: [500000, 1509000000, 0],
                                 txids[1]: [500101, 1509060600, 1]},
                'tx_fees': {txids[1]: 10000},
                'fiat_value': {'USD': {txids[1]: '1.23'}},
            })
            data['labels'].update({txids[0]: 'Synthetic historical deposit', txids[1]: 'Synthetic historical spend'})
            expected['history'] = {'txids': txids, 'raw': raw, 'remaining_value': 990000}
        write(name, data, password=password, expected=expected)

    deterministic('standard', keystore.from_seed(SEED, '', False), 'p2pkh')
    deterministic('standard_encrypted', keystore.from_seed(SEED, '', False), 'p2pkh', password=PASSWORD)
    deterministic('standard_history', keystore.from_seed(SEED, '', False), 'p2pkh', history=True)
    deterministic('segwit', keystore.from_seed(SEGWIT_SEED, '', False), 'p2wpkh')
    deterministic('watch_xpub', keystore.from_xpub(keystore.from_seed(SEED, '', False).xpub),
                  'p2pkh', watch_only=True)
    custom = keystore.BIP32_KeyStore({})
    custom.add_xprv_from_seed(bytes(range(32)), 'standard', "m/44'/156'/7'")
    deterministic('custom_derivation', custom, 'p2pkh')

    private_key = bytes.fromhex('11' * 32)
    wif = bitcoin.serialize_privkey(private_key, True, 'p2pkh')
    imported = keystore.Imported_KeyStore({})
    script_type, pubkey = imported.import_privkey(wif, None)
    address = bitcoin.pubkey_to_address(script_type, pubkey)
    write('imported_key', {'wallet_type': 'imported', 'keystore': imported.dump(),
                          'addresses': {address: {'type': script_type, 'pubkey': pubkey, 'redeem_script': None}}},
          expected={'addresses': [address], 'private_key_0': private_key.hex(), 'watch_only': False})
    write('watch_address', {'wallet_type': 'imported', 'addresses': {address: {}}},
          expected={'addresses': [address], 'watch_only': True})

    for name, xtype, script_type in (('multisig_legacy', 'standard', 'p2sh'),
                                     ('multisig_segwit', 'p2wsh', 'p2wsh')):
        stores = []
        for seed in (bytes(range(32)), bytes(reversed(range(32)))):
            ks = keystore.BIP32_KeyStore({})
            ks.add_xprv_from_seed(seed, xtype, 'm/')
            stores.append(ks)
        addresses = {}
        for branch, change in (('receiving', 0), ('change', 1)):
            addresses[branch] = []
            for index in range(3):
                pubkeys = sorted(ks.derive_pubkey(change, index) for ks in stores)
                script = transaction.multisig_script(pubkeys, 2)
                addresses[branch].append(bitcoin.redeem_script_to_address(script_type, script))
        data = {'wallet_type': '2of2', 'addresses': addresses, 'gap_limit': 3,
                'x1/': stores[0].dump(), 'x2/': stores[1].dump()}
        write(name, data, expected={'addresses': addresses, 'watch_only': False,
                                  'xpubs': [ks.xpub for ks in stores],
                                  'private_keys_0': [ks.get_private_key((0, 0), None)[0].hex() for ks in stores]})
    (output / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n', encoding='utf-8')
    print(f'Generated and reopened {len(manifest["wallets"])} released-format synthetic wallets in {output}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('donor', type=Path)
    parser.add_argument('--network', choices=('mainnet', 'testnet', 'regtest'), default='mainnet')
    parser.add_argument('--only', action='append', help='generate only the named wallet (repeatable)')
    parser.add_argument('--output', type=Path,
                        default=Path(__file__).resolve().parents[1] / 'tests' / 'data' / 'electrumg321')
    args = parser.parse_args()
    generate(args.donor.resolve(), args.output.resolve(), network=args.network, only=args.only)
