"""Opt-in real-node regression; requires a dedicated, isolated BTG regtest node.

EG_BTG_REGTEST_RPC_URL=http://user:password@127.0.0.1:port python -m pytest
    tests/test_btg_core_integration.py -v

This test mines synthetic coins and submits transactions. It refuses public
networks and non-loopback RPC endpoints. Keys below are public test data.
"""
import base64
import json
import os
import unittest
from urllib.parse import urlsplit, urlunsplit, unquote
from urllib.request import Request, urlopen

from electrum import constants
from electrum.descriptor import parse_descriptor
from electrum.transaction import PartialTransaction, PartialTxInput, PartialTxOutput, Transaction, TxOutpoint
from electrum_ecc import ECPrivkey


RPC_URL = os.environ.get('EG_BTG_REGTEST_RPC_URL')


@unittest.skipUnless(RPC_URL, 'requires an explicitly configured isolated BTG regtest node')
class TestBTGCoreAcceptance(unittest.TestCase):
    @classmethod
    def rpc(cls, method, *params):
        body = json.dumps({'jsonrpc': '1.0', 'id': 'electrumg-regtest', 'method': method, 'params': params}).encode()
        request = Request(cls.endpoint, data=body, headers={'Content-Type': 'application/json',
                                                          'Authorization': cls.authorization})
        with urlopen(request, timeout=240) as response:
            result = json.load(response)
        if result.get('error'):
            raise RuntimeError(result['error'])
        return result['result']

    @classmethod
    def setUpClass(cls):
        url = urlsplit(RPC_URL)
        if url.scheme != 'http' or url.hostname not in ('127.0.0.1', 'localhost', '::1'):
            raise RuntimeError('integration test requires a loopback HTTP RPC endpoint')
        host = f'[{url.hostname}]' if ':' in url.hostname else url.hostname
        cls.endpoint = urlunsplit(('http', f'{host}:{url.port}', url.path or '/', '', ''))
        credentials = f'{unquote(url.username or "")}:{unquote(url.password or "")}'.encode()
        cls.authorization = 'Basic ' + base64.b64encode(credentials).decode()
        if cls.rpc('getblockchaininfo')['chain'] != 'regtest' or cls.rpc('getconnectioncount') != 0:
            raise RuntimeError('integration test requires regtest with zero peer connections')
        cls.previous_network = constants.net
        constants.BTGRegtest.set_as_network()
        cls.addClassCleanup(cls.previous_network.set_as_network)
        cls.secrets = (bytes.fromhex('11' * 32), bytes.fromhex('22' * 32))
        cls.pubkeys = tuple(ECPrivkey(key).get_public_key_bytes(compressed=True) for key in cls.secrets)
        a, b = (pubkey.hex() for pubkey in cls.pubkeys)
        cls.descriptors = {
            'legacy': parse_descriptor(f'pkh({a})'),
            'native_segwit': parse_descriptor(f'wpkh({a})'),
            'nested_segwit': parse_descriptor(f'sh(wpkh({a}))'),
            'legacy_multisig': parse_descriptor(f'sh(multi(2,{a},{b}))'),
            'native_multisig': parse_descriptor(f'wsh(multi(2,{a},{b}))'),
            'nested_multisig': parse_descriptor(f'sh(wsh(multi(2,{a},{b})))'),
        }
        cls.mining_address = cls.descriptors['legacy'].expand().address()
        height = cls.rpc('getblockcount')
        if height < 2002:
            cls.rpc('generatetoaddress', 2002 - height, cls.mining_address)
        cls.funding = {}
        for name, descriptor in cls.descriptors.items():
            blockhash = cls.rpc('generatetoaddress', 1, descriptor.expand().address())[0]
            block = cls.rpc('getblock', blockhash, 2)
            coinbase = block['tx'][0]
            cls.funding[name] = cls.rpc('getrawtransaction', coinbase['txid'], False, blockhash)
        cls.rpc('generatetoaddress', 101, cls.mining_address)

    def test_replay_protected_psbt_spends_are_accepted_and_confirmed(self):
        destination = self.descriptors['native_segwit'].expand().address()
        for name, descriptor in self.descriptors.items():
            with self.subTest(script=name):
                funding = Transaction(self.funding[name])
                script = descriptor.expand().output_script
                index, output = next((i, out) for i, out in enumerate(funding.outputs()) if out.scriptpubkey == script)
                for sighash in (0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3):
                    with self.subTest(sighash=hex(sighash)):
                        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=index))
                        txin.utxo = funding
                        txin.script_descriptor = descriptor
                        txin.sighash = sighash
                        txout = PartialTxOutput.from_address_and_value(destination, output.value - 10000)
                        tx = PartialTransaction.from_io([txin], [txout], version=2, BIP69_sort=False)
                        tx.sign(dict(zip(self.pubkeys, self.secrets)))
                        signature = next(iter(txin.sigs_ecdsa.values()))
                        self.assertEqual(signature[-1], sighash)
                        offline = PartialTransaction.from_raw_psbt(tx.serialize_as_bytes(force_psbt=True))
                        raw = bytes.fromhex(offline.serialize_to_network())
                        unprotected = raw.replace(signature, signature[:-1] + bytes([sighash & ~0x40]), 1)
                        self.assertNotEqual(raw, unprotected)
                        self.assertFalse(self.rpc('testmempoolaccept', [unprotected.hex()])[0]['allowed'])
                        acceptance = self.rpc('testmempoolaccept', [raw.hex()])[0]
                        self.assertTrue(acceptance['allowed'], acceptance)
                        if sighash == 0x41:
                            broadcast_raw, broadcast_txid = raw, offline.txid()
                raw = broadcast_raw
                txid = self.rpc('sendrawtransaction', raw.hex())
                self.assertEqual(txid, broadcast_txid)
                blockhash = self.rpc('generatetoaddress', 1, self.mining_address)[0]
                observed = self.rpc('getrawtransaction', txid, True, blockhash)
                self.assertGreaterEqual(observed['confirmations'], 1)
