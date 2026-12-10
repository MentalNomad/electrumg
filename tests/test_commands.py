import asyncio
import binascii
import datetime
import io
import os.path
import json
import unittest
from unittest import mock
from decimal import Decimal
from os import urandom
import shutil

import electrum
from electrum import bitcoin, constants, segwit_addr, descriptor
from electrum.commands import Commands, eval_bool, get_parser
from electrum import storage, wallet
from electrum.lnutil import RECEIVED, channel_id_from_funding_tx
from electrum.lnworker import RecvMPPResolution
from electrum.wallet import Abstract_Wallet, CannotDoubleSpendTx
from electrum.address_synchronizer import TX_HEIGHT_UNCONFIRMED
from electrum.simple_config import SimpleConfig
from electrum.submarine_swaps import SwapOffer, SwapFees, NostrTransport
from electrum.transaction import Transaction, TxOutput, tx_from_any, script_GetOp, PSBTInputConsistencyFailure, PartialTransaction
from electrum.util import UserFacingException, NotEnoughFunds
from electrum.crypto import sha256, sha256d
import electrum_ecc as ecc
from electrum.bolt11 import decode_bolt11_invoice
from electrum.daemon import Daemon
from electrum import json_db

from . import ElectrumTestCase
from . import restore_wallet_from_text__for_unittest
from .test_wallet_vertical import WalletIntegrityHelper


def btg_address_from_bitcoin_fixture(address: str) -> str:
    """Re-encode an upstream Bitcoin fixture's script with the active BTG address prefix."""
    if address.startswith(('bc1', 'tb1')):
        source_hrp = address.split('1', 1)[0]
        witness_version, witness_program = segwit_addr.decode_segwit_address(source_hrp, address)
        if witness_program is None:
            raise ValueError(f'invalid upstream SegWit test fixture: {address}')
        return segwit_addr.encode_segwit_address(constants.net.SEGWIT_HRP, witness_version, witness_program)
    address_version, hash160 = bitcoin.b58_address_to_hash160(address)
    if address_version in (0, 111):
        return bitcoin.hash160_to_p2pkh(hash160, net=constants.net)
    if address_version in (5, 196):
        return bitcoin.hash160_to_p2sh(hash160, net=constants.net)
    raise ValueError(f'unknown upstream address prefix in fixture: {address}')


def assert_btg_forkid_signatures(testcase, tx, *, wallet=None, unsigned_psbt=None):
    """Verify every final P2PKH/P2WPKH signature against its BTG prevout and transaction."""
    ptx = PartialTransaction.from_tx(tx, strip_witness=False)
    if unsigned_psbt is not None:
        source = PartialTransaction.from_raw_psbt(unsigned_psbt)
        testcase.assertEqual(len(source.inputs()), len(ptx.inputs()))
        for actual, original in zip(ptx.inputs(), source.inputs()):
            actual.utxo = original.utxo
            actual.witness_utxo = original.witness_utxo
            actual.script_descriptor = original.script_descriptor
            actual.redeem_script = original.redeem_script
    elif wallet is not None:
        for txin in ptx.inputs():
            wallet.add_input_info(txin)

    testcase.assertTrue(ptx.inputs(), 'expected transaction inputs')
    for index, txin in enumerate(ptx.inputs()):
        prevout = txin.witness_utxo
        if prevout is None and txin.utxo is not None:
            testcase.assertLess(txin.prevout.out_idx, len(txin.utxo.outputs()))
            prevout = txin.utxo.outputs()[txin.prevout.out_idx]
        testcase.assertIsNotNone(prevout, f'input {index} must have a matching previous output')
        script = prevout.scriptpubkey
        script_items = [item for _, item, _ in script_GetOp(txin.script_sig or b'')]
        witness_items = list(txin.witness_elements())
        if len(script) == 25 and script[:3] == b'\x76\xa9\x14' and script[-2:] == b'\x88\xac':
            testcase.assertEqual(2, len(script_items), f'input {index} P2PKH stack must have exactly two pushes')
            testcase.assertTrue(all(item is not None for item in script_items),
                                f'input {index} P2PKH scriptSig must contain only data pushes')
            testcase.assertFalse(witness_items, f'input {index} P2PKH must not have witness items')
            signature, pubkey = script_items
            expected_pubkey_hash = script[3:23]
            txin.script_descriptor = descriptor.get_singlesig_descriptor_from_legacy_leaf(
                pubkey=pubkey.hex(), script_type='p2pkh')
        elif len(script) == 22 and script[:2] == b'\x00\x14':
            testcase.assertFalse(txin.script_sig, f'input {index} native P2WPKH scriptSig must be empty')
            testcase.assertEqual(2, len(witness_items), f'input {index} P2WPKH witness must have exactly two items')
            signature, pubkey = witness_items
            expected_pubkey_hash = script[2:]
            txin.script_descriptor = descriptor.get_singlesig_descriptor_from_legacy_leaf(
                pubkey=pubkey.hex(), script_type='p2wpkh')
        else:
            testcase.fail(f'input {index} has unsupported previous-output script {script.hex()}')
        testcase.assertEqual(0x41, signature[-1], f'input {index} must use SIGHASH_ALL | SIGHASH_FORKID')
        testcase.assertEqual(expected_pubkey_hash, bitcoin.hash_160(pubkey), f'input {index} pubkey does not match prevout')
        try:
            verified = ptx.verify_sig_for_txin(txin_index=index, pubkey_bytes=pubkey, sig=signature)
        except Exception as e:
            testcase.fail(f'input {index} signature could not be verified: {e}')
        testcase.assertTrue(verified, f'input {index} signature is invalid for its prevout and transaction')


def assert_unsigned_transaction_structure(testcase, tx, expected_unsigned_hex):
    """Compare version, outpoints, sequences, locktime, and every output without signatures."""
    expected = tx_from_any(expected_unsigned_hex)
    testcase.assertEqual(expected.serialize_to_network(include_sigs=False),
                         tx.serialize_to_network(include_sigs=False))


class TestCommands(ElectrumTestCase):

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})

    def test_setconfig_non_auth_number(self):
        self.assertEqual(7777, Commands._setconfig_normalize_value('rpcport', "7777"))
        self.assertEqual(7777, Commands._setconfig_normalize_value('rpcport', '7777'))
        self.assertAlmostEqual(Decimal(2.3), Commands._setconfig_normalize_value('somekey', '2.3'))

    def test_setconfig_non_auth_number_as_string(self):
        self.assertEqual("7777", Commands._setconfig_normalize_value('somekey', "'7777'"))

    def test_setconfig_non_auth_boolean(self):
        self.assertEqual(True, Commands._setconfig_normalize_value('show_console_tab', "true"))
        self.assertEqual(True, Commands._setconfig_normalize_value('show_console_tab', "True"))

    def test_setconfig_non_auth_list(self):
        self.assertEqual(['file:///var/www/', 'https://electrum.org'],
            Commands._setconfig_normalize_value('url_rewrite', "['file:///var/www/','https://electrum.org']"))
        self.assertEqual(['file:///var/www/', 'https://electrum.org'],
            Commands._setconfig_normalize_value('url_rewrite', '["file:///var/www/","https://electrum.org"]'))

    def test_setconfig_auth(self):
        self.assertEqual("7777", Commands._setconfig_normalize_value('rpcuser', "7777"))
        self.assertEqual("7777", Commands._setconfig_normalize_value('rpcuser', '7777'))
        self.assertEqual("7777", Commands._setconfig_normalize_value('rpcpassword', '7777'))
        self.assertEqual("2asd", Commands._setconfig_normalize_value('rpcpassword', '2asd'))
        self.assertEqual("['file:///var/www/','https://electrum.org']",
            Commands._setconfig_normalize_value('rpcpassword', "['file:///var/www/','https://electrum.org']"))

    def test_setconfig_none(self):
        self.assertEqual(None, Commands._setconfig_normalize_value("somekey", "None"))
        self.assertEqual(None, Commands._setconfig_normalize_value("somekey", "null"))
        # but lowercase none does not work:  (maybe it should though...)
        self.assertEqual("none", Commands._setconfig_normalize_value("somekey", "none"))
        self.assertEqual("", Commands._setconfig_normalize_value("somekey", ""))
        self.assertEqual("empty", Commands._setconfig_normalize_value("somekey", "empty"))

    def test_cli_args_reject_malformed_values(self):
        parser = get_parser()
        # a malformed value is a usage error, not a traceback
        for argv, error in (
            (['add_request', 'help'], "invalid decimal value: 'help'"),
            (['payto', 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', 'abc'], "invalid decimal_or_max value: 'abc'"),
            (['getmerkle', 'zz', '1'], "invalid txid value: 'zz'"),
            (['create', '--encrypt_file', 'foo bar'], "invalid bool value: 'foo bar'"),
        ):
            with self.subTest(argv=argv):
                with mock.patch('sys.stderr', new_callable=io.StringIO) as stderr, self.assertRaises(SystemExit) as ctx:
                    parser.parse_args(argv)
                self.assertEqual(2, ctx.exception.code)
                self.assertIn(error, stderr.getvalue())
        # valid values and the special keywords are still accepted
        self.assertEqual('0.1', parser.parse_args(['add_request', '0.1']).amount)
        self.assertEqual('!', parser.parse_args(['payto', 'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', '!']).amount)

    def test_eval_bool(self):
        self.assertFalse(eval_bool("False"))
        self.assertFalse(eval_bool("false"))
        self.assertFalse(eval_bool("0"))
        self.assertTrue(eval_bool("True"))
        self.assertTrue(eval_bool("true"))
        self.assertTrue(eval_bool("1"))
        with self.assertRaises(ValueError):
            eval_bool("Falsee")

    async def test_convert_xkey(self):
        cmds = Commands(config=self.config)
        xpubs = {
            ("xpub6CCWFbvCbqF92kGwm9nV7t7RvVoQUKaq5USMdyVP6jvv1NgN52KAX6NNYCeE8Ca7JQC4K5tZcnQrubQcjJ6iixfPs4pwAQJAQgTt6hBjg11", "standard"),
            ("ypub6X2mZGb7kWnct3U4bWa7KyCw6TwrQwaKzaxaRNPGUkJo4UVbKgUj9A2WZQbp87E2i3Js4ZV85SmQnt2BSzWjXCLzjQXMkK7egQXXVHT4eKn", "p2wpkh-p2sh"),
            ("zpub6qs2rwG2uCL6jLfBRsMjY4JSGS6JMZZpuhUoCmH9rkgg7aJpaLeHmDgeacZQ81sx7gRfp35gY77xgAdkAgvkKS2bbkDnLDw8x8bAsuKBrvP", "p2wpkh"),
        }
        for xkey1, xtype1 in xpubs:
            for xkey2, xtype2 in xpubs:
                self.assertEqual(xkey2, await cmds.convert_xkey(xkey1, xtype2))

        xprvs = {
            ("xprv9yD9r6PJmTgqpGCUf8FUkkAhNTxv4rryiFWkqb5mYQPw8aMDXUzuyJ3tgv5vUqYkdK1E6Q5jKxPss4HkMBYV4q8AfG8t7rxgyS4xQX4ndAm", "standard"),
            ("yprvAJ3R9m4Dv9EKfZPbVV36xqGCYS7N1UrUdN2ycyyevQmpBgASn9AUbMi2i83WUkCg2x82qsgHnckRkLuK4sxVs4omXbqJhmnBFA8bo8ssinK", "p2wpkh-p2sh"),
            ("zprvAcsgTRj94pmoWraiKqpjAvMhiQFox6qyYUZCQNsYJR9hEmyg2oL3DRNAjL16UerbSbEqbMGrFH6yddWsnaNWfJVNPwXjHgbfWtCFBgDxFkX", "p2wpkh"),
        }
        for xkey1, xtype1 in xprvs:
            for xkey2, xtype2 in xprvs:
                self.assertEqual(xkey2, await cmds.convert_xkey(xkey1, xtype2))

    async def test_encrypt_decrypt(self):
        wallet = restore_wallet_from_text__for_unittest(
            'p2wpkh:L4rYY5QpfN6wJEF4SEKDpcGhTPnCe9zcGs6hiSnhpprZqVywFifN',
            path=None,
            config=self.config)['wallet']
        cmds = Commands(config=self.config)
        cleartext = "asdasd this is the message"
        pubkey = "021f110909ded653828a254515b58498a6bafc96799fb0851554463ed44ca7d9da"
        ciphertext = await cmds.encrypt(pubkey, cleartext)
        self.assertEqual(cleartext, await cmds.decrypt(pubkey, ciphertext, wallet=wallet))

    async def test_export_private_key_imported(self):
        wallet = restore_wallet_from_text__for_unittest(
            'p2wpkh:L4rYY5QpfN6wJEF4SEKDpcGhTPnCe9zcGs6hiSnhpprZqVywFifN p2wpkh:L4jkdiXszG26SUYvwwJhzGwg37H2nLhrbip7u6crmgNeJysv5FHL',
            path=None,
            config=self.config)['wallet']
        cmds = Commands(config=self.config)
        # single address tests
        with self.assertRaisesRegex(UserFacingException, "Invalid bitcoin address: asdasd"):
            await cmds.getprivatekeys("asdasd", wallet=wallet)  # error must name the whole string, see #3676
        with self.assertRaisesRegex(UserFacingException, "Address not in wallet: bc1qgfam82qk7uwh5j2xxmcd8cmklpe0zackyj6r23"):
            await cmds.getprivatekeys("bc1qgfam82qk7uwh5j2xxmcd8cmklpe0zackyj6r23", wallet=wallet)  # not in wallet
        imported_address_1 = btg_address_from_bitcoin_fixture("bc1q2ccr34wzep58d4239tl3x3734ttle92a8srmuw")
        imported_address_2 = btg_address_from_bitcoin_fixture("bc1q9pzjpjq4nqx5ycnywekcmycqz0wjp2nq604y2n")
        self.assertEqual("p2wpkh:L4jkdiXszG26SUYvwwJhzGwg37H2nLhrbip7u6crmgNeJysv5FHL",
                         await cmds.getprivatekeys(imported_address_1, wallet=wallet))
        # list of addresses tests
        with self.assertRaises(UserFacingException):
            await cmds.getprivatekeys([imported_address_1, 'asd'], wallet=wallet)
        self.assertEqual(['p2wpkh:L4jkdiXszG26SUYvwwJhzGwg37H2nLhrbip7u6crmgNeJysv5FHL', 'p2wpkh:L4rYY5QpfN6wJEF4SEKDpcGhTPnCe9zcGs6hiSnhpprZqVywFifN'],
                         await cmds.getprivatekeys([imported_address_1, imported_address_2], wallet=wallet))

    async def test_export_private_key_deterministic(self):
        wallet = restore_wallet_from_text__for_unittest(
            'bitter grass shiver impose acquire brush forget axis eager alone wine silver',
            path=None,
            config=self.config)['wallet']
        cmds = Commands(config=self.config)
        # single address tests
        with self.assertRaisesRegex(UserFacingException, "Invalid bitcoin address: asdasd"):
            await cmds.getprivatekeys("asdasd", wallet=wallet)  # error must name the whole string, see #3676
        with self.assertRaisesRegex(UserFacingException, "Address not in wallet: bc1qgfam82qk7uwh5j2xxmcd8cmklpe0zackyj6r23"):
            await cmds.getprivatekeys("bc1qgfam82qk7uwh5j2xxmcd8cmklpe0zackyj6r23", wallet=wallet)  # not in wallet
        deterministic_address_1 = btg_address_from_bitcoin_fixture("bc1q3g5tmkmlvxryhh843v4dz026avatc0zzr6h3af")
        deterministic_address_2 = btg_address_from_bitcoin_fixture("bc1q9pzjpjq4nqx5ycnywekcmycqz0wjp2nq604y2n")
        self.assertEqual("p2wpkh:L15oxP24NMNAXxq5r2aom24pHPtt3Fet8ZutgL155Bad93GSubM2",
                         await cmds.getprivatekeys(deterministic_address_1, wallet=wallet))
        # list of addresses tests
        with self.assertRaises(UserFacingException):
            await cmds.getprivatekeys([deterministic_address_1, 'asd'], wallet=wallet)
        self.assertEqual(['p2wpkh:L15oxP24NMNAXxq5r2aom24pHPtt3Fet8ZutgL155Bad93GSubM2', 'p2wpkh:L4rYY5QpfN6wJEF4SEKDpcGhTPnCe9zcGs6hiSnhpprZqVywFifN'],
                         await cmds.getprivatekeys([deterministic_address_1, deterministic_address_2], wallet=wallet))

    async def test_verifymessage_enforces_strict_base64(self):
        cmds = Commands(config=self.config)
        msg = "hello there"
        wallet = restore_wallet_from_text__for_unittest(
            'bitter grass shiver impose acquire brush forget axis eager alone wine silver',
            path=None,
            config=self.config)['wallet']
        addr = wallet.get_addresses()[0]
        sig = await cmds.signmessage(addr, msg, wallet=wallet)
        self.assertTrue(await cmds.verifymessage(addr, sig, msg))
        self.assertFalse(await cmds.verifymessage(addr, sig+"trailinggarbage", msg))

    async def test_decrypt_enforces_strict_base64(self):
        cmds = Commands(config=self.config)
        wallet = restore_wallet_from_text__for_unittest(
            '9dk',
            path=None,
            config=self.config)['wallet']  # type: Abstract_Wallet
        plaintext = "hello there"
        ciphertext = "QklFMQJEFgxfkXj+UNblbHR+4y6ZA2rGEeEhWo7h84lBFjlRY5JOPfV1zyC1fw5YmhIr7+3ceIV11lpf/Yv7gSqQCQ5Wuf1aGXceHZO0GjKVxBsuew=="
        pubkey = "02a0507c8bb3d96dfd7731bafb0ae30e6ed10bbadd6a9f9f88eaf0602b9cc99adc"
        self.assertEqual(plaintext, await cmds.decrypt(pubkey, ciphertext, wallet=wallet))
        with self.assertRaises(binascii.Error):  # perhaps it should raise some nice UserFacingException instead
            await cmds.decrypt(pubkey, ciphertext+"trailinggarbage", wallet=wallet)

    def test_format_satoshis(self):
        format_satoshis = electrum.commands.format_satoshis
        # input type is highly polymorphic:
        self.assertEqual(format_satoshis(None), None)
        self.assertEqual(format_satoshis(1), "0.00000001")
        self.assertEqual(format_satoshis(1.0), "0.00000001")
        self.assertEqual(format_satoshis(Decimal(1)), "0.00000001")
        # trailing zeroes are cut
        self.assertEqual(format_satoshis(51000), "0.00051")
        self.assertEqual(format_satoshis(123456_12345670), "123456.1234567")
        # sub-satoshi precision is rounded
        self.assertEqual(format_satoshis(Decimal(123.456)), "0.00000123")
        self.assertEqual(format_satoshis(Decimal(123.5)), "0.00000124")
        self.assertEqual(format_satoshis(Decimal(123.789)), "0.00000124")
        self.assertEqual(format_satoshis(41754.681), "0.00041755")


class TestCommandsTestnet(ElectrumTestCase):
    TESTNET = True

    def setUp(self):
        super().setUp()
        self.config = SimpleConfig({'electrum_path': self.electrum_path})
        self.config.NETWORK_OFFLINE = True
        shutil.copytree(os.path.join(os.path.dirname(__file__), "fiat_fx_data"), os.path.join(self.electrum_path, "cache"))
        self.config.FX_EXCHANGE = "BitFinex"
        self.config.FX_CURRENCY = "EUR"
        self._default_default_timezone = electrum.util.DEFAULT_TIMEZONE
        electrum.util.DEFAULT_TIMEZONE = datetime.timezone.utc

    def tearDown(self):
        electrum.util.DEFAULT_TIMEZONE = self._default_default_timezone
        super().tearDown()

    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.daemon = Daemon(config=self.config, listen_jsonrpc=False)
        assert self.daemon.network is None

    async def asyncTearDown(self):
        with mock.patch.object(wallet.Abstract_Wallet, 'save_db'):
            await self.daemon.stop()
        await super().asyncTearDown()

    async def test_convert_xkey(self):
        cmds = Commands(config=self.config)
        xpubs = {
            ("tpubD8p5qNfjczgTGbh9qgNxsbFgyhv8GgfVkmp3L88qtRm5ibUYiDVCrn6WYfnGey5XVVw6Bc5QNQUZW5B4jFQsHjmaenvkFUgWtKtgj5AdPm9", "standard"),
            ("upub59wfQ8qJTg6ZSuvwtR313Qdp8gP8TSBwTof5dPQ3QVsYp1N9t29Rr9TGF1pj8kAXUg3mKbmrTKasA2qmBJKb1bGUzB6ApDZpVC7LoHhyvBo", "p2wpkh-p2sh"),
            ("vpub5UmvhoWDcMe3JD84impdFVjKJeXaQ4BSNvBJQnHvnWFRs7BP8gJzUD7QGDnK8epStKAa55NQuywR3KTKtzjbopx5rWnbQ8PJkvAzBtgaGBc", "p2wpkh"),
        }
        for xkey1, xtype1 in xpubs:
            for xkey2, xtype2 in xpubs:
                self.assertEqual(xkey2, await cmds.convert_xkey(xkey1, xtype2))

        xprvs = {
            ("tprv8c83gxdVUcznP8fMx2iNUBbaQgQC7MUbBUDG3c6YU9xgt7Dn5pfcgHUeNZTAvuYmNgVHjyTzYzGWwJr7GvKCm2FkPaaJipyipbfJeB3tdPW", "standard"),
            ("uprv8vxJzdJQdJYGERrUnPVzgGh5aeYe3yU66ajUpzzRrALZwD31LUqBJM8nPmQkvpCgnKc6VT4Z1ed4pbTfzcjDZFwMFvGjJjoD6Kix2pCwVe7", "p2wpkh-p2sh"),
            ("vprv9FnaJHyKmz5k5j3bckHctMnakch5zbTb1hFhcPtKEAiSzJrEb8zjvQnvQyNLvircBxiuEvf7UJycht5EiK9EMVcx8Fy9techN3nbRQRFhEv", "p2wpkh"),
        }
        for xkey1, xtype1 in xprvs:
            for xkey2, xtype2 in xprvs:
                self.assertEqual(xkey2, await cmds.convert_xkey(xkey1, xtype2))

    async def test_serialize(self):
        cmds = Commands(config=self.config)
        destination = btg_address_from_bitcoin_fixture("tb1q4s8z6g5jqzllkgt8a4har94wl8tg0k9m8kv5zd")
        jsontx = {
            "inputs": [
                {
                    "prevout_hash": "9d221a69ca3997cbeaf5624d723e7dc5f829b1023078c177d37bdae95f37c539",
                    "prevout_n": 1,
                    "value_sats": 1000000,
                    "privkey": "p2wpkh:cVDXzzQg6RoCTfiKpe8MBvmm5d5cJc6JLuFApsFDKwWa6F5TVHpD"
                }
            ],
            "outputs": [
                {
                    "address": destination,
                    "value_sats": 990000
                }
            ]
        }
        with self.assertRaisesRegex(PSBTInputConsistencyFailure, 'previous output are required'):
            await cmds.serialize(jsontx)

    async def test_serialize_custom_nsequence(self):
        cmds = Commands(config=self.config)
        destination = btg_address_from_bitcoin_fixture("tb1q4s8z6g5jqzllkgt8a4har94wl8tg0k9m8kv5zd")
        jsontx = {
            "inputs": [
                {
                    "prevout_hash": "9d221a69ca3997cbeaf5624d723e7dc5f829b1023078c177d37bdae95f37c539",
                    "prevout_n": 1,
                    "value_sats": 1000000,
                    "privkey": "p2wpkh:cVDXzzQg6RoCTfiKpe8MBvmm5d5cJc6JLuFApsFDKwWa6F5TVHpD",
                    "nsequence": 0xfffffffd
                }
            ],
            "outputs": [
                {
                    "address": destination,
                    "value_sats": 990000
                }
            ]
        }
        with self.assertRaisesRegex(PSBTInputConsistencyFailure, 'previous output are required'):
            await cmds.serialize(jsontx)

    async def test_getprivatekeyforpath(self):
        wallet = restore_wallet_from_text__for_unittest(
            'north rent dawn bunker hamster invest wagon market romance pig either squeeze',
            path=None,
            config=self.config)['wallet']
        cmds = Commands(config=self.config)
        self.assertEqual("p2wpkh:cUzm7zPpWgLYeURgff4EsoMjhskCpsviBH4Y3aZcrBX8UJSRPjC2",
                         await cmds.getprivatekeyforpath([0, 10000], wallet=wallet))
        self.assertEqual("p2wpkh:cUzm7zPpWgLYeURgff4EsoMjhskCpsviBH4Y3aZcrBX8UJSRPjC2",
                         await cmds.getprivatekeyforpath("m/0/10000", wallet=wallet))
        self.assertEqual("p2wpkh:cQAj4WGf1socCPCJNMjXYCJ8Bs5JUAk5pbDr4ris44QdgAXcV24S",
                         await cmds.getprivatekeyforpath("m/5h/100000/88h/7", wallet=wallet))

    async def test_payto(self):
        wallet = restore_wallet_from_text__for_unittest(
            'disagree rug lemon bean unaware square alone beach tennis exhibit fix mimic',
            path=None,
            config=self.config)['wallet']
        # bootstrap wallet
        funding_tx = Transaction('0200000000010165806607dd458280cb57bf64a16cf4be85d053145227b98c28932e953076b8e20000000000fdffffff02ac150700000000001600147e3ddfe6232e448a8390f3073c7a3b2044fd17eb102908000000000016001427fbe3707bc57e5bb63d6f15733ec88626d8188a02473044022049ce9efbab88808720aa563e2d9bc40226389ab459c4390ea3e89465665d593502206c1c7c30a2f640af1e463e5107ee4cfc0ee22664cfae3f2606a95303b54cdef80121026269e54d06f7070c1f967eb2874ba60de550dfc327a945c98eb773672d9411fd77181e00')
        funding_txid = funding_tx.txid()
        self.assertEqual('ede61d39e501d65ccf34e6300da439419c43393f793bb9a8a4b06b2d0d80a8a0', funding_txid)
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)

        cmds = Commands(config=self.config)
        destination = btg_address_from_bitcoin_fixture("tb1qsyzgpwa0vg2940u5t6l97etuvedr5dejpf9tdy")
        tx_str = await cmds.payto(
            destination=destination,
            amount="0.00123456",
            feerate=50,
            locktime=1972344,
            wallet=wallet)

        tx_str_2 = await cmds.payto(
            destination=destination,
            amount="0.00123456",
            feerate="50.000",  # test that passing a string feerate results in the same tx
            locktime=1972344,
            wallet=wallet)

        self.assertEqual(tx_str, tx_str_2)
        tx = tx_from_any(tx_str)
        assert_btg_forkid_signatures(self, tx, wallet=wallet)
        # Derived from the pre-BTG upstream signed golden with all signatures stripped.
        assert_unsigned_transaction_structure(self, tx,
            "0200000001a0a8800d2d6bb0a4a8b93b793f39439c4139a40d30e634cf5cd601e5391de6ed0100000000fdffffff0240e2010000000000160014810480bbaf62145abf945ebe5f657c665a3a3732462b060000000000160014a5103285eb519f826520a9f7d3227e1eaa7ec5f878181e00")
        self.assertEqual(2, len(tx.outputs()))
        txout = TxOutput.from_address_and_value(destination, 123456)
        self.assertTrue(txout in tx.outputs())

    async def test_payto__confirmed_only(self):
        """test that payto respects 'confirmed_only' config var"""
        wallet = restore_wallet_from_text__for_unittest(
            'disagree rug lemon bean unaware square alone beach tennis exhibit fix mimic',
            path=None,
            config=self.config)['wallet']
        # bootstrap wallet
        funding_tx = Transaction('0200000000010165806607dd458280cb57bf64a16cf4be85d053145227b98c28932e953076b8e20000000000fdffffff02ac150700000000001600147e3ddfe6232e448a8390f3073c7a3b2044fd17eb102908000000000016001427fbe3707bc57e5bb63d6f15733ec88626d8188a02473044022049ce9efbab88808720aa563e2d9bc40226389ab459c4390ea3e89465665d593502206c1c7c30a2f640af1e463e5107ee4cfc0ee22664cfae3f2606a95303b54cdef80121026269e54d06f7070c1f967eb2874ba60de550dfc327a945c98eb773672d9411fd77181e00')
        funding_txid = funding_tx.txid()
        self.assertEqual('ede61d39e501d65ccf34e6300da439419c43393f793bb9a8a4b06b2d0d80a8a0', funding_txid)
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)

        cmds = Commands(config=self.config)
        destination = btg_address_from_bitcoin_fixture("tb1qsyzgpwa0vg2940u5t6l97etuvedr5dejpf9tdy")

        async def create_tx():
            return await cmds.payto(
                destination=destination,
                amount="0.00123456",
                feerate=50,
                locktime=1972344,
                wallet=wallet)

        self.config.WALLET_SPEND_CONFIRMED_ONLY = True
        with self.assertRaises(NotEnoughFunds):
            tx_str = await create_tx()

        self.config.WALLET_SPEND_CONFIRMED_ONLY = None  # default: false
        tx_str = await create_tx()

        tx = tx_from_any(tx_str)
        assert_btg_forkid_signatures(self, tx, wallet=wallet)
        assert_unsigned_transaction_structure(self, tx,
            "0200000001a0a8800d2d6bb0a4a8b93b793f39439c4139a40d30e634cf5cd601e5391de6ed0100000000fdffffff0240e2010000000000160014810480bbaf62145abf945ebe5f657c665a3a3732462b060000000000160014a5103285eb519f826520a9f7d3227e1eaa7ec5f878181e00")
        self.assertEqual(2, len(tx.outputs()))
        txout = TxOutput.from_address_and_value(destination, 123456)
        self.assertTrue(txout in tx.outputs())

    async def test_paytomany_multiple_max_spends(self):
        wallet = restore_wallet_from_text__for_unittest(
            'kit virtual quantum festival fortune inform ladder saddle filter soldier start ghost',
            path=None,
            config=self.config)['wallet']
        # bootstrap wallet
        funding_tx = Transaction('02000000000101f59876b1c65bbe3e182ccc7ea7224fe397bb9b70aadcbbf4f4074c75c8a074840000000000fdffffff021f351f00000000001600144eec851dd980cc36af1f629a32325f511604d6af56732d000000000016001439267bc7f3e3fabeae3bc3f73880de22d8b01ba50247304402207eac5f639806a00878488d58ca651d690292145bca5511531845ae21fab309d102207162708bd344840cc1bacff1092e426eb8484f83f5c068ba4ca579813de324540121020e0798c267ff06ee8b838cd465f3cfa6c843a122a04917364ce000c29ca205cae5f31f00')
        funding_txid = funding_tx.txid()
        self.assertEqual('e8e977bd9c857d84ec1b8f154ae2ee5dfa49fffb7688942a586196c1ad15de15', funding_txid)
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)

        cmds = Commands(config=self.config)
        destinations = [btg_address_from_bitcoin_fixture(addr) for addr in (
            "tb1qk3g0t9pw5wctkzz7gh6k3ljfuukn729s67y54e",
            "tb1qr7evucrllljtryam6y2k3ntmlptq208pghql2h",
            "tb1qs3msqp0n0qade2haanjw2dkaa5lm77vwvce00h",
            "tb1qar4ye43tdfj6y5n3yndp9adhs2wuz2v0wgqn5l",
        )]
        tx_str = await cmds.paytomany(
            outputs=[[destinations[0], 0.002], [destinations[1], "2!"],
                     [destinations[2], 0.003], [destinations[3], "3!"]],
            fee="0.00005000",
            locktime=2094054,
            wallet=wallet)

        tx = tx_from_any(tx_str)
        assert_btg_forkid_signatures(self, tx, wallet=wallet)
        # This structure preserves all four ordered outputs, including the 2!:3! split.
        assert_unsigned_transaction_structure(self, tx,
            "020000000115de15adc19661582a948876fbff49fa5deee24a158f1bec847d859cbd77e9e80100000000fdffffff04400d030000000000160014b450f5942ea3b0bb085e45f568fe49e72d3f28b0e09304000000000016001484770005f3783adcaafdece4e536dded3fbf798e12190f00000000001600141fb2ce607fffe4b193bbd11568cd7bf856053ce19ca5160000000000160014e8ea4cd62b6a65a2527124da12f5b7829dc1298fe6f31f00")
        self.assertEqual(4, len(tx.outputs()))
        self.assertEqual([200000, 300000, 989458, 1484188], [output.value for output in tx.outputs()])
        self.assertLessEqual(abs(3 * tx.outputs()[2].value - 2 * tx.outputs()[3].value), 2)
        ptx = PartialTransaction.from_tx(tx, strip_witness=False)
        for txin in ptx.inputs():
            wallet.add_input_info(txin)
        self.assertEqual(5000, ptx.get_fee())
        mutated = tx_from_any(tx_str)
        mutated.outputs()[0].scriptpubkey = b'\x6a'
        mutated.outputs()[0].value = 1
        with self.assertRaises(AssertionError):
            assert_unsigned_transaction_structure(self, mutated,
                "020000000115de15adc19661582a948876fbff49fa5deee24a158f1bec847d859cbd77e9e80100000000fdffffff04400d030000000000160014b450f5942ea3b0bb085e45f568fe49e72d3f28b0e09304000000000016001484770005f3783adcaafdece4e536dded3fbf798e12190f00000000001600141fb2ce607fffe4b193bbd11568cd7bf856053ce19ca5160000000000160014e8ea4cd62b6a65a2527124da12f5b7829dc1298fe6f31f00")

    async def test_coin_control_commands(self):
        wallet = restore_wallet_from_text__for_unittest(
            'disagree rug lemon bean unaware square alone beach tennis exhibit fix mimic',
            path=None,
            config=self.config)['wallet']
        # bootstrap wallet
        funding_tx = Transaction('0200000000010165806607dd458280cb57bf64a16cf4be85d053145227b98c28932e953076b8e20000000000fdffffff02ac150700000000001600147e3ddfe6232e448a8390f3073c7a3b2044fd17eb102908000000000016001427fbe3707bc57e5bb63d6f15733ec88626d8188a02473044022049ce9efbab88808720aa563e2d9bc40226389ab459c4390ea3e89465665d593502206c1c7c30a2f640af1e463e5107ee4cfc0ee22664cfae3f2606a95303b54cdef80121026269e54d06f7070c1f967eb2874ba60de550dfc327a945c98eb773672d9411fd77181e00')
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        cmds = Commands(config=self.config)
        addr = "tb1qyla7xurmc4l9hd3adu2hx0kgscndsxy2snf2gg"
        coin = "ede61d39e501d65ccf34e6300da439419c43393f793bb9a8a4b06b2d0d80a8a0:1"
        dest = "tb1qsyzgpwa0vg2940u5t6l97etuvedr5dejpf9tdy"
        # listunspent: the single funding output
        coins = await cmds.listunspent(wallet=wallet)
        self.assertEqual([(f"{c['prevout_hash']}:{c['prevout_n']}", c['address'], c['value']) for c in coins],
                         [(coin, addr, "0.005348")])
        # a frozen coin is not spent
        self.assertTrue(await cmds.freeze_utxo(coin, wallet=wallet))
        with self.assertRaises(NotEnoughFunds):
            await cmds.payto(destination=dest, amount="0.001", feerate=50, wallet=wallet)
        self.assertTrue(await cmds.unfreeze_utxo(coin, wallet=wallet))
        await cmds.payto(destination=dest, amount="0.001", feerate=50, wallet=wallet)
        # the same for a frozen address
        self.assertTrue(await cmds.freeze(addr, wallet=wallet))
        with self.assertRaises(NotEnoughFunds):
            await cmds.payto(destination=dest, amount="0.001", feerate=50, wallet=wallet)
        self.assertTrue(await cmds.unfreeze(addr, wallet=wallet))
        await cmds.payto(destination=dest, amount="0.001", feerate=50, wallet=wallet)

    async def test_signmessage(self):
        wallet = restore_wallet_from_text__for_unittest(
            'disagree rug lemon bean unaware square alone beach tennis exhibit fix mimic',
            path=None,
            config=self.config)['wallet']
        cmds = Commands(config=self.config)
        addr = "tb1qyla7xurmc4l9hd3adu2hx0kgscndsxy2snf2gg"
        sig = await cmds.signmessage(addr, "hello", wallet=wallet)
        self.assertEqual("IEmhImhYOceJxpcdFc5NgtSEix3i9OYWPIY9uBO3WU08J4eWYby4oiMC1qS7ZgrbMidq4tKFGplUqZCAYeN2RX0=", sig)
        self.assertTrue(await cmds.verifymessage(addr, sig, "hello"))
        self.assertFalse(await cmds.verifymessage(addr, sig, "hello!"))
        # on the CLI, surrounding whitespace is part of the message
        sig2 = await cmds.signmessage(addr, " hello ", wallet=wallet)
        self.assertNotEqual(sig, sig2)
        self.assertTrue(await cmds.verifymessage(addr, sig2, " hello "))
        self.assertFalse(await cmds.verifymessage(addr, sig, " hello "))
        # only addresses of this wallet can sign
        with self.assertRaises(UserFacingException):
            await cmds.signmessage("tb1qsyzgpwa0vg2940u5t6l97etuvedr5dejpf9tdy", "hello", wallet=wallet)

    async def test_listaddresses_and_setlabel(self):
        wallet = restore_wallet_from_text__for_unittest(
            'disagree rug lemon bean unaware square alone beach tennis exhibit fix mimic',
            path=None,
            config=self.config)['wallet']
        # bootstrap wallet
        funding_tx = Transaction('0200000000010165806607dd458280cb57bf64a16cf4be85d053145227b98c28932e953076b8e20000000000fdffffff02ac150700000000001600147e3ddfe6232e448a8390f3073c7a3b2044fd17eb102908000000000016001427fbe3707bc57e5bb63d6f15733ec88626d8188a02473044022049ce9efbab88808720aa563e2d9bc40226389ab459c4390ea3e89465665d593502206c1c7c30a2f640af1e463e5107ee4cfc0ee22664cfae3f2606a95303b54cdef80121026269e54d06f7070c1f967eb2874ba60de550dfc327a945c98eb773672d9411fd77181e00')
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        cmds = Commands(config=self.config)
        addr = "tb1qyla7xurmc4l9hd3adu2hx0kgscndsxy2snf2gg"
        self.assertEqual([addr], await cmds.listaddresses(funded=True, wallet=wallet))
        self.assertEqual([(addr, "0.005348")], await cmds.listaddresses(funded=True, balance=True, wallet=wallet))
        receiving = await cmds.listaddresses(receiving=True, wallet=wallet)
        change = await cmds.listaddresses(change=True, wallet=wallet)
        self.assertEqual(sorted(await cmds.listaddresses(wallet=wallet)), sorted(receiving + change))
        self.assertFalse(set(receiving) & set(change))
        self.assertNotIn(addr, await cmds.listaddresses(unused=True, wallet=wallet))
        # frozen filter
        self.assertEqual([], await cmds.listaddresses(frozen=True, wallet=wallet))
        await cmds.freeze(addr, wallet=wallet)
        self.assertEqual([addr], await cmds.listaddresses(frozen=True, wallet=wallet))
        # setlabel
        await cmds.setlabel(addr, "savings", wallet=wallet)
        self.assertEqual("savings", wallet.get_label_for_address(addr))
        self.assertEqual([(addr, "'savings'")], await cmds.listaddresses(funded=True, labels=True, wallet=wallet))

    async def test_signtransaction_without_wallet(self):
        cmds = Commands(config=self.config)
        unsigned_tx = "70736274ff0100a0020000000221d3645ba44f33fff6fe2666dc080279bc34b531c66888729712a80b204a32a10100000000fdffffffdd7f90d51acf98dc45ad7489316a983868c75e16bf14ffeb9eae01603a7b4da40100000000fdffffff02e8030000000000001976a9149a9ec2b35a7660c80dae38dd806fdf9b0fde68fd88ac74c11000000000001976a914f0dc093f7fb1b76cfd06610d5359d6595676cc2b88aca79b1d00000100e102000000018ba8cf9f0ff0b44c389e4a1cd25c0770636d95ccef161e313542647d435a5fd0000000006a4730440220373b3989905177f2e36d7e3d02b967d03092747fe7bbd3ba7b2c24623a88538c02207be79ee1d981060c2be6783f4946ce1bda1f64671b349ef14a4a6fecc047a71e0121030de43c5ed4c6272d20ce3becf3fb7afd5c3ccfb5d58ddfdf3047981e0b005e0dfdffffff02c0010700000000001976a9141cd3eb65bce2cae9f54544b65e46b3ad1f0b187288ac40420f00000000001976a914f0dc093f7fb1b76cfd06610d5359d6595676cc2b88ac979b1d00000100e102000000014e39236158716e91b0b2170ebe9d6b359d139e9ebfff163f2bafd0bec9890d04000000006a473044022070340deb95ca25ef86c4c7a9539b5c8f7b8351941635450311f914cd9c2f45ea02203fa7576e032ab5ae4763c78f5c2124573213c956286fd766582d9462515dc6540121033f6737e40a3a6087bc58bc5b82b427f9ed26d710b8fe2f70bfdd3d62abebcf74fdffffff02e8030000000000001976a91490350959750b3b38e451df16bd5957b7649bf5d288acac840100000000001976a914f0dc093f7fb1b76cfd06610d5359d6595676cc2b88ac979b1d00000000"
        privkey = "cVtE728tULSA4gut4QWxo218q6PRsXHQAv84SXix83cuvScvGd1H"
        original = tx_from_any(unsigned_tx)
        signed = tx_from_any(await cmds.signtransaction_with_privkey(tx=unsigned_tx, privkey=privkey))
        assert_btg_forkid_signatures(self, signed, unsigned_psbt=unsigned_tx)
        assert_unsigned_transaction_structure(self, signed, original.serialize_to_network(include_sigs=False))
        self.assertEqual([i.prevout for i in original.inputs()], [i.prevout for i in signed.inputs()])
        self.assertEqual([(o.value, o.scriptpubkey) for o in original.outputs()],
                         [(o.value, o.scriptpubkey) for o in signed.outputs()])

        extra_opcode = tx_from_any(signed.serialize())
        extra_opcode.inputs()[0].script_sig = b'\x75' + extra_opcode.inputs()[0].script_sig  # OP_DROP on an empty stack
        extra_opcode.invalidate_ser_cache()
        with self.assertRaisesRegex(AssertionError, 'exactly two pushes'):
            assert_btg_forkid_signatures(self, tx_from_any(extra_opcode.serialize()), unsigned_psbt=unsigned_tx)

    async def test_signtransaction_with_wallet(self):
        wallet = restore_wallet_from_text__for_unittest(
            'bitter grass shiver impose acquire brush forget axis eager alone wine silver',
            path=None,
            config=self.config)['wallet']

        # bootstrap wallet1
        funding_tx = Transaction('01000000014576dacce264c24d81887642b726f5d64aa7825b21b350c7b75a57f337da6845010000006b483045022100a3f8b6155c71a98ad9986edd6161b20d24fad99b6463c23b463856c0ee54826d02200f606017fd987696ebbe5200daedde922eee264325a184d5bbda965ba5160821012102e5c473c051dae31043c335266d0ef89c1daab2f34d885cc7706b267f3269c609ffffffff0240420f00000000001600148a28bddb7f61864bdcf58b2ad13d5aeb3abc3c42a2ddb90e000000001976a914c384950342cb6f8df55175b48586838b03130fad88ac00000000')
        funding_txid = funding_tx.txid()
        funding_output_value = 1000000
        self.assertEqual('add2535aedcbb5ba79cc2260868bb9e57f328738ca192937f2c92e0e94c19203', funding_txid)
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)

        cmds = Commands(config=self.config)

        unsigned_tx = "cHNidP8BAHECAAAAAQOSwZQOLsnyNykZyjiHMn/luYuGYCLMebq1y+1aU9KtAAAAAAD+////AigjAAAAAAAAFgAUaQtZqBQGAvsjzCkE7OnMTa82EFIwGw8AAAAAABYAFKwOLSKSAL/7IWftb9GWrvnWh9i7AAAAAAABAN8BAAAAAUV22sziZMJNgYh2Qrcm9dZKp4JbIbNQx7daV/M32mhFAQAAAGtIMEUCIQCj+LYVXHGpitmYbt1hYbINJPrZm2RjwjtGOFbA7lSCbQIgD2BgF/2YdpbrvlIA2u3eki7uJkMloYTVu9qWW6UWCCEBIQLlxHPAUdrjEEPDNSZtDvicHaqy802IXMdwayZ/MmnGCf////8CQEIPAAAAAAAWABSKKL3bf2GGS9z1iyrRPVrrOrw8QqLduQ4AAAAAGXapFMOElQNCy2+N9VF1tIWGg4sDEw+tiKwAAAAAIgYDD67ptKJbfbggI8qYkZJxLN1MtT09kzhZHHkJ5YGuHAwQsuNafQAAAIAAAAAAAAAAAAAiAgKFhOeJ459BORsvJ4UsoYq+wGpUEcIb41D+1h7scSDeUxCy41p9AAAAgAEAAAAAAAAAAAA="

        original = tx_from_any(unsigned_tx)
        signed = tx_from_any(await cmds.signtransaction(tx=unsigned_tx, wallet=wallet))
        assert_btg_forkid_signatures(self, signed, wallet=wallet, unsigned_psbt=unsigned_tx)
        assert_unsigned_transaction_structure(self, signed, original.serialize_to_network(include_sigs=False))
        self.assertEqual([i.prevout for i in original.inputs()], [i.prevout for i in signed.inputs()])
        self.assertEqual([(o.value, o.scriptpubkey) for o in original.outputs()],
                         [(o.value, o.scriptpubkey) for o in signed.outputs()])

        nonempty_script_sig = tx_from_any(signed.serialize())
        nonempty_script_sig.inputs()[0].script_sig = b'\x61'  # OP_NOP is not valid for native P2WPKH
        nonempty_script_sig.invalidate_ser_cache()
        with self.assertRaisesRegex(AssertionError, 'scriptSig must be empty'):
            assert_btg_forkid_signatures(self, tx_from_any(nonempty_script_sig.serialize()), unsigned_psbt=unsigned_tx)

        valid_witness = list(signed.inputs()[0].witness_elements())
        malformed = tx_from_any(signed.serialize())
        malformed.inputs()[0].witness = bitcoin.construct_witness([b'\x30\x41', valid_witness[1]])
        malformed.invalidate_ser_cache()
        with self.assertRaises(AssertionError):
            assert_btg_forkid_signatures(self, tx_from_any(malformed.serialize()), unsigned_psbt=unsigned_tx)

        verifier = PartialTransaction.from_tx(signed, strip_witness=False)
        source = PartialTransaction.from_raw_psbt(unsigned_tx)
        for actual, original_input in zip(verifier.inputs(), source.inputs()):
            actual.utxo = original_input.utxo
            actual.witness_utxo = original_input.witness_utxo
        prevout_script = verifier.inputs()[0].utxo.outputs()[verifier.inputs()[0].prevout.out_idx].scriptpubkey
        pubkey = valid_witness[1]
        verifier.inputs()[0].script_descriptor = descriptor.get_singlesig_descriptor_from_legacy_leaf(
            pubkey=pubkey.hex(), script_type='p2wpkh')
        wrong_key_hash = sha256d(verifier.serialize_preimage(0, sighash=0x41))
        wrong_key_sig = ecc.ECPrivkey((2).to_bytes(32, 'big')).ecdsa_sign(
            wrong_key_hash, sigencode=ecc.ecdsa_der_sig_from_r_and_s) + b'\x41'
        self.assertEqual(22, len(prevout_script))
        wrong_key = tx_from_any(signed.serialize())
        wrong_key.inputs()[0].witness = bitcoin.construct_witness([wrong_key_sig, pubkey])
        wrong_key.invalidate_ser_cache()
        with self.assertRaisesRegex(AssertionError, 'signature is invalid'):
            assert_btg_forkid_signatures(self, tx_from_any(wrong_key.serialize()), unsigned_psbt=unsigned_tx)

        modified = tx_from_any(signed.serialize())
        modified.outputs()[0].value += 1
        modified.invalidate_ser_cache()
        with self.assertRaisesRegex(AssertionError, 'signature is invalid'):
            assert_btg_forkid_signatures(self, tx_from_any(modified.serialize()), unsigned_psbt=unsigned_tx)

    async def test_bumpfee(self):
        wallet = restore_wallet_from_text__for_unittest(
            'right nominee cheese afford exotic pilot mask illness rug fringe degree pottery',
            path=None,
            config=self.config)['wallet']  # type: Abstract_Wallet

        funding_tx = Transaction("02000000000102789e8aa8caa79d87241ff9df0e3fd757a07c85a30195d76e8efced1d57c56b670000000000fdffffff7ee2b6abd52b332f797718ae582f8d3b979b83b1799e0a3bfb2c90c6e070c29e0100000000fdffffff020820000000000000160014c0eb720c93a61615d2d66542d381be8943ca553950c3000000000000160014d7dbd0196a2cbd76420f14a19377096cf6cddb75024730440220485b491ad8d3ce3b4da034a851882da84a06ec9800edff0d3fd6aa42eeba3b440220359ea85d32a05932ac417125e133fa54e54e7e9cd20ebc54b883576b8603fd65012103860f1fbf8a482b9d35d7d4d04be8fb33d856a514117cd8b73e372d36895feec60247304402206c2ca56cc030853fa59b4b3cb293f69a3378ead0f10cb76f640f8c2888773461022079b7055d0f6af6952a48e5b97218015b0723462d667765c142b41bd35e3d9c0a01210359e303f57647094a668d69e8ff0bd46c356d00aa7da6dc533c438e71c057f0793e721f00")
        funding_txid = funding_tx.txid()
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)

        cmds = Commands(config=self.config)
        orig_rawtx = "02000000000101b9723dfc69af058ef6613539a000d2cd098a2c8a74e802b6d8739db708ba8c9a0100000000fdffffff02a00f00000000000016001429e1fd187f0cac845946ae1b11dc136c536bfc0fe8b2000000000000160014100611bcb3aee7aad176936cf4ed56ade03027aa02473044022063c05e2347f16251922830ccc757231247b3c2970c225f988e9204844a1ab7b802204652d2c4816707e3d3bea2609b83b079001a435bad2a99cc2e730f276d07070c012102ee3f00141178006c78b0b458aab21588388335078c655459afe544211f15aee050721f00"
        orig_tx = tx_from_any(orig_rawtx)
        orig_txid = orig_tx.txid()
        bumped_rawtx = await cmds.bumpfee(tx=orig_rawtx, new_fee_rate='1.6', wallet=wallet)
        bumped_tx = tx_from_any(bumped_rawtx)
        assert_btg_forkid_signatures(self, bumped_tx, wallet=wallet)
        assert_unsigned_transaction_structure(self, bumped_tx,
            "0200000001b9723dfc69af058ef6613539a000d2cd098a2c8a74e802b6d8739db708ba8c9a0100000000fdffffff02a00f00000000000016001429e1fd187f0cac845946ae1b11dc136c536bfc0f84b2000000000000160014100611bcb3aee7aad176936cf4ed56ade03027aa00000000")
        self.assertEqual([i.prevout for i in orig_tx.inputs()], [i.prevout for i in bumped_tx.inputs()])
        self.assertEqual((orig_tx.outputs()[0].value, orig_tx.outputs()[0].scriptpubkey),
                         (bumped_tx.outputs()[0].value, bumped_tx.outputs()[0].scriptpubkey))
        # test txid as first arg
        # -> first test while NOT having the tx in the wallet db:
        with self.assertRaises(Exception) as ctx:
            await cmds.bumpfee(tx=orig_txid, new_fee_rate='1.6', wallet=wallet)
        self.assertTrue("Transaction not in wallet" in ctx.exception.args[0])
        # -> now test while having the tx:
        assert wallet.adb.add_transaction(orig_tx)
        bumped_by_txid = await cmds.bumpfee(tx=orig_txid, new_fee_rate='1.6', wallet=wallet)
        self.assertEqual(bumped_rawtx, bumped_by_txid)
        wallet.adb.remove_transaction(orig_txid)  # undo side-effect on wallet
        # test "from_coins" arg
        bumped_from_coins = await cmds.bumpfee(tx=orig_rawtx, new_fee_rate='1.6', from_coins="9a8cba08b79d73d8b602e8748a2c8a09cdd200a0393561f68e05af69fc3d72b9:1", wallet=wallet)
        self.assertEqual(bumped_rawtx, bumped_from_coins)
        assert_btg_forkid_signatures(self, tx_from_any(bumped_from_coins), wallet=wallet)

    async def test_dscancel(self):
        wallet = restore_wallet_from_text__for_unittest(
            'right nominee cheese afford exotic pilot mask illness rug fringe degree pottery',
            path=None,
            config=self.config)['wallet']  # type: Abstract_Wallet

        funding_tx = Transaction("02000000000102789e8aa8caa79d87241ff9df0e3fd757a07c85a30195d76e8efced1d57c56b670000000000fdffffff7ee2b6abd52b332f797718ae582f8d3b979b83b1799e0a3bfb2c90c6e070c29e0100000000fdffffff020820000000000000160014c0eb720c93a61615d2d66542d381be8943ca553950c3000000000000160014d7dbd0196a2cbd76420f14a19377096cf6cddb75024730440220485b491ad8d3ce3b4da034a851882da84a06ec9800edff0d3fd6aa42eeba3b440220359ea85d32a05932ac417125e133fa54e54e7e9cd20ebc54b883576b8603fd65012103860f1fbf8a482b9d35d7d4d04be8fb33d856a514117cd8b73e372d36895feec60247304402206c2ca56cc030853fa59b4b3cb293f69a3378ead0f10cb76f640f8c2888773461022079b7055d0f6af6952a48e5b97218015b0723462d667765c142b41bd35e3d9c0a01210359e303f57647094a668d69e8ff0bd46c356d00aa7da6dc533c438e71c057f0793e721f00")
        wallet.adb.receive_tx_callback(funding_tx, tx_height=TX_HEIGHT_UNCONFIRMED)

        cmds = Commands(config=self.config)
        orig_rawtx = "02000000000101b9723dfc69af058ef6613539a000d2cd098a2c8a74e802b6d8739db708ba8c9a0100000000fdffffff02a00f00000000000016001429e1fd187f0cac845946ae1b11dc136c536bfc0fe8b2000000000000160014100611bcb3aee7aad176936cf4ed56ade03027aa02473044022063c05e2347f16251922830ccc757231247b3c2970c225f988e9204844a1ab7b802204652d2c4816707e3d3bea2609b83b079001a435bad2a99cc2e730f276d07070c012102ee3f00141178006c78b0b458aab21588388335078c655459afe544211f15aee050721f00"
        orig_tx = tx_from_any(orig_rawtx)
        orig_txid = orig_tx.txid()
        # txid of a tx not in the wallet db
        with self.assertRaises(UserFacingException) as ctx:
            await cmds.dscancel(tx=orig_txid, new_fee_rate='1.6', wallet=wallet)
        self.assertIn("Transaction not in wallet", str(ctx.exception))
        # a raw tx the wallet does not know as unconfirmed cannot be cancelled
        with self.assertRaises(UserFacingException) as ctx:
            await cmds.dscancel(tx=orig_rawtx, new_fee_rate='1.6', wallet=wallet)
        self.assertIn("cannot be cancelled", str(ctx.exception))
        wallet.adb.receive_tx_callback(orig_tx, tx_height=TX_HEIGHT_UNCONFIRMED)
        # the replacement spends the same input and pays everything back to the wallet
        self.assertEqual("02000000000101b9723dfc69af058ef6613539a000d2cd098a2c8a74e802b6d8739db708ba8c9a0100000000fdffffff011ac2000000000000160014100611bcb3aee7aad176936cf4ed56ade03027aa0247304402204c3c74226c00f49d240702d172864adead02f7c91c224a05e842d4eb9fbef65002206b16176b08e372f0b114a1495a94bf8867554ebad0864b8b5a71e4dff0e77673012102ee3f00141178006c78b0b458aab21588388335078c655459afe544211f15aee000000000",
                         await cmds.dscancel(tx=orig_rawtx, new_fee_rate='1.6', wallet=wallet))
        # unsigned: returns a PSBT that spends the same input
        psbt = tx_from_any(await cmds.dscancel(tx=orig_rawtx, new_fee_rate='1.6', unsigned=True, wallet=wallet))
        self.assertEqual([txin.prevout.to_str() for txin in orig_tx.inputs()],
                         [txin.prevout.to_str() for txin in psbt.inputs()])
        self.assertEqual(1, len(psbt.outputs()))
        self.assertTrue(wallet.is_mine(psbt.outputs()[0].address))
        # new fee rate must be higher than the old one
        with self.assertRaises(CannotDoubleSpendTx):
            await cmds.dscancel(tx=orig_rawtx, new_fee_rate='1', wallet=wallet)
        # txid as first arg
        self.assertEqual("02000000000101b9723dfc69af058ef6613539a000d2cd098a2c8a74e802b6d8739db708ba8c9a0100000000fdffffff011ac2000000000000160014100611bcb3aee7aad176936cf4ed56ade03027aa0247304402204c3c74226c00f49d240702d172864adead02f7c91c224a05e842d4eb9fbef65002206b16176b08e372f0b114a1495a94bf8867554ebad0864b8b5a71e4dff0e77673012102ee3f00141178006c78b0b458aab21588388335078c655459afe544211f15aee000000000",
                         await cmds.dscancel(tx=orig_txid, new_fee_rate='1.6', wallet=wallet))
        wallet.adb.remove_transaction(orig_txid)  # undo side-effect on wallet

    async def test_importprivkey(self):
        wallet = restore_wallet_from_text__for_unittest(
            'p2wpkh:cQUdWZehnGDwGn7CSc911cJBcWTAcnyzpLoJYTsFNYW1w6iaq7Nw p2wpkh:cNHsDLo137ngrr2wGf3mwqpwTUvpuDVAZrqzan9heHcMTK4rP5JB',
            path=None,
            config=self.config)['wallet']
        cmds = Commands(config=self.config)
        self.assertEqual(2, len(wallet.get_addresses()))
        # try importing a single bad privkey
        out = await cmds.importprivkey("asdasd", wallet=wallet)  # type: str
        self.assertTrue(out.startswith("Error: "))
        self.assertTrue("cannot deserialize privkey" in out)
        # try importing empty string
        self.assertEqual("Error: no keys given",
                         await cmds.importprivkey("", wallet=wallet))
        # try importing a single good privkey
        self.assertEqual("Keypair imported: mfgn4NuNberN5D9gvXaYwkqA6Q6WmF7wtD",
                         await cmds.importprivkey("cVam1duhd5wSxPPFJFKHNoDA2ZjRq7okvnBWyajsnAEcfPjC6Wbm", wallet=wallet))
        # try importing a list of good privkeys
        privkeys1_str = " ".join([
            "p2pkh:cR1C6p34Gt9gxNJ57rUy96jgN3HQcZCgQzDWtCDNCnx4iLXM2S6g",
            "p2pkh:cR1xqAf2hhhfxwAzquDss7ALrMeUN5gR82qp1nRWjqSQppnCNa27",
            "cMnMgCvkELEmmnpK8MbcdE8aWRMSCxFMCJU61YReXVXiqjgjhee8",
            "p2wpkh:cUfjuZDxEoATQwPmWCBH9kGArALfPij5JruQNfM6NTtYF12fds8Y",
            "p2wpkh:cP2U7f2jgaQf1zBAWzNUrhs6mGRCg3uyTvNFUUQ9Q8eyXnpkXSqo",
            "p2wpkh:cThVmpx3VgZRhbKQqK1FmLzaFTiUsN1Kp1CBwZVL6VfR33mNMxok",
        ])
        self.assertEqual({"good_keys": 6, "bad_keys": 0},
                         await cmds.importprivkey(privkeys1_str, wallet=wallet))
        # try importing a list of mixed good/bad privkeys
        privkeys2_str = " ".join([
            "qweqwe",
            "p2wpkh:cRFfD1EqocayY3xsw343inJ47LVsZHLbUgPzLmUbXhE6XNJ46Swn",
            "p2pkh:cThVmpx3VgZRhbKQqK1FmLzaBAAADDDDkeeeeeeeeeeeeeeeeeeeey",
        ])
        self.assertEqual({"good_keys": 1, "bad_keys": 2},
                         await cmds.importprivkey(privkeys2_str, wallet=wallet))
        self.assertEqual(10, len(wallet.get_addresses()))

    async def test_hold_invoice_commands(self):
        cmds = Commands(config=self.config)
        wallet = mock.Mock()
        wallet.lnworker = mock.Mock()
        ln_service = wallet.lnworker
        for method, kwargs in (
            (cmds.add_hold_invoice, {'payment_hash': '00' * 32, 'amount': Decimal('0.0001')}),
            (cmds.cancel_hold_invoice, {'payment_hash': '00' * 32}),
            (cmds.settle_hold_invoice, {'preimage': '00' * 32}),
            (cmds.check_hold_invoice, {'payment_hash': '00' * 32}),
        ):
            with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
                await method(wallet=wallet, **kwargs)
        ln_service.num_sats_can_receive.assert_not_called()
        ln_service.add_hold_invoice.assert_not_called()
        ln_service.settle_hold_invoice.assert_not_called()
        ln_service.cancel_hold_invoice.assert_not_called()

    @mock.patch.object(storage.WalletStorage, 'write')
    @mock.patch.object(storage.WalletStorage, 'append')
    async def test_onchain_history(self, *mock_args):
        cmds = Commands(config=self.config, daemon=self.daemon)
        wallet_path = self.get_wallet_file_path("client_3_3_8_xpub_with_realistic_history")
        with open(wallet_path, encoding='utf-8') as f:
            wallet_data = json.load(f)

        def reencode_fixture_addresses(value):
            if isinstance(value, dict):
                converted = {}
                for key, item in value.items():
                    try:
                        new_key = btg_address_from_bitcoin_fixture(key)
                    except Exception:
                        new_key = key
                    converted[new_key] = reencode_fixture_addresses(item)
                return converted
            if isinstance(value, list):
                return [reencode_fixture_addresses(item) for item in value]
            if isinstance(value, str):
                try:
                    return btg_address_from_bitcoin_fixture(value)
                except Exception:
                    return value
            return value

        wallet_data = reencode_fixture_addresses(wallet_data)
        wallet_path = os.path.join(self.electrum_path, 'btg_history_wallet')
        with open(wallet_path, 'w', encoding='utf-8') as f:
            json.dump(wallet_data, f)
        await cmds.load_wallet(wallet_path=wallet_path)

        expected_last_history_item = {
            "amount_sat": -500200,
            "bc_balance": "0.75136687",
            "bc_value": "-0.005002",
            "confirmations": 968,
            "date": "2020-07-02 11:57+00:00",  # kind of a hack. normally, there is no timezone offset here
            "fee_sat": 200,
            "group_id": None,
            "height": 1774910,
            "incoming": False,
            "label": "",
            "monotonic_timestamp": 1593691025,
            "timestamp": 1593691025,
            "txid": "6db8ee1bf57bb6ff1c4447749079ba1bd5e47a948bf5700b114b37af3437b5fc",
            "txpos_in_block": 44,
            "wanted_height": None,
        }

        hist = await cmds.onchain_history(wallet_path=wallet_path)
        self.assertEqual(len(hist), 89)
        self.assertEqual(hist[-1], expected_last_history_item)

        with self.subTest(msg="'show_addresses' param"):
            hist = await cmds.onchain_history(wallet_path=wallet_path, show_addresses=True)
            self.assertEqual(len(hist), 89)
            self.assertEqual(
                hist[-1],
                expected_last_history_item | {
                    'inputs': [
                        {
                            'coinbase': False,
                            'nsequence': 4294967293,
                            'prevout_hash': 'd42f6de015d93e6cd573ec8ae5ef6f87c4deb3763b0310e006d26c30d8800c67',
                            'prevout_n': 0,
                            'scriptSig': '',
                            'witness': [
                                '3044022056e0a02c45b5e4f93dc533c7f3fa95296684b0f41019ae91b5b7b083a5b651c202200a0e0c56bdfa299f4af8c604d359033863c9ce0a7fdd35acfbda5cff4a6ffa3301',
                                '02eba8ba71542a884f2eec1f40594192be2628268f9fa141c9b12b026008dbb274'
                            ]
                        }
                    ],
                    'outputs': [
                        {'address': btg_address_from_bitcoin_fixture('tb1qr5mf6sumdlhjrq9t6wlyvdm960zu0n0t5d60ug'), 'value_sat': 500000},
                        {'address': btg_address_from_bitcoin_fixture('tb1qp3p2d72gj2l7r6za056tgu4ezsurjphper4swh'), 'value_sat': 762100}
                    ],
                }
            )
        with self.subTest(msg="'from_height' / 'to_height' params"):
            hist = await cmds.onchain_history(wallet_path=wallet_path, from_height=1638866, to_height=1665815)
            self.assertEqual(len(hist), 8)
        with self.subTest(msg="'year' param"):
            hist = await cmds.onchain_history(wallet_path=wallet_path, year=2019)
            self.assertEqual(len(hist), 23)
        with self.subTest(msg="timestamp and block height based filtering cannot be used together"):
            with self.assertRaises(UserFacingException):
                hist = await cmds.onchain_history(wallet_path=wallet_path, year=2019, from_height=1638866, to_height=1665815)
        with self.subTest(msg="'show_fiat' param"):
            self.config.FX_USE_EXCHANGE_RATE = True
            with self.assertRaisesRegex(UserFacingException, 'Fiat pricing is unavailable for BTG'):
                await cmds.onchain_history(wallet_path=wallet_path, show_fiat=True)

    async def test_get_submarine_swap_providers(self):
        cmds = Commands(config=self.config)
        wallet = mock.Mock()
        wallet.lnworker.swap_manager.create_transport = mock.AsyncMock()
        with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
            await cmds.get_submarine_swap_providers(query_time=1, wallet=wallet)
        wallet.lnworker.swap_manager.create_transport.assert_not_called()

    async def test_export_lightning_preimage(self):
        cmds = Commands(config=self.config)
        wallet = mock.Mock()
        wallet.lnworker.get_preimage_hex = mock.Mock()
        with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
            await cmds.export_lightning_preimage(payment_hash='00' * 32, wallet=wallet)
        wallet.lnworker.get_preimage_hex.assert_not_called()

    async def test_direct_lightning_state_commands_reject_before_access(self):
        cmds = Commands(config=self.config)
        wallet = mock.Mock()
        wallet.lnworker.get_lightning_history = mock.Mock()
        with mock.patch('electrum.commands.Invoice.from_bech32') as decode_invoice:
            with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
                await cmds.decode_invoice('lnbc1placeholder')
        decode_invoice.assert_not_called()

        with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
            await cmds.lightning_history(wallet=wallet)
        wallet.lnworker.get_lightning_history.assert_not_called()

        path_finder = mock.Mock()
        cmds.network = mock.Mock(path_finder=path_finder)
        for method in (cmds.clear_ln_blacklist, cmds.reset_liquidity_hints):
            with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
                await method()
        path_finder.clear_blacklist.assert_not_called()
        path_finder.liquidity_hints.reset_liquidity_hints.assert_not_called()

    @mock.patch('electrum.commands.LN_P2P_NETWORK_TIMEOUT', 0.001)
    async def test_add_peer(self, *mock_args):
        cmds = Commands(config=self.config)
        connection_string = "test_node_id@127.0.0.1:9735"
        wallet = mock.Mock()
        wallet.lnworker.lnpeermgr.add_peer = mock.AsyncMock()
        with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
            await cmds.add_peer(connection_string=connection_string, wallet=wallet)
        wallet.lnworker.lnpeermgr.add_peer.assert_not_called()

    # arbitrary funding outpoint
    _CHANNEL_POINT = 'ede61d39e501d65ccf34e6300da439419c43393f793bb9a8a4b06b2d0d80a8a0:0'

    @staticmethod
    def _mock_channel(*, is_backup: bool, can_be_deleted: bool) -> mock.Mock:
        chan = mock.Mock()
        chan.is_backup.return_value = is_backup
        chan.can_be_deleted.return_value = can_be_deleted
        return chan

    @staticmethod
    def mock_lnworker(w, channels=None, channel_backups=None):
        w.lnworker = mock.Mock()
        w.lnworker.channels = channels if channels else {}
        w.lnworker.channel_backups = channel_backups if channel_backups else {}

    @classmethod
    def _chan_id_for(cls, channel_point: str) -> bytes:
        txid, index = channel_point.split(':')
        chan_id, _ = channel_id_from_funding_tx(txid, int(index))
        return chan_id

    async def test_delete_channel(self):
        cmds = Commands(config=self.config)
        wallet = mock.Mock()
        wallet.lnworker.remove_channel = mock.Mock()
        with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
            await cmds.delete_channel(self._CHANNEL_POINT, wallet=wallet)
        wallet.lnworker.remove_channel.assert_not_called()

    async def test_delete_channel_backup(self):
        cmds = Commands(config=self.config)
        wallet = mock.Mock()
        wallet.lnworker.remove_channel_backup = mock.Mock()
        with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
            await cmds.delete_channel_backup(self._CHANNEL_POINT, wallet=wallet)
        wallet.lnworker.remove_channel_backup.assert_not_called()
