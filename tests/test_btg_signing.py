from types import SimpleNamespace
import hashlib
import io
from unittest.mock import patch

from electrum import bitcoin, lnutil, transaction
from electrum.transaction import (PartialTransaction, PartialTxInput, PartialTxOutput,
                                  Sighash, TxOutpoint, Transaction, TxInput, TxOutput, PSBTInputType)
from electrum_ecc import ECPrivkey
from electrum.wallet import Abstract_Wallet, TxSighashRiskLevel
from electrum.descriptor import get_singlesig_descriptor_from_legacy_leaf

from . import ElectrumTestCase


class TestBTGForkIdSigning(ElectrumTestCase):
    def make_final_p2wsh_input(self, witness_script, stack_items, *, nested=False):
        redeem_script = bitcoin.p2wsh_nested_script(witness_script)
        scriptpubkey = (b'\xa9\x14' + bitcoin.hash_160(redeem_script) + b'\x87'
                        if nested else redeem_script)
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex('11' * 32), out_idx=0))
        txin.witness_utxo = TxOutput(scriptpubkey=scriptpubkey, value=100_000)
        txin.script_sig = bitcoin.construct_script([redeem_script]) if nested else b''
        txin.witness = bitcoin.construct_witness([*stack_items, witness_script])
        return txin

    def assert_final_p2wsh_accepts(self, txin):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            txin.validate_data(validate_final=True)

    def assert_final_p2wsh_rejects(self, txin):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            with self.assertRaises(transaction.PSBTInputConsistencyFailure):
                txin.validate_data(validate_final=True)

    def make_funding_tx(self, scriptpubkey, value=123456):
        raw = (b'\x01\x00\x00\x00\x01' + bytes(32) + b'\xff\xff\xff\xff' + b'\x01\x00' +
               b'\xff\xff\xff\xff' + b'\x01' + value.to_bytes(8, 'little') +
               bitcoin.var_int(len(scriptpubkey)) + scriptpubkey + bytes(4))
        return Transaction(raw.hex())

    def make_legacy_tx(self, sighash=None):
        secret = bytes.fromhex('01' * 31 + '02')
        pubkey = ECPrivkey(secret).get_public_key_bytes(compressed=True)
        address = bitcoin.hash160_to_p2pkh(bitcoin.hash_160(pubkey))
        spk = bitcoin.address_to_script(address)
        funding = self.make_funding_tx(spk)
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
        txin.utxo = funding
        txin.script_descriptor = get_singlesig_descriptor_from_legacy_leaf(
            pubkey=pubkey.hex(), script_type='p2pkh')
        txin.sighash = sighash
        txout = PartialTxOutput.from_address_and_value(address, 120000)
        tx = PartialTransaction.from_io([txin], [txout], version=2, BIP69_sort=False)
        return tx, secret, pubkey

    def test_default_hash_type_and_legacy_bip143_sign_verify(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            tx, secret, pubkey = self.make_legacy_tx()
            preimage = tx.serialize_preimage(0)
            self.assertEqual(0x4f41, int.from_bytes(preimage[-4:], 'little'))
            sig = tx.sign_txin(0, secret)
            self.assertEqual(0x41, sig[-1])
            self.assertTrue(tx.verify_sig_for_txin(txin_index=0, pubkey_bytes=pubkey, sig=sig))
            self.assertFalse(tx.verify_sig_for_txin(txin_index=0, pubkey_bytes=pubkey,
                                                   sig=sig[:-1] + b'\x01'))

    def test_all_supported_btg_sighash_modes_include_forkid(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            valid = (0x41, 0x42, 0x43, 0xc1, 0xc2, 0xc3)
            for flag in valid:
                self.assertTrue(Sighash.is_valid(flag, forkid=True), hex(flag))
            for flag in (1, 2, 3, 0x40, 0x81, 0x44, 0x61):
                self.assertFalse(Sighash.is_valid(flag, forkid=True), hex(flag))
            for flag in valid:
                tx, _, _ = self.make_legacy_tx(flag)
                self.assertEqual(0x4f00 | flag, int.from_bytes(tx.serialize_preimage(0)[-4:], 'little'))

    def test_independent_legacy_preimage_digest_vectors(self):
        expected = {
            0x41: '2f348f73496adfea5a1306b81a230deda3df74442d54d79fd1bbe54791bf423b',
            0x42: '822facc8800281139eed28aed5b6af13e427bd2a3e8e07348bef36e5ddfc69c3',
            0x43: '07e15038d09d053ac4d55967122916ee02934f6afc6191e95ae01efd61426499',
            0xc1: '4a256bdcbbb78bdd1af4936325e54e1e6fc1c4e84b1d335d8ffe636a73031c06',
            0xc2: '7289b97a57d7f19d992035eab357ea1eeac42f215845e6cf1a4fc506e4e4c9c0',
            0xc3: '480e3165edb0cd80d1c17f16beb84c0ebde31c466fdecb9d571ce3a56d1cf963',
        }
        hash256 = lambda data: hashlib.sha256(hashlib.sha256(data).digest()).digest()
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            for flag, expected_digest in expected.items():
                tx, _, _ = self.make_legacy_tx(flag)
                txin = tx.inputs()[0]
                outpoint = txin.prevout.serialize_to_network()
                sequence = txin.nsequence.to_bytes(4, 'little')
                outputs = tx.outputs()
                base = flag & 0x1f
                hash_prevouts = bytes(32) if flag & Sighash.ANYONECANPAY else hash256(outpoint)
                hash_sequence = (bytes(32) if flag & Sighash.ANYONECANPAY or base in (Sighash.NONE, Sighash.SINGLE)
                                 else hash256(sequence))
                hash_outputs = (hash256(outputs[0].serialize_to_network()) if base == Sighash.SINGLE
                                else hash256(b''.join(o.serialize_to_network() for o in outputs))
                                if base == Sighash.ALL else bytes(32))
                script = txin.utxo.outputs()[0].scriptpubkey
                preimage = (tx.version.to_bytes(4, 'little', signed=True) + hash_prevouts + hash_sequence +
                            outpoint + bitcoin.var_int(len(script)) + script + txin.value_sats().to_bytes(8, 'little') +
                            sequence + hash_outputs + tx.locktime.to_bytes(4, 'little') +
                            (0x4f00 | flag).to_bytes(4, 'little'))
                digest = hash256(preimage).hex()
                self.assertEqual(expected_digest, digest, hex(flag))
                self.assertEqual(preimage, tx.serialize_preimage(0))

    def test_psbt_finalized_legacy_roundtrip_and_suffix_mutation(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            tx, secret, pubkey = self.make_legacy_tx()
            sig = tx.sign_txin(0, secret)
            txin = tx.inputs()[0]
            txin.script_sig = bitcoin.construct_script([sig, pubkey])
            txin.witness = bitcoin.construct_witness([])
            raw_psbt = tx.serialize_as_bytes(force_psbt=True)
            imported = transaction.tx_from_any(raw_psbt)
            self.assertTrue(imported.inputs()[0].is_complete())
            imported.inputs()[0].sigs_ecdsa[pubkey] = sig  # unrelated partial metadata cannot mask final stack
            imported.inputs()[0].script_sig = bitcoin.construct_script([sig[:-1] + b'\x01', pubkey])
            with self.assertRaises(transaction.PSBTInputConsistencyFailure):
                imported.serialize_as_bytes(force_psbt=True)

    def test_forkid_imported_signature_validation(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            tx, _, pubkey = self.make_legacy_tx()
            txin = tx.inputs()[0]
            txin.sigs_ecdsa[pubkey] = b'\x30\x01\x41'
            txin.validate_data()
            txin.sigs_ecdsa.clear()
            txin.sigs_ecdsa[pubkey] = b'\x30\x01\x01'
            with self.assertRaises(transaction.PSBTInputConsistencyFailure):
                txin.validate_data()

    def test_psbt_sighash_type_roundtrip_and_rejects_unprotected_flags(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            tx, _, _ = self.make_legacy_tx(Sighash.ALL | Sighash.FORKID)
            encoded = tx.serialize_as_bytes(force_psbt=True)
            imported = transaction.tx_from_any(encoded)
            self.assertEqual(Sighash.ALL | Sighash.FORKID, imported.inputs()[0].sighash)

            tx.inputs()[0].sighash = Sighash.ALL
            unprotected = tx.serialize_as_bytes(force_psbt=True)
            with self.assertRaises(transaction.PSBTInputConsistencyFailure):
                transaction.tx_from_any(unprotected)

    def test_legacy_signing_requires_authentic_prevout_transaction(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            tx, secret, _ = self.make_legacy_tx()
            tx.inputs()[0]._utxo = None
            with self.assertRaisesRegex(transaction.PSBTInputConsistencyFailure, 'full previous transaction'):
                tx.sign_txin(0, secret)

    def test_taproot_final_and_partial_inputs_are_rejected(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            spk = bytes.fromhex('5120') + bytes.fromhex('33' * 32)
            funding = self.make_funding_tx(spk)
            txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
            with self.assertRaisesRegex(transaction.PSBTInputConsistencyFailure, 'Taproot'):
                txin.utxo = funding
            final_taproot = PartialTxInput(prevout=txin.prevout)
            final_taproot._utxo = funding
            final_taproot.script_sig = b''
            final_taproot.witness = bitcoin.construct_witness([bytes(64)])
            with self.assertRaisesRegex(transaction.PSBTInputConsistencyFailure, 'Taproot'):
                final_taproot.validate_data()

    def test_final_witness_suffix_validation_native_nested_and_multisig(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            pubkey = ECPrivkey(bytes.fromhex('01' * 31 + '02')).get_public_key_bytes(compressed=True)
            sig = bytes.fromhex('3006020101020101') + b'\x41'

            # Native P2WPKH.
            p2wpkh = b'\x00\x14' + bitcoin.hash_160(pubkey)
            funding = self.make_funding_tx(p2wpkh)
            txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
            txin.utxo = funding
            txin.script_sig = b''
            txin.witness = bitcoin.construct_witness([sig, pubkey])
            txin.validate_data(validate_final=True)
            txin.witness = bitcoin.construct_witness([sig[:-1] + b'\x01', pubkey])
            with self.assertRaisesRegex(transaction.PSBTInputConsistencyFailure, 'FORKID'):
                txin.validate_data(validate_final=True)

            # Nested P2WPKH.
            redeem = b'\x00\x14' + bitcoin.hash_160(pubkey)
            p2sh = b'\xa9\x14' + bitcoin.hash_160(redeem) + b'\x87'
            funding = self.make_funding_tx(p2sh)
            txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
            txin.utxo = funding
            txin.script_sig = bitcoin.construct_script([redeem])
            txin.witness = bitcoin.construct_witness([sig, pubkey])
            txin.validate_data(validate_final=True)

            # Native P2WSH 1-of-1 multisig stack.
            multisig = bitcoin.construct_script([bitcoin.opcodes.OP_1, pubkey,
                                                 bitcoin.opcodes.OP_1, bitcoin.opcodes.OP_CHECKMULTISIG])
            p2wsh = b'\x00\x20' + transaction.sha256(multisig)
            funding = self.make_funding_tx(p2wsh)
            txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
            txin.utxo = funding
            txin.script_sig = b''
            txin.witness = bitcoin.construct_witness([b'', sig, multisig])
            txin.validate_data(validate_final=True)
            txin.witness = bitcoin.construct_witness([b'', sig[:-1] + b'\x01', multisig])
            with self.assertRaisesRegex(transaction.PSBTInputConsistencyFailure, 'FORKID'):
                txin.validate_data(validate_final=True)

    def test_finalized_native_p2wpkh_without_final_scriptsig(self):
        key = bytes.fromhex('01' * 31 + '02')
        pubkey = ECPrivkey(key).get_public_key_bytes(compressed=True)
        spk = b'\x00\x14' + bitcoin.hash_160(pubkey)
        funding = self.make_funding_tx(spk)
        txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
        txin.witness_utxo = funding.outputs()[0]
        txin.script_descriptor = get_singlesig_descriptor_from_legacy_leaf(
            pubkey=pubkey.hex(), script_type='p2wpkh')
        tx = PartialTransaction.from_io([txin], [PartialTxOutput(scriptpubkey=spk, value=120000)])
        sig = tx.sign_txin(0, key)
        self.assertEqual(0x41, sig[-1])
        txin.witness = bitcoin.construct_witness([sig, pubkey])
        # Write the input map directly. Electrum's normal finalizer would add
        # an empty FINAL_SCRIPTSIG instead of leaving the field absent.
        raw = io.BytesIO()
        tx._serialize_psbt(raw)
        imported = transaction.tx_from_any(raw.getvalue())
        self.assertIsNone(imported.inputs()[0].script_sig)
        self.assertEqual([sig, pubkey], list(imported.inputs()[0].witness_elements()))
        self.assertTrue(imported.is_complete())

    def test_finalized_nested_p2wsh_roundtrip_repeat_and_combine(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            pubkey = ECPrivkey(bytes.fromhex('01' * 31 + '02')).get_public_key_bytes(compressed=True)
            sig = bytes.fromhex('3006020101020101') + b'\x41'
            witness_script = bitcoin.construct_script([bitcoin.opcodes.OP_1, pubkey,
                                                       bitcoin.opcodes.OP_1, bitcoin.opcodes.OP_CHECKMULTISIG])
            redeem_script = bitcoin.p2wsh_nested_script(witness_script)
            p2sh = b'\xa9\x14' + bitcoin.hash_160(redeem_script) + b'\x87'
            funding = self.make_funding_tx(p2sh)
            txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
            txin.utxo = funding
            txin.script_sig = bitcoin.construct_script([redeem_script])
            txin.witness = bitcoin.construct_witness([b'', sig, witness_script])
            txin.witness_script = witness_script
            tx = PartialTransaction.from_io([txin], [PartialTxOutput(scriptpubkey=p2sh, value=120000)],
                                            version=2, BIP69_sort=False)

            raw = tx.serialize_as_bytes(force_psbt=True)
            imported = transaction.tx_from_any(raw)
            self.assertEqual(raw, imported.serialize_as_bytes(force_psbt=True))
            imported.combine_with_other_psbt(imported)
            self.assertEqual(raw, imported.serialize_as_bytes(force_psbt=True))

    def test_final_lightning_p2wsh_signature_slots_and_preimage(self):
        revocation_pubkey = ECPrivkey(bytes.fromhex('02' * 32)).get_public_key_bytes(compressed=True)
        remote_htlc_pubkey = ECPrivkey(bytes.fromhex('03' * 32)).get_public_key_bytes(compressed=True)
        local_htlc_pubkey = ECPrivkey(bytes.fromhex('04' * 32)).get_public_key_bytes(compressed=True)
        remote_payment_pubkey = ECPrivkey(bytes.fromhex('05' * 32)).get_public_key_bytes(compressed=True)
        signature = bytes.fromhex('3006020101020101') + b'\x41'
        wrong_signature = signature[:-1] + b'\x01'
        preimage_der_shaped = (bytes.fromhex('301d020c') + b'\x01' * 12 +
                               bytes.fromhex('020d') + b'\x01' * 13 + b'\x01')
        self.assertEqual(32, len(preimage_der_shaped))

        for is_received in (False, True):
            htlc_script = lnutil.make_htlc_output_witness_script(
                is_received_htlc=is_received,
                remote_revocation_pubkey=revocation_pubkey,
                remote_htlc_pubkey=remote_htlc_pubkey,
                local_htlc_pubkey=local_htlc_pubkey,
                payment_hash=bytes.fromhex('22' * 32),
                cltv_abs=500,
                has_anchors=True,
            )
            # Direct success, timeout, and revocation all sign slot 0. The
            # DER-shaped preimage must remain data, even though it has a BTC suffix.
            for branch_data in (b'', bytes(32), preimage_der_shaped, revocation_pubkey):
                txin = self.make_final_p2wsh_input(htlc_script, [signature, branch_data])
                self.assert_final_p2wsh_accepts(txin)
                txin.witness = bitcoin.construct_witness([wrong_signature, branch_data, htlc_script])
                self.assert_final_p2wsh_rejects(txin)

            # Presigned success/timeout use the two signature slots after the
            # CHECKMULTISIG dummy; each slot must carry FORKID independently.
            presigned = [b'', signature, signature, preimage_der_shaped]
            self.assert_final_p2wsh_accepts(self.make_final_p2wsh_input(htlc_script, presigned))
            for slot in (1, 2):
                bad = list(presigned)
                bad[slot] = wrong_signature
                self.assert_final_p2wsh_rejects(self.make_final_p2wsh_input(htlc_script, bad))
            self.assert_final_p2wsh_rejects(self.make_final_p2wsh_input(
                htlc_script, [signature, b'\x01', signature, b'', b'']))

            # An unknown HTLC witness branch/shape must fail closed.
            self.assert_final_p2wsh_rejects(self.make_final_p2wsh_input(htlc_script, [signature, b'\x02']))

        # to_local delayed/revoked branches use selector empty/01, with sig at 0.
        to_local = lnutil.make_commitment_output_to_local_witness_script(
            revocation_pubkey, 144, local_htlc_pubkey)
        for selector in (b'', b'\x01'):
            txin = self.make_final_p2wsh_input(to_local, [signature, selector])
            self.assert_final_p2wsh_accepts(txin)
            txin.witness = bitcoin.construct_witness([wrong_signature, selector, to_local])
            self.assert_final_p2wsh_rejects(txin)
        self.assert_final_p2wsh_rejects(self.make_final_p2wsh_input(to_local, [signature, b'\x02']))

        # Zero-delay channels encode the CSV delay as canonical OP_0. Both
        # delayed and revoked branches remain recognizable in native and nested
        # P2WSH spends, and still enforce FORKID on their signature slot.
        zero_delay_to_local = lnutil.make_commitment_output_to_local_witness_script(
            revocation_pubkey, 0, local_htlc_pubkey)
        self.assertEqual(bitcoin.opcodes.OP_0, list(transaction.script_GetOp(zero_delay_to_local))[3][0])
        for nested in (False, True):
            for selector in (b'', b'\x01'):
                txin = self.make_final_p2wsh_input(zero_delay_to_local, [signature, selector], nested=nested)
                self.assert_final_p2wsh_accepts(txin)
                txin.witness = bitcoin.construct_witness([wrong_signature, selector, zero_delay_to_local])
                self.assert_final_p2wsh_rejects(txin)

        for witness_script in (
                lnutil.make_commitment_output_to_anchor_witness_script(remote_payment_pubkey),
                lnutil.make_commitment_output_to_remote_witness_script(remote_payment_pubkey)):
            txin = self.make_final_p2wsh_input(witness_script, [signature])
            self.assert_final_p2wsh_accepts(txin)
            txin.witness = bitcoin.construct_witness([wrong_signature, witness_script])
            self.assert_final_p2wsh_rejects(txin)
            self.assert_final_p2wsh_rejects(self.make_final_p2wsh_input(witness_script, [signature, b'']))

        # Even a correctly signed stack is rejected when its final script is not
        # the script committed to by the previous output.
        wrong_script = lnutil.make_commitment_output_to_anchor_witness_script(local_htlc_pubkey)
        txin = self.make_final_p2wsh_input(witness_script, [signature])
        txin.witness = bitcoin.construct_witness([signature, wrong_script])
        self.assert_final_p2wsh_rejects(txin)

    def test_final_p2wsh_requires_strict_der_and_preserves_generic_multisig(self):
        pubkey = ECPrivkey(bytes.fromhex('06' * 32)).get_public_key_bytes(compressed=True)
        multisig = bitcoin.construct_script([bitcoin.opcodes.OP_1, pubkey,
                                             bitcoin.opcodes.OP_1, bitcoin.opcodes.OP_CHECKMULTISIG])
        signature = bytes.fromhex('3006020101020101') + b'\x41'
        txin = self.make_final_p2wsh_input(multisig, [b'', signature])
        self.assert_final_p2wsh_accepts(txin)
        malformed_der = b'\x30\x07\x02\x01\x01\x02\x01\x01\x41'
        txin.witness = bitcoin.construct_witness([b'', malformed_der, multisig])
        self.assert_final_p2wsh_rejects(txin)

    def test_psbt_final_fields_are_validated_after_input_map_is_complete(self):
        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            pubkey = ECPrivkey(bytes.fromhex('01' * 31 + '02')).get_public_key_bytes(compressed=True)
            sig = bytes.fromhex('3006020101020101') + b'\x41'
            witness_script = bitcoin.construct_script([bitcoin.opcodes.OP_1, pubkey,
                                                       bitcoin.opcodes.OP_1, bitcoin.opcodes.OP_CHECKMULTISIG])
            cases = [
                # Native P2WPKH.
                (b'\x00\x14' + bitcoin.hash_160(pubkey), b'', [sig, pubkey]),
                # Nested P2WPKH.
                (b'\xa9\x14' + bitcoin.hash_160(b'\x00\x14' + bitcoin.hash_160(pubkey)) + b'\x87',
                 bitcoin.construct_script([b'\x00\x14' + bitcoin.hash_160(pubkey)]), [sig, pubkey]),
                # Native P2WSH multisig.
                (b'\x00\x20' + transaction.sha256(witness_script), b'', [b'', sig, witness_script]),
            ]
            for spk, final_script_sig, final_witness in cases:
                funding = self.make_funding_tx(spk)
                txin = PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex(funding.txid()), out_idx=0))
                # The order here is intentional: final scriptSig, prevtx, then
                # final witness. Intermediate fields must not trigger stack checks.
                txin.parse_psbt_section_kv(PSBTInputType.FINAL_SCRIPTSIG, b'', final_script_sig)
                txin.parse_psbt_section_kv(PSBTInputType.NON_WITNESS_UTXO, b'', funding.serialize_as_bytes())
                txin.parse_psbt_section_kv(PSBTInputType.FINAL_SCRIPTWITNESS, b'',
                                            bitcoin.construct_witness(final_witness))
                txin.validate_data(validate_final=True)

    def test_wallet_classifies_all_btg_sighash_modes(self):
        class FakeWallet:
            adb = SimpleNamespace(get_txin_address=lambda txin: txin.address)

            @staticmethod
            def is_mine(_address):
                return True

            @staticmethod
            def add_input_info(*_args, **_kwargs):
                pass

            @staticmethod
            def add_output_info(*_args, **_kwargs):
                pass

            @staticmethod
            def get_wallet_delta(_tx):
                return SimpleNamespace(fee=None)

        with patch.object(transaction, '_btg_forkid_enabled', return_value=True):
            expected = {
                0x41: TxSighashRiskLevel.SAFE,
                0x42: TxSighashRiskLevel.INSANE_SIGHASH,
                0x43: TxSighashRiskLevel.WEIRD_SIGHASH,
                0xc1: TxSighashRiskLevel.WEIRD_SIGHASH,
                0xc2: TxSighashRiskLevel.INSANE_SIGHASH,
                0xc3: TxSighashRiskLevel.WEIRD_SIGHASH,
                0x44: TxSighashRiskLevel.INSANE_SIGHASH,
            }
            for flag, risk in expected.items():
                tx, _, _ = self.make_legacy_tx(flag)
                result = Abstract_Wallet.check_sighash(FakeWallet(), tx)
                self.assertEqual(risk, result.risk_level, hex(flag))
