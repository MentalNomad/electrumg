"""CLI transport regressions for offline transaction files."""
import unittest
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

from electrum import constants
from electrum.commands import available_commands, get_parser, known_commands
from electrum.transaction import (
    PartialTransaction, PartialTxInput, PartialTxOutput, TxOutpoint,
    convert_raw_tx_to_hex, tx_from_any,
)


class BTGCLITransactionTests(unittest.TestCase):
    def test_request_help_identifies_btg_and_unavailable_lightning(self):
        args = available_commands()['add_request'].arg_descriptions
        self.assertIn('BTG', args['amount'])
        self.assertIn('Unavailable', args['lightning'])

    def test_help_advertises_supported_onchain_commands(self):
        for network in (constants.BTGMainnet, constants.BTGTestnet, constants.BTGRegtest):
            with self.subTest(network=network.NET_NAME), patch.object(constants, 'net', network):
                advertised = available_commands()
                self.assertTrue({'payto', 'restore', 'signtransaction', 'broadcast'} <= advertised.keys())
                help_text = get_parser().format_help()
                for name in ('normal_swap', 'reverse_swap', 'get_watchtower_ctn',
                             'list_peers', 'lightning_history', 'convert_currency', 'decode_invoice'):
                    self.assertNotIn(name, advertised)
                    self.assertNotIn(name, help_text)
                    # Keep the callable backend to give recovery/error guidance
                    # to RPC and console callers using an older API.
                    self.assertIn(name, known_commands)

    def test_psbt_and_hex_with_stdin_line_breaks(self):
        tx = PartialTransaction.from_io(
            [PartialTxInput(prevout=TxOutpoint(txid=bytes.fromhex('11' * 32), out_idx=0))],
            [PartialTxOutput(scriptpubkey=b'\x51', value=12345)])
        psbt = tx.serialize()
        raw = tx.serialize_as_bytes(force_psbt=True).hex()
        for encoding in (psbt, raw):
            wrapped = ' \r\n' + '\n'.join(encoding[i:i + 40] for i in range(0, len(encoding), 40)) + '\r\n\n'
            with self.subTest(encoding=encoding[:6]):
                parsed = get_parser().parse_args(['signtransaction', wrapped])
                self.assertEqual(parsed.tx, raw)
                self.assertEqual(tx_from_any(parsed.tx).serialize_as_bytes(force_psbt=True).hex(), raw)

    def test_binary_whitespace_bytes_are_not_stripped(self):
        binary = b'\x0a\x00\x00\x00\x20\xff\x09'
        self.assertEqual(convert_raw_tx_to_hex(binary), binary.hex())

    def test_unsupported_qml_process_exits_without_leaving_loop_thread(self):
        launcher = Path(__file__).resolve().parents[1] / 'run_electrum'
        with tempfile.TemporaryDirectory() as directory:
            result = subprocess.run(
                [sys.executable, str(launcher), '--offline', '--regtest', '-D', directory,
                 'gui', '-g', 'qml'], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn('QML/mobile interface is not qualified for BTG', result.stderr)
