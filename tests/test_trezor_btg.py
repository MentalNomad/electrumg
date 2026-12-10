"""BTG protocol selection for the Trezor transaction-signing adapter."""

from types import SimpleNamespace
from unittest import TestCase
from unittest.mock import Mock, patch

from electrum import constants
from electrum.plugins.trezor.trezor import TrezorPlugin
from electrum.util import UserFacingException


class TrezorBTGTests(TestCase):

    def setUp(self):
        self.previous_net = constants.net
        self.plugin = object.__new__(TrezorPlugin)

    def tearDown(self):
        constants.net = self.previous_net

    def test_firmware_coin_name_tracks_btg_network(self):
        constants.BTGMainnet.set_as_network()
        self.assertEqual(self.plugin.get_coin_name(), "Bgold")

        constants.BTGTestnet.set_as_network()
        self.assertEqual(self.plugin.get_coin_name(), "Bgold Testnet")

        constants.BTGRegtest.set_as_network()
        with self.assertRaisesRegex(UserFacingException, "regtest"):
            self.plugin.get_coin_name()

    def test_signing_uses_btg_coin_and_forkid_suffix(self):
        constants.BTGMainnet.set_as_network()
        returned_der_signature = bytes.fromhex("3006020101020101")
        fake_client = SimpleNamespace(
            client=SimpleNamespace(version=(2, 13, 0)),
            sign_tx=Mock(return_value=([returned_der_signature], None)),
        )
        tx = SimpleNamespace(locktime=0, version=2, update_signatures=Mock())

        with patch.object(self.plugin, "get_client", return_value=fake_client), \
                patch.object(self.plugin, "electrum_tx_to_txtype", return_value={}), \
                patch.object(self.plugin, "tx_inputs", return_value=["input"]), \
                patch.object(self.plugin, "tx_outputs", return_value=["output"]), \
                patch.object(self.plugin, "get_trezor_amount_unit", return_value="BTCG"):
            self.plugin.sign_transaction(SimpleNamespace(), tx, {})

        self.assertEqual(fake_client.sign_tx.call_args.args[0], "Bgold")
        tx.update_signatures.assert_called_once_with([returned_der_signature + b"\x41"])

