import copy
import unittest
from unittest.mock import patch

from electrum import constants
from electrum.bip39_recovery import wallet_formats_for_network


class TestBTGDiscoveryPaths(unittest.TestCase):
    def test_standard_paths_use_network_coin_type(self):
        original = copy.deepcopy(constants.BIP39_WALLET_FORMATS)
        for network, coin in ((constants.BTGMainnet, 156), (constants.BTGTestnet, 1),
                              (constants.BTGRegtest, 1)):
            with self.subTest(network=network.NET_NAME), patch.object(constants, 'net', network):
                formats = wallet_formats_for_network()
                self.assertEqual([f['derivation_path'] for f in formats[:3]],
                                 [f"m/{purpose}h/{coin}h/0h" for purpose in (44, 49, 84)])
                # Existing nonstandard m/0' templates remain intact.
                self.assertEqual([f['derivation_path'] for f in formats[3:6]], ["m/0'"] * 3)
        self.assertEqual(constants.BIP39_WALLET_FORMATS, original)

    def test_custom_discovery_paths_are_not_rewritten(self):
        templates = [{'derivation_path': "m/44'/156'/7'", 'script_type': 'p2pkh'},
                     {'derivation_path': "m/123'/0'/9'", 'script_type': 'p2pkh'}]
        with patch('electrum.bip39_recovery.BIP39_WALLET_FORMATS', templates):
            self.assertEqual(wallet_formats_for_network(), templates)
