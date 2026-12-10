"""BTG product identity and optional-service policy regressions."""

from types import SimpleNamespace
from unittest.mock import AsyncMock, Mock, patch
from pathlib import Path

from electrum import bitcoin, constants
from electrum.bip21 import (
    BITCOIN_BIP21_URI_SCHEME, InvalidBitcoinURI, create_bip21_uri, parse_bip21_URI,
)
from electrum.util import base_units, base_units_list
from electrum.wallet import Abstract_Wallet
from electrum.exchange_rate import FxThread
from electrum.commands import (
    BTG_UNSUPPORTED_LIGHTNING_COMMANDS, Commands, available_commands, known_commands,
)
from electrum.btg_services import require_supported_gui
from electrum.contacts import Contacts
from electrum.hw_wallet.plugin import HW_PluginBase
from electrum.hw_wallet.qt import QtPluginBase
from electrum.keystore import Hardware_KeyStore, hardware_keystore, hw_keystores
from electrum.bip32 import BIP32Node
from electrum.wallet import Standard_Wallet
from electrum.wallet_db import WalletDB
from electrum.network import Network
from electrum.payment_identifier import PaymentIdentifier, PaymentIdentifierState
from electrum.plugins.trustedcoin.trustedcoin import TrustedCoinCosignerClient
from electrum.plugins.watchtower.watchtower import WatchTower, WatchtowerPlugin
from electrum.plugins.labels.labels import LabelsPlugin
from electrum.plugin import Plugins, DeviceMgr
from electrum.plugin import run_hook
from electrum.util import UserFacingException
from electrum.simple_config import SimpleConfig
from electrum.fee_policy import FeeMethod, FeePolicy
from electrum.invoices import Invoice, PR_UNPAID, Request

from . import ElectrumTestCase


class TestBTGProduct(ElectrumTestCase):
    def test_new_gui_profile_can_price_a_tx_without_eta_service(self):
        for network in (constants.BTGMainnet, constants.BTGTestnet, constants.BTGRegtest):
            with self.subTest(network=network.NET_NAME), patch.object(constants, 'net', network):
                options = {'electrum_path': self.electrum_path, network.config_key(): True}
                config = SimpleConfig(options)
                policy = FeePolicy(config.FEE_POLICY)
                self.assertEqual(policy.method, FeeMethod.FEERATE)
                self.assertEqual(policy.estimate_fee(225), 1125)
                config.FEE_POLICY = 'feerate:1234'
                reopened = SimpleConfig(options)
                self.assertEqual(reopened.FEE_POLICY, 'feerate:1234')

    def test_btg_message_domain_and_units(self):
        self.assertEqual(bitcoin.usermessage_magic(b"ElectrumG"),
                         b"\x1dBitcoin Gold Signed Message:\n\x09ElectrumG")
        self.assertEqual(base_units, {'BTG': 8, 'mBTG': 5, 'uBTG': 2, 'sat': 0})
        self.assertEqual(base_units_list, ['BTG', 'mBTG', 'uBTG', 'sat'])

    def test_exported_invoice_amount_and_lightning_uri_use_btg_identity(self):
        common = dict(amount_msat=123_000_000, message="synthetic request",
                      time=1_700_000_000, exp=3600, outputs=None, height=0)
        request = Request(**common, payment_hash=None)
        invoice = Invoice(**common, lightning_invoice=None)
        for item in (request, invoice):
            with self.subTest(item=type(item).__name__):
                exported = item.as_dict(PR_UNPAID)
                self.assertEqual("0.00123", exported["amount_BTG"])
                self.assertNotIn("amount_BTC", exported)
        lightning_request = Request(**common, payment_hash=bytes.fromhex("11" * 32))
        self.assertEqual("bitcoingold:?lightning=lnbtg1synthetic",
                         lightning_request.get_bip21_URI(lightning_invoice="lnbtg1synthetic"))

    def test_payment_uri_uses_btg_scheme_and_rejects_bitcoin_address(self):
        address = 'btg1qdy94n2q5qcp0kg7v9yzwe6wvfkhnvyzj0h4rlf'
        self.assertEqual(BITCOIN_BIP21_URI_SCHEME, 'bitcoingold')
        uri = create_bip21_uri(address, 123456789, 'test')
        self.assertTrue(uri.startswith('bitcoingold:'))
        parsed = parse_bip21_URI(uri)
        self.assertEqual(parsed['address'], address)
        self.assertEqual(parsed['amount'], 123456789)
        self.assertEqual(parsed['message'], 'test')
        with self.assertRaisesRegex(InvalidBitcoinURI, 'Invalid Bitcoin Gold address'):
            parse_bip21_URI('bitcoingold:1RustyRX2oai4EYYDpQGWvEL62BBGqN9T')
        with self.assertRaisesRegex(InvalidBitcoinURI, 'Not a Bitcoin Gold URI'):
            parse_bip21_URI(f'bitcoin:{address}')
        with self.assertRaisesRegex(InvalidBitcoinURI, 'Not a Bitcoin Gold address'):
            parse_bip21_URI('not-an-address')
        with self.assertRaisesRegex(InvalidBitcoinURI, "21000001.* BTG"):
            parse_bip21_URI(f'bitcoingold:{address}?amount=21000001')

    def test_donate_to_server_uses_btg_uri_scheme(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            address = 'btg1qdy94n2q5qcp0kg7v9yzwe6wvfkhnvyzj0h4rlf'
            window = SimpleNamespace(
                network=SimpleNamespace(
                    get_donation_address=lambda: address,
                    get_parameters=lambda: SimpleNamespace(server=SimpleNamespace(host='node.example')),
                ),
                show_send_tab=Mock(),
                handle_payment_identifier=Mock(),
                show_error=Mock(),
            )
            from electrum.gui.qt.main_window import ElectrumWindow
            ElectrumWindow.donate_to_server(window)
            uri = window.handle_payment_identifier.call_args.args[0]
            self.assertTrue(uri.startswith('bitcoingold:'))
            parsed = parse_bip21_URI(uri)
            self.assertEqual(parsed['address'], address)
            self.assertEqual(parsed['message'], 'donation for node.example')
            window.show_error.assert_not_called()
        finally:
            constants.net = previous_net

    def test_fiat_preferences_are_retained_but_rates_and_fetches_are_disabled(self):
        config = SimpleNamespace(FX_USE_EXCHANGE_RATE=True)
        fx = FxThread.__new__(FxThread)
        fx.config = config
        self.assertFalse(fx.is_enabled())
        self.assertTrue(fx.exchange_rate().is_nan())
        self.assertTrue(fx.history_rate(None).is_nan())
        fx.set_enabled(False)
        self.assertTrue(config.FX_USE_EXCHANGE_RATE)
        with self.assertRaisesRegex(Exception, 'no BTG price source is configured'):
            fx.set_enabled(True)

    async def test_unflagged_lightning_cli_commands_are_hidden_and_gated_on_all_btg_networks(self):
        previous_net = constants.net
        try:
            class AccessTrap:
                def __getattr__(self, name):
                    raise AssertionError(f'unqualified Lightning path touched {name}')

            for network in (constants.BTGMainnet, constants.BTGTestnet, constants.BTGRegtest):
                with self.subTest(network=network.NET_NAME), patch.object(constants, 'net', network):
                    runner = SimpleNamespace(daemon=None, network=AccessTrap())
                    self.assertTrue(BTG_UNSUPPORTED_LIGHTNING_COMMANDS <= set(known_commands))
                    self.assertTrue(BTG_UNSUPPORTED_LIGHTNING_COMMANDS.isdisjoint(available_commands()))
                    for name in ('clear_ln_blacklist', 'reset_liquidity_hints', 'lightning_history', 'decode_invoice'):
                        with self.subTest(command=name), self.assertRaisesRegex(
                            UserFacingException, 'Lightning, swaps, and watchtowers'
                        ):
                            await getattr(Commands, name)(runner)

                    with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
                        await Commands.add_request(
                            runner, amount='1', lightning=True, wallet=AccessTrap())
                    # The shared wallet command remains available for on-chain requests.
                    self.assertIn('add_request', available_commands())
                    with self.assertRaisesRegex(UserFacingException, 'Lightning, swaps, and watchtowers'):
                        await Commands.list_peers(runner, wallet=SimpleNamespace(has_lightning=lambda: True))
        finally:
            constants.net = previous_net

    async def test_currency_conversion_cli_is_rejected_before_fx_lookup(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            runner = SimpleNamespace(daemon=None)
            with self.assertRaisesRegex(Exception, 'no BTG price source is configured'):
                await Commands.convert_currency(runner, from_ccy='BTC', to_ccy='USD')
        finally:
            constants.net = previous_net

    def test_lightning_creation_is_disabled_at_wallet_backend(self):
        wallet = SimpleNamespace()
        self.assertFalse(Abstract_Wallet.can_have_lightning(wallet))
        with self.assertRaisesRegex(Exception, 'not available in this ElectrumG build'):
            Abstract_Wallet.init_lightning(wallet, password=None)

    def test_legacy_channel_metadata_is_preserved_and_recovery_is_explained(self):
        stored = {'channels': {'channel-id': {}}, 'imported_channel_backups': {}}
        wallet = SimpleNamespace(
            lnworker=None,
            db=SimpleNamespace(get=lambda key, default=None: stored.get(key, default)),
        )
        warnings = Abstract_Wallet.get_startup_warnings(wallet)
        self.assertEqual(len(warnings), 1)
        self.assertIn('preserves this data', warnings[0].message)
        self.assertIn('BTG-compatible recovery client', warnings[0].message)

    def test_saved_gossip_preference_does_not_start_gossip(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            config = SimpleNamespace(LIGHTNING_USE_GOSSIP=True)
            network = SimpleNamespace(config=config, lngossip=None, logger=Mock())
            self.assertFalse(Network.start_gossip(network))
            network.logger.warning.assert_called_once()
            self.assertTrue(config.LIGHTNING_USE_GOSSIP)
            self.assertIsNone(network.lngossip)
        finally:
            constants.net = previous_net

    def test_watchtower_backend_rejects_before_initializing_network_or_db(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            with self.assertRaisesRegex(UserFacingException, 'Watchtower service.*not been qualified'):
                WatchTower.__init__(object(), SimpleNamespace())
        finally:
            constants.net = previous_net

    def test_enabled_watchtower_plugin_does_not_start_or_open_a_server(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            parent = SimpleNamespace(close_plugin=Mock())
            config = SimpleNamespace(WATCHTOWER_SERVER_PORT=12345)
            with patch('electrum.plugins.watchtower.watchtower.Network.get_instance') as get_network:
                with self.assertRaisesRegex(UserFacingException, 'Optional plugin execution'):
                    WatchtowerPlugin(parent, config, 'watchtower')
                get_network.assert_not_called()
        finally:
            constants.net = previous_net

    def test_saved_enabled_plugins_are_not_executed_or_rewritten(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            enabled = {'plugins.labels.enabled': True, 'plugins.nwc.enabled': True}
            config = SimpleNamespace(get=lambda key: enabled.get(key), enable_plugin=Mock())
            manager = object.__new__(Plugins)
            manager.internal_plugin_metadata = {'labels': {}, 'nwc': {}}
            manager.external_plugin_metadata = {}
            manager.config = config
            manager.plugins = {}
            manager.cmd_only = False
            manager.load_plugins()
            self.assertEqual(enabled, {'plugins.labels.enabled': True, 'plugins.nwc.enabled': True})
            with patch.object(manager, 'is_authorized', side_effect=AssertionError('plugin authorization checked')):
                with self.assertRaisesRegex(UserFacingException, 'Optional plugin execution'):
                    manager.get_plugin('labels')
                with self.assertRaisesRegex(UserFacingException, 'Optional plugin execution'):
                    manager.load_plugin('labels')
                with self.assertRaisesRegex(UserFacingException, 'Optional plugin execution'):
                    manager.enable('labels')
            config.enable_plugin.assert_not_called()
            hook = Mock()
            with patch('electrum.plugin.hooks', {'test_optional_hook': [(SimpleNamespace(is_enabled=lambda: True), hook)]}):
                self.assertIsNone(run_hook('test_optional_hook'))
            hook.assert_not_called()
            with self.assertRaisesRegex(UserFacingException, 'Optional plugin execution'):
                LabelsPlugin(object(), config, 'labels')
        finally:
            constants.net = previous_net

    def test_new_software_wallet_wizard_skips_trustedcoin_and_rejects_2fa(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            from electrum.wizard import NewWalletWizard
            plugins = SimpleNamespace(load_plugin_by_name=Mock(
                side_effect=AssertionError('TrustedCoin plugin was loaded')))
            wizard = NewWalletWizard(SimpleNamespace(), plugins)
            self.assertEqual(wizard.on_wallet_type({'wallet_type': 'standard'}), 'keystore_type')
            plugins.load_plugin_by_name.assert_not_called()
            with self.assertRaisesRegex(UserFacingException, 'TrustedCoin two-factor wallets'):
                wizard.on_wallet_type({'wallet_type': '2fa'})
            with self.assertRaisesRegex(UserFacingException, 'TrustedCoin two-factor wallet creation'):
                wizard.create_storage('unused', {'wallet_type': '2fa'})
        finally:
            constants.net = previous_net

    def test_hardware_keystore_metadata_loads_without_vendor_plugin(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        previous_constructor = hw_keystores.get('trezor')
        try:
            manager = SimpleNamespace(_hw_wallets={}, logger=Mock(), get_plugin=Mock(
                side_effect=AssertionError('vendor plugin was loaded')))
            Plugins.register_keystore(manager, 'trezor', ('hardware', 'trezor', 'Trezor wallet'))
            stored = {
                'type': 'hardware',
                'hw_type': 'trezor',
                'xpub': None,
                'derivation': 'm/84h/156h/0h',
                'root_fingerprint': 'a1b2c3d4',
                'label': 'saved label',
                'soft_device_id': 'saved id',
            }
            parsed = hardware_keystore(stored)
            self.assertEqual(parsed.dump(), stored)
            with self.assertRaisesRegex(UserFacingException, 'Hardware device access'):
                parsed.get_client()
            manager.get_plugin.assert_not_called()
        finally:
            if previous_constructor is None:
                hw_keystores.pop('trezor', None)
            else:
                hw_keystores['trezor'] = previous_constructor
            constants.net = previous_net

    def test_hardware_keystore_rewrite_preserves_vendor_metadata(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        previous_constructors = {name: hw_keystores.get(name) for name in ('ledger', 'coldcard')}
        try:
            manager = SimpleNamespace(_hw_wallets={}, logger=Mock(), get_plugin=Mock(
                side_effect=AssertionError('vendor plugin was loaded')))
            Plugins.register_keystore(manager, 'ledger', ('hardware', 'ledger', 'Ledger wallet'))
            node = BIP32Node.from_rootseed(b'BTG hardware metadata retention test', xtype='standard')
            fingerprint = node.calc_fingerprint_of_this_node().hex()
            common_xpub = node.to_xpub()
            settings = {'plugins.ledger.enabled': True, 'plugins.coldcard.enabled': True}
            manager.config = SimpleNamespace(get=lambda key, default=None: settings.get(key, default))
            vendor_records = (
                {
                    'hw_type': 'ledger',
                    'cfg': {'account_id': 7, 'vendor_options': {'nested': ['keep', 'this']}},
                    'unknown_vendor_field': {'credential_hint': 'retained'},
                },
                {
                    'hw_type': 'coldcard',
                    'ckcc_xpub': common_xpub,
                    'vendor_options': {'nested': {'array': [1, 2, 3]}},
                },
            )
            for vendor_data in vendor_records:
                hw_type = vendor_data['hw_type']
                if hw_type == 'coldcard':
                    Plugins.register_keystore(manager, 'coldcard', ('hardware', 'coldcard', 'Coldcard wallet'))
                original = {
                    'type': 'hardware', 'hw_type': hw_type, 'xpub': common_xpub,
                    'derivation': None, 'root_fingerprint': None,
                    'label': 'original label', 'soft_device_id': 'original id',
                    'encrypted_vendor_blob': 'v1:encrypted-placeholder',
                    **{k: v for k, v in vendor_data.items() if k != 'hw_type'},
                }
                db = WalletDB('', storage=None, upgrade=False)
                db.put('keystore', original)
                restored = hardware_keystore(db.get('keystore'))
                original_pubkey = restored.derive_pubkey(0, 0)
                original_address = bitcoin.pubkey_to_address('p2pkh', original_pubkey.hex())
                restored.add_key_origin(derivation_prefix='m', root_fingerprint=fingerprint)
                restored.set_label('updated label')
                restored.soft_device_id = 'updated id'
                wallet = SimpleNamespace(db=db, keystore=restored)
                Standard_Wallet.save_keystore(wallet)

                persisted = db.get('keystore')
                self.assertEqual(persisted['label'], 'updated label')
                self.assertEqual(persisted['soft_device_id'], 'updated id')
                self.assertEqual(persisted['derivation'], 'm')
                self.assertEqual(persisted['root_fingerprint'], fingerprint)
                self.assertEqual(persisted['encrypted_vendor_blob'], original['encrypted_vendor_blob'])
                for key, value in vendor_data.items():
                    if key != 'hw_type':
                        self.assertEqual(persisted[key], value)
                reopened_db = WalletDB(db.dump(), storage=None, upgrade=False)
                reopened = hardware_keystore(reopened_db.get('keystore'))
                reopened_pubkey = reopened.derive_pubkey(0, 0)
                self.assertEqual(reopened_pubkey, original_pubkey)
                self.assertEqual(bitcoin.pubkey_to_address('p2pkh', reopened_pubkey.hex()), original_address)
                self.assertEqual(reopened.get_fp_and_derivation_to_be_used_in_partial_tx(
                    [0, 0], only_der_suffix=False), (bytes.fromhex(fingerprint), [0, 0]))
                with self.assertRaisesRegex(UserFacingException, 'Hardware device access'):
                    reopened.get_client()
                self.assertEqual(settings, {
                    'plugins.ledger.enabled': True, 'plugins.coldcard.enabled': True,
                })
            manager.get_plugin.assert_not_called()
        finally:
            for name, constructor in previous_constructors.items():
                if constructor is None:
                    hw_keystores.pop(name, None)
                else:
                    hw_keystores[name] = constructor
            constants.net = previous_net

    def test_hardware_wallet_metadata_has_recovery_notice_in_qt(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            class TestHardwareKeyStore(Hardware_KeyStore):
                def sign_message(self, *args, **kwargs):
                    pass

                def decrypt_message(self, *args, **kwargs):
                    pass

                def sign_transaction(self, *args, **kwargs):
                    pass

            hardware_keystore_object = object.__new__(TestHardwareKeyStore)
            window = SimpleNamespace(
                wallet=SimpleNamespace(
                    get_startup_warnings=lambda: [],
                    get_keystores=lambda: [hardware_keystore_object],
                ),
                show_warning=Mock(),
            )
            from electrum.gui.qt.main_window import ElectrumWindow
            ElectrumWindow.show_startup_warnings(window)
            window.show_warning.assert_called_once()
            self.assertIn('preserves it', window.show_warning.call_args.args[0])
            self.assertIn('BTG-qualified', window.show_warning.call_args.args[0])
        finally:
            constants.net = previous_net

    def test_labels_start_and_http_boundaries_reject_before_network_access(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            plugin = object.__new__(LabelsPlugin)
            plugin.target_host = 'labels.electrum.org'
            plugin.wallets = {}
            wallet = SimpleNamespace(network=SimpleNamespace(asyncio_loop=object()))
            with patch('electrum.plugins.labels.labels.Network.get_instance') as get_network, \
                    patch('electrum.plugins.labels.labels.make_aiohttp_session') as session:
                with self.assertRaisesRegex(UserFacingException, 'Labels synchronization'):
                    plugin.start_wallet(wallet)
                with self.assertRaisesRegex(UserFacingException, 'Labels synchronization'):
                    import asyncio
                    asyncio.run(plugin.do_get())
                with self.assertRaisesRegex(UserFacingException, 'Labels synchronization'):
                    import asyncio
                    asyncio.run(plugin.do_post())
                get_network.assert_not_called()
                session.assert_not_called()
                self.assertEqual(plugin.wallets, {})
        finally:
            constants.net = previous_net

    def test_device_manager_rejects_scanning_and_pairing_before_device_io(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            manager = DeviceMgr(SimpleNamespace())
            with patch.object(manager, '_scan_devices_with_hid',
                              side_effect=AssertionError('HID scan attempted')) as scan:
                with self.assertRaisesRegex(UserFacingException, 'Hardware device access'):
                    manager.scan_devices()
                with self.assertRaisesRegex(UserFacingException, 'Hardware device access'):
                    manager.trigger_pairings([object()])
                with self.assertRaisesRegex(UserFacingException, 'Hardware device access'):
                    manager.client_for_keystore(None, None, None, True)
                scan.assert_not_called()
            from electrum.wizard import KeystoreWizard
            with self.assertRaisesRegex(UserFacingException, 'Hardware wallet setup'):
                KeystoreWizard.on_hardware_device(SimpleNamespace(), {})
        finally:
            constants.net = previous_net

    def test_hardware_wallet_paths_reject_before_device_manager_use(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            plugin = SimpleNamespace(device_manager=Mock(side_effect=AssertionError('device access attempted')))
            with self.assertRaisesRegex(UserFacingException, 'Hardware-wallet access.*not been qualified'):
                HW_PluginBase.get_client(plugin, SimpleNamespace(handler=None))
            with self.assertRaisesRegex(UserFacingException, 'Hardware address display.*not been qualified'):
                HW_PluginBase.show_address_helper(plugin, None, None)
            plugin.device_manager.assert_not_called()
        finally:
            constants.net = previous_net

    def test_qt_hardware_wallet_hook_preserves_keystore_without_pairing(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            class HardwareKeystore:
                pass

            keystore = HardwareKeystore()
            wallet = SimpleNamespace(get_keystores=lambda: [keystore])
            window = SimpleNamespace(show_warning=Mock())
            plugin = SimpleNamespace(keystore_class=HardwareKeystore)
            QtPluginBase.load_wallet(plugin, wallet, window)
            window.show_warning.assert_called_once()
            self.assertIs(wallet.get_keystores()[0], keystore)
            self.assertFalse(hasattr(keystore, 'thread'))
        finally:
            constants.net = previous_net

    def test_trustedcoin_client_rejects_before_network_lookup(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            client = TrustedCoinCosignerClient()
            with patch('electrum.plugins.trustedcoin.trustedcoin.Network.get_instance') as get_network:
                with self.assertRaisesRegex(UserFacingException, 'TrustedCoin two-factor service'):
                    client.send_request('get', 'tos')
                get_network.assert_not_called()
        finally:
            constants.net = previous_net

    def test_lnurl_resolver_returns_clear_error_without_scheduling_http(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            encoded_lnurl = 'LNURL1DP68GURN8GHJ7MRWVF5HGUEWD3HXZERYWFJHXUEWVDHK6TMVDE6HYMRS9ANRV46DXETQPJQCS4'
            pi = PaymentIdentifier(None, encoded_lnurl)
            self.assertEqual(pi.state, PaymentIdentifierState.NEED_RESOLVE)
            finished = Mock()
            with patch('electrum.payment_identifier.try_resolve_lnurlpay', new=AsyncMock()) as pay_resolve, \
                    patch('electrum.payment_identifier.request_lnurl', new=AsyncMock()) as resolve:
                pi.resolve(on_finished=finished)
                pay_resolve.assert_not_awaited()
                resolve.assert_not_awaited()
            self.assertEqual(pi.state, PaymentIdentifierState.ERROR)
            self.assertIn('No network request was sent', pi.error)
            finished.assert_called_once_with(pi)
        finally:
            constants.net = previous_net

    async def test_openalias_backend_rejects_without_dns_query_but_keeps_contacts(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            dns_query = AsyncMock()
            with patch('electrum.contacts.dnssec.query', new=dns_query):
                with self.assertRaisesRegex(UserFacingException, 'OpenAlias resolution'):
                    await Contacts._resolve_openalias('alias.example')
            dns_query.assert_not_awaited()

            contacts_with_saved_alias = Contacts(SimpleNamespace(get=lambda key, default=None: {}))
            with patch('electrum.contacts.get_asyncio_loop') as get_loop:
                contacts_with_saved_alias.fetch_openalias(SimpleNamespace(OPENALIAS_ID='alias.example'))
                get_loop.assert_not_called()

            address = 'btg1qdy94n2q5qcp0kg7v9yzwe6wvfkhnvyzj0h4rlf'
            contacts = Contacts(SimpleNamespace(get=lambda key, default=None: {address: ('address', 'saved')}))
            self.assertEqual((await contacts.resolve('saved'))['address'], address)
            self.assertTrue(PaymentIdentifier(None, address).is_available())
        finally:
            constants.net = previous_net

    def test_qml_mobile_is_rejected_but_desktop_interfaces_remain_supported(self):
        previous_net = constants.net
        constants.BTGMainnet.set_as_network()
        try:
            with self.assertRaisesRegex(UserFacingException, 'QML/mobile interface is not qualified'):
                require_supported_gui('qml')
            from electrum.daemon import Daemon
            with self.assertRaisesRegex(UserFacingException, 'QML/mobile interface is not qualified'):
                Daemon.run_gui(SimpleNamespace(config=SimpleNamespace(GUI_NAME='qml')))
            for gui_name in ('qt', 'text', 'stdio'):
                require_supported_gui(gui_name)
            from electrum.gui.qt.main_window import ElectrumWindow
            self.assertTrue(ElectrumWindow.get_app_name_and_version_str().startswith('ElectrumG '))
            with patch('electrum.gui.qt.main_window.QMessageBox.about') as about:
                ElectrumWindow.show_about(SimpleNamespace())
                about_text = about.call_args.args[2]
                self.assertIn('Bitcoin Gold wallet', about_text)
                self.assertIn('ElectrumX servers', about_text)
                self.assertNotIn('Bitcoin system', about_text)
        finally:
            constants.net = previous_net

    def test_installer_and_first_run_identity_do_not_claim_unsupported_services_or_publisher(self):
        repo_root = Path(__file__).resolve().parents[1]
        installer = (repo_root / 'contrib' / 'build-wine' / 'electrum.nsi').read_text(encoding='utf8')
        self.assertIn('PRODUCT_NAME "ElectrumG"', installer)
        self.assertIn('ElectrumG contributors', installer)
        for scheme in ('lightning', 'lnurlp', 'lnurlw'):
            self.assertNotIn(f'Software\\Classes\\{scheme}', installer)
        messages = (repo_root / 'electrum' / 'gui' / 'messages.py').read_text(encoding='utf8')
        self.assertIn('ElectrumG project under the MIT licence', messages)
        self.assertIn('Bitcoin Gold blockchain', messages)
        self.assertIn('TERMS_OF_USE_LATEST_VERSION : int = 2', messages)
        self.assertNotIn('interaction between our software and the Bitcoin blockchain', messages)
        self.assertNotIn('distributed under the MIT licence by Electrum Technologies GmbH', messages)
