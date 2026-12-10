# -*- coding: utf-8 -*-
#
# Electrum - lightweight Bitcoin client
# Copyright (C) 2018 The Electrum developers
#
# Permission is hereby granted, free of charge, to any person
# obtaining a copy of this software and associated documentation files
# (the "Software"), to deal in the Software without restriction,
# including without limitation the rights to use, copy, modify, merge,
# publish, distribute, sublicense, and/or sell copies of the Software,
# and to permit persons to whom the Software is furnished to do so,
# subject to the following conditions:
#
# The above copyright notice and this permission notice shall be
# included in all copies or substantial portions of the Software.
#
# THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
# EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
# MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
# NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
# BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
# ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
# CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
# SOFTWARE.

import copy
import os
import json
from typing import Sequence, Tuple, Mapping, Type, List, Optional

from .lntransport import LNPeerAddr
from .util import inv_dict, all_subclasses, classproperty
from . import bitcoin


def read_json(filename, default=None):
    path = os.path.join(os.path.dirname(__file__), filename)
    try:
        with open(path, 'r') as f:
            r = json.loads(f.read())
    except Exception:
        if default is None:
            # Sometimes it's better to hard-fail: the file might be missing
            # due to a packaging issue, which might otherwise go unnoticed.
            raise
        r = default
    return r


def create_fallback_node_list(fallback_nodes_dict: dict[str, dict]) -> List[LNPeerAddr]:
    """Take a json dict of fallback nodes like: k:node_id, v:{k:'host', k:'port'} and return LNPeerAddr list"""
    fallback_nodes = []
    for node_id, address in fallback_nodes_dict.items():
        fallback_nodes.append(
            LNPeerAddr(host=address['host'], port=int(address['port']), pubkey=bytes.fromhex(node_id)))
    return fallback_nodes


GIT_REPO_URL = "https://github.com/BTCGPU/electrum"
GIT_REPO_ISSUES_URL = "https://github.com/BTCGPU/electrum/issues"
RELEASE_NOTES_URL = "https://github.com/BTCGPU/electrum/releases"
BIP39_WALLET_FORMATS = read_json('bip39_wallet_formats.json')


class AbstractNet:

    NET_NAME: str
    TESTNET: bool
    WIF_PREFIX: int
    ADDRTYPE_P2PKH: int
    ADDRTYPE_P2SH: int
    SEGWIT_HRP: str
    BOLT11_HRP: str
    GENESIS: str
    BLOCK_HEIGHT_FIRST_LIGHTNING_CHANNELS: int = 0
    BIP44_COIN_TYPE: int
    LN_REALM_BYTE: int
    DEFAULT_PORTS: Mapping[str, str]
    LN_DNS_SEEDS: Sequence[str]
    SIGHASH_FORKID = 79
    CHAIN_IDENTITY_ANCHOR: Optional[Tuple[int, str]] = None
    XPRV_HEADERS: Mapping[str, int]
    XPRV_HEADERS_INV: Mapping[int, str]
    XPUB_HEADERS: Mapping[str, int]
    XPUB_HEADERS_INV: Mapping[int, str]

    @classmethod
    def max_checkpoint(cls) -> int:
        return max(0, len(cls.CHECKPOINTS) * 2016 - 1)

    @classmethod
    def rev_genesis_bytes(cls) -> bytes:
        return bytes.fromhex(cls.GENESIS)[::-1]

    @classmethod
    def set_as_network(cls) -> None:
        global net
        net = cls

    _cached_default_servers = None
    @classproperty
    def DEFAULT_SERVERS(cls) -> Mapping[str, Mapping[str, str]]:
        if cls._cached_default_servers is None:
            default_file = {} if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            d = read_json(os.path.join('chains', cls.chains_data_name(), 'servers.json'), default_file)
            # sanity check
            for k, v in d.items():
                assert isinstance(v, dict), f'value for {k} not a dict in servers.json'
                assert all(isinstance(v2, str) for v2 in v.values()), f'non-str values for key {k} in servers.json'
            cls._cached_default_servers = d
        return copy.deepcopy(cls._cached_default_servers)

    _cached_fallback_lnnodes = None
    @classproperty
    def FALLBACK_LN_NODES(cls) -> Sequence[LNPeerAddr]:
        if cls._cached_fallback_lnnodes is None:
            default_file = {} if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            d = read_json(os.path.join('chains', cls.chains_data_name(), 'fallback_lnnodes.json'), default_file)
            cls._cached_fallback_lnnodes = create_fallback_node_list(d)
        return cls._cached_fallback_lnnodes

    _cached_checkpoints = None
    @classproperty
    def CHECKPOINTS(cls) -> Sequence[Tuple[str, int]]:
        if cls._cached_checkpoints is None:
            default_file = [] if cls.TESTNET else None  # for mainnet we hard-fail if the file is missing.
            cls._cached_checkpoints = read_json(os.path.join('chains', cls.chains_data_name(), 'checkpoints.json'), default_file)
        return cls._cached_checkpoints

    @classmethod
    def datadir_subdir(cls) -> Optional[str]:
        """The name of the folder in the filesystem.
        None means top-level, used by mainnet.
        """
        return cls.NET_NAME

    @classmethod
    def cli_flag(cls) -> str:
        """as used in e.g. `$ run_electrum --testnet4`"""
        return cls.NET_NAME

    @classmethod
    def config_key(cls) -> str:
        """as used for SimpleConfig.get()"""
        return cls.NET_NAME

    @classmethod
    def chains_data_name(cls) -> str:
        return cls.NET_NAME


class BTGMainnet(AbstractNet):

    NET_NAME = "btg_mainnet"
    TESTNET = False
    WIF_PREFIX = 0x80
    ADDRTYPE_P2PKH = 38
    ADDRTYPE_P2SH = 23
    SEGWIT_HRP = "btg"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f"
    # Post-fork checkpoint from the pinned BTG Core21.3 chainparams.cpp.
    # This probes asset identity only: it never skips history, PoW or DAA checks.
    CHAIN_IDENTITY_ANCHOR = (640650, '000000059ec8884fa4fbbdbe46c09cfb4ecba281dfa2351a05084e817c1200ae')
    DEFAULT_PORTS = {'t': '50001', 's': '50002'}
    BIP44_COIN_TYPE = 156
    LN_DNS_SEEDS = []
    LN_REALM_BYTE = 0
    BTG_HEIGHT = 491407
    EQUIHASH_FORK_HEIGHT = 536200
    EQUIHASH_PARAMS = (200, 9, b'ZcashPoW')
    EQUIHASH_PARAMS_FORK = (144, 5, b'BgoldPoW')
    POW_TARGET_SPACING = 600
    POW_TARGET_TIMESPAN_LEGACY = 1209600
    PREMINE_SIZE = 8000
    LWMA_HEIGHT = 536200
    DIGI_AVERAGING_WINDOW = 30
    DIGI_MAX_ADJUST_DOWN = 32
    DIGI_MAX_ADJUST_UP = 16
    LWMA_AVERAGING_WINDOW = 45
    LWMA_ADJUST_WEIGHT_LEGACY = 13772
    LWMA_ADJUST_WEIGHT = 13772
    LWMA_MIN_DENOMINATOR_LEGACY = 10
    LWMA_MIN_DENOMINATOR = 10
    LWMA_SOLVETIME_LIMITATION = True
    POW_LIMIT = 0x0007ffffffff0000000000000000000000000000000000000000000000000000
    POW_LIMIT_START = 0x0000000fffff0000000000000000000000000000000000000000000000000000
    POW_LIMIT_LEGACY = 0x00000000ffff0000000000000000000000000000000000000000000000000000
    MAX_FUTURE_BLOCK_TIME = 7200

    XPRV_HEADERS = {
        'standard':    0x0488ade4,  # xprv
        'p2wpkh-p2sh': 0x049d7878,  # yprv
        'p2wsh-p2sh':  0x0295b005,  # Yprv
        'p2wpkh':      0x04b2430c,  # zprv
        'p2wsh':       0x02aa7a99,  # Zprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x0488b21e,  # xpub
        'p2wpkh-p2sh': 0x049d7cb2,  # ypub
        'p2wsh-p2sh':  0x0295b43f,  # Ypub
        'p2wpkh':      0x04b24746,  # zpub
        'p2wsh':       0x02aa7ed3,  # Zpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)

    @classmethod
    def datadir_subdir(cls):
        return 'btg_mainnet'

    @classmethod
    def chains_data_name(cls):
        return 'btg'

    @classmethod
    def cli_flag(cls):
        return 'mainnet'

    @classmethod
    def config_key(cls):
        return 'mainnet'


class BTGTestnet(AbstractNet):

    NET_NAME = "btg_testnet"
    TESTNET = True
    WIF_PREFIX = 0xef
    ADDRTYPE_P2PKH = 111
    ADDRTYPE_P2SH = 196
    SEGWIT_HRP = "tbtg"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "00000000e0781ebe24b91eedc293adfea2f557b53ec379e78959de3853e6f9f6"
    DEFAULT_PORTS = {'t': '51001', 's': '51002'}
    BIP44_COIN_TYPE = 1
    BTG_HEIGHT = 1
    EQUIHASH_FORK_HEIGHT = 14300
    EQUIHASH_PARAMS = (200, 9, b'ZcashPoW')
    EQUIHASH_PARAMS_FORK = (144, 5, b'BgoldPoW')
    POW_TARGET_SPACING = 600
    POW_TARGET_TIMESPAN_LEGACY = 1209600
    PREMINE_SIZE = 50
    LWMA_HEIGHT = -1
    DIGI_AVERAGING_WINDOW = 30
    DIGI_MAX_ADJUST_DOWN = 32
    DIGI_MAX_ADJUST_UP = 16
    LWMA_AVERAGING_WINDOW = 45
    LWMA_ADJUST_WEIGHT_LEGACY = 13632
    LWMA_ADJUST_WEIGHT = 13772
    LWMA_MIN_DENOMINATOR_LEGACY = 3
    LWMA_MIN_DENOMINATOR = 10
    LWMA_SOLVETIME_LIMITATION = False
    POW_LIMIT = 0x0007ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    POW_LIMIT_START = POW_LIMIT
    POW_LIMIT_LEGACY = 0x00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    MAX_FUTURE_BLOCK_TIME = 4200
    LN_DNS_SEEDS = []
    LN_REALM_BYTE = 1

    @classmethod
    def chains_data_name(cls):
        return 'btg_testnet'

    @classmethod
    def cli_flag(cls):
        return 'testnet'

    @classmethod
    def config_key(cls):
        return 'testnet'

    XPRV_HEADERS = {
        'standard':    0x04358394,  # tprv
        'p2wpkh-p2sh': 0x044a4e28,  # uprv
        'p2wsh-p2sh':  0x024285b5,  # Uprv
        'p2wpkh':      0x045f18bc,  # vprv
        'p2wsh':       0x02575048,  # Vprv
    }
    XPRV_HEADERS_INV = inv_dict(XPRV_HEADERS)
    XPUB_HEADERS = {
        'standard':    0x043587cf,  # tpub
        'p2wpkh-p2sh': 0x044a5262,  # upub
        'p2wsh-p2sh':  0x024289ef,  # Upub
        'p2wpkh':      0x045f1cf6,  # vpub
        'p2wsh':       0x02575483,  # Vpub
    }
    XPUB_HEADERS_INV = inv_dict(XPUB_HEADERS)
    BIP44_COIN_TYPE = 1
    LN_REALM_BYTE = 1
    LN_DNS_SEEDS = [  # TODO investigate this again
        #'test.nodes.lightning.directory.',  # times out.
        #'lseed.bitcoinstats.com.',  # ignores REALM byte and returns mainnet peers...
    ]


class BTGRegtest(BTGTestnet):

    NET_NAME = "btg_regtest"
    SEGWIT_HRP = "btgrt"
    BOLT11_HRP = SEGWIT_HRP
    GENESIS = "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206"
    BTG_HEIGHT = 2000
    EQUIHASH_FORK_HEIGHT = 2001
    EQUIHASH_PARAMS = (48, 5, b'ZcashPoW')
    EQUIHASH_PARAMS_FORK = (96, 5, b'BgoldPoW')
    PREMINE_SIZE = 10
    LWMA_HEIGHT = -1
    POW_LIMIT = 0x7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    POW_LIMIT_START = POW_LIMIT
    POW_LIMIT_LEGACY = POW_LIMIT
    MAX_FUTURE_BLOCK_TIME = 4200
    LN_DNS_SEEDS = []
    LN_REALM_BYTE = 1

    @classmethod
    def chains_data_name(cls):
        return 'btg_regtest'

    @classmethod
    def cli_flag(cls):
        return 'regtest'

    @classmethod
    def config_key(cls):
        return 'regtest'


# Compatibility names used by upstream callers. These all identify BTG only.
BitcoinMainnet = BTGMainnet
BitcoinTestnet = BTGTestnet
BitcoinRegtest = BTGRegtest
BitcoinTestnet4 = BTGTestnet
BitcoinSimnet = BTGTestnet
BitcoinSignet = BTGTestnet
BitcoinMutinynet = BTGTestnet


NETS_LIST = (BTGMainnet, BTGTestnet, BTGRegtest)  # type: Sequence[Type[AbstractNet]]
NETS_LIST = tuple(sorted(NETS_LIST, key=lambda x: x.NET_NAME))

assert len(NETS_LIST) == len(set([chain.NET_NAME for chain in NETS_LIST])), "NET_NAME must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.datadir_subdir() for chain in NETS_LIST])), "datadir must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.cli_flag() for chain in NETS_LIST])), "cli_flag must be unique for each concrete AbstractNet"
assert len(NETS_LIST) == len(set([chain.config_key() for chain in NETS_LIST])), "config_key must be unique for each concrete AbstractNet"

# don't import net directly, import the module instead (so that net is singleton)
net = BitcoinMainnet  # type: Type[AbstractNet]
