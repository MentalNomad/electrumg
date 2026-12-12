# ElectrumG - Bitcoin Gold desktop wallet

ElectrumG is an on-chain BTG port of Electrum 4.8.4. It uses current upstream
wallet, Qt, CLI and PSBT code directly, with BTG header validation, difficulty,
chainwork and FORKID 79 replay protection. The Python package remains named
`electrum` to keep upstream integration small. The installed Unix launcher is
`electrumg`; `run_electrum` is the source entry point.

This checkout is under candidate qualification. A successful build does not
establish platform or public-network support. Unsigned builds are not official
Bitcoin Electrum releases. [Upstream Electrum](https://electrum.org/) is the
base project, not a BTG download or service destination.

## Wallet features

The software-wallet path supports standard Electrum seeds, BIP39/custom
paths, imported private keys or addresses, watch-only wallets and multisig;
legacy scripts and SegWit v0; offline PSBT exchange, RBF and CPFP. BTG mainnet,
Testnetv3 and isolated regtest have separate profiles and wallet identities.
Bitcoin signet/testnet4 and Taproot are not enabled.

Hardware devices, TrustedCoin/2FA, Lightning, swaps, watchtowers, plugins,
OpenAlias and mobile/QML are unqualified and gated. Existing settings and
wallet metadata are retained, with recovery guidance where necessary. Fiat
rates, automatic update checks and crash submission stay disabled until
qualified BTG services are configured. Bitcoin services are not substitutes.

This is an SPV wallet: it validates headers, work and transaction Merkle proofs;
it does not prove that a server disclosed every transaction or that an
unconfirmed transaction will be mined. Public BTG protocol-1.4 servers can
lack fee-estimate RPCs. New GUI profiles therefore start with an explicit
manual fee rate of 5 sat/vB. Review the fee before signing; existing saved
fee preferences are retained. Header startup revalidates saved history and
can take time with a full mainnet cache.

## Existing ElectrumG 3.2.1 wallets

Open the original wallet directly in this version. Conversion preserves
software keys, addresses, derivations, encryption and relevant metadata;
obsolete verification caches are checked again. Before conversion, the
storage pipeline creates an exact backup alongside the file named
`<wallet>.pre-electrumg-*.backup`. Keep that backup and the original password.
Do not open the converted file with the old client.

Old partial-transaction exports are rejected. Open or migrate the original
wallet, rebuild the unsigned transaction and export a modern PSBT. Verify
every output and the fee before cosigning. No intermediate Electrum version
is needed. Hardware/2FA wallets retain their data but need a separately
qualified recovery path. Historical 3.2.1 regtest SegWit used `tbtg`, while
pinned Core21 regtest uses `btgrt`; those address namespaces are not silently
reinterpreted.

## Run from source

Python 3.11 or later and native libsecp256k1 are required. The patched DNS
resolver requires Python 3.11; packaged desktop runtimes already exceed this
minimum, so this source-install requirement does not change desktop OS floors.
Use a virtual
environment in an ElectrumG checkout:

```sh
set -e
python3 -m venv .venv
. .venv/bin/activate
# Bootstrap pip from the official wheel before the first networked pip command.
curl --fail --location --output /tmp/pip-26.2.2-py3-none-any.whl https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-26.2.2-py3-none-any.whl
python -c "import hashlib, pathlib, sys; p = pathlib.Path('/tmp/pip-26.2.2-py3-none-any.whl'); sys.exit(hashlib.sha256(p.read_bytes()).hexdigest() != 'fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70')"
python -m pip install --disable-pip-version-check --no-index --no-deps --upgrade /tmp/pip-26.2.2-py3-none-any.whl
python -m pip install -e '.[gui,crypto,tests]'
python run_electrum --mainnet gui
python run_electrum --help
```

The `full` source extra includes the supported software-wallet GUI and crypto
dependencies. ElectrumG does not publish a `hardware` source extra: device
support remains unqualified, and the legacy SDK list in
`contrib/requirements/requirements-hw.txt` is not for normal installs. Hardware
wallet metadata and recovery behavior remain available without installing
those SDKs.

The pip bootstrap wheel is pinned by its SHA256 from the official Python
Packaging Authority release. On Windows, see the PowerShell equivalent in the
[Windows development instructions](contrib/build-wine/README_windows.md).

`electrum-ecc` normally compiles libsecp256k1. On Debian/Ubuntu its build needs
`automake`, `libtool` and a C compiler. Alternatively install a suitable
`libsecp256k1-dev` and set `ELECTRUM_ECC_DONT_COMPILE=1` while installing.
Qt also needs the platform's normal desktop OpenGL/EGL libraries.

Use `--testnet` or `--regtest` explicitly for those networks, and `-D <directory>`
for an isolated profile. Payment URIs use `bitcoingold:`, not `bitcoin:`.
On Windows, use `python run_electrum` or the frozen executable: a checkout made
without Git symlink support does not provide a working installed script.

## Tests and unsigned builds

Run the BTG regression files with ordinary pytest:

```sh
python -m pytest tests/test_btg*.py -v
```

The Core integration test is opt-in and skips without
`EG_BTG_REGTEST_RPC_URL`. It requires a dedicated loopback, zero-peer regtest
node, mines synthetic coins and broadcasts test transactions. Never point it
at a funded wallet or a public/production service. Tests use public synthetic
keys and authentic-format released-wallet fixtures with recorded provenance.
The general upstream suite still contains Bitcoin- and Lightning-specific
expectations; relevant BTG regression selection is maintained in CI.

Build instructions:

- [Windows native and Wine](contrib/build-wine/README.md)
- [Linux AppImage](contrib/build-linux/appimage/README.md)
- [macOS](contrib/osx/README.md)

Record the source commit, dependency versions, hashes and actual platform
checks for each candidate. Install/upgrade/uninstall qualification must retain
wallet/config data and use only the BTG URI association. Signing, notarization
and publication require separate release authority.

## Upstream and license

Electrum was created by Thomas Voegtlin and contributors. This port also
retains selected Bitcoin Gold behavior and unchanged branding assets from
released ElectrumG 3.2.1. Copyright and MIT license notices remain in their
source files and [LICENCE](LICENCE). Upstream project documentation and issue
channels describe Bitcoin Electrum; they do not certify this BTG port.
## Backup scope

This source-only snapshot initially came from BTG work commit 4c3face3b and upstream Electrum 4.8.4. It omits CI workflows, private integration notes and wallet fixture files containing signing material. Regenerate synthetic migration fixtures with contrib/make_btg_wallet_fixtures.py using an isolated copy of released ElectrumG 3.2.1; never substitute a real wallet. All feature qualification and hardware restrictions in this README still apply. No package or production deployment is included. Upstream notices and attribution are retained in [LICENCE](LICENCE), [AUTHORS](AUTHORS), and the source. This repository does not distribute an official release from either project.

## December 12 source refresh

Preserves CLI guidance, witness parsing and PSBT regression fixes from 99053a9. The coordinator passed 161 tests, with two skips. Binary rebuilds and physical-device qualification remain open. Synthetic migration signing fixtures remain excluded from this public source copy.
