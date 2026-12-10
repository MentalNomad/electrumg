# Running ElectrumG from source on macOS

Use the upgraded ElectrumG source checkout and record its exact Git commit.
The adapted unsigned builder creates `ElectrumG.app` with bundle identifier
`org.electrumg.ElectrumG` and only the `bitcoingold:` URI scheme. Build and
installation qualification require a real macOS runner; edits to these files
or a Linux/Windows build do not qualify macOS. The upstream builder currently
targets x86_64/macOS 11 and its pinned Python 3.14.10. That official installer
targets macOS 10.15 and later and bundles OpenSSL 3.5.9 for Python TLS. Apple
Silicon native builds and operation through Rosetta require separate
verification. The current macOS Qt/PyQt pins remain unqualified for a security
candidate; update and test them on a supported Mac before using this builder
for candidate qualification.

## Prerequisites

- [brew](https://brew.sh/)
- python3
- git

## Main steps

### 1. Enter the upgraded source checkout:
```
$ cd /path/to/electrumg
$ git rev-parse HEAD
$ git submodule update --init
```

### 2. Prepare for compiling libsecp256k1

To be able to build the `electrum-ecc` package from source
(which is pulled in when installing Electrum in the next step),
you need:
```
$ brew install autoconf automake libtool coreutils
```

### 3. Install Electrum

Run install (this should install the dependencies):
```
$ python3 -m pip install --user -e ".[gui,crypto]"
```

### 4. Run electrum:
```
$ ./run_electrum
```
