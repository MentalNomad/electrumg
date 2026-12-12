# Running ElectrumG from source on Windows

## Prerequisites

- [Python 3.11 or later](https://www.python.org/)
- [git](https://gitforwindows.org/)

## Main steps

### 1. Use the ElectrumG checkout in PowerShell

Open PowerShell in the root of the existing ElectrumG checkout (the directory
containing `run_electrum`) and initialize its pinned submodules:

```
> git submodule update --init
```

Run install (this should install most dependencies). First bootstrap pip from
the official Python Packaging Authority wheel, pinned by SHA256, then install
the project dependencies:
```
> $ErrorActionPreference = 'Stop'
> $wheel = Join-Path $env:TEMP 'pip-26.2.2-py3-none-any.whl'
> Invoke-WebRequest -Uri 'https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-26.2.2-py3-none-any.whl' -OutFile $wheel
> if ((Get-FileHash -LiteralPath $wheel -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70') { throw 'Pinned pip wheel SHA256 mismatch' }
> python3 -m pip install --disable-pip-version-check --no-index --no-deps --upgrade $wheel
> if ($LASTEXITCODE -ne 0) { throw 'Could not install pinned pip 26.2.2' }
> Remove-Item -LiteralPath $wheel
> python3 -m pip install --user -e ".[gui,crypto,tests]" pytest
```

### 2. Install `libsecp256k1`

[comment]: # (technically the dll should be put into site-packages/electrum_ecc/,
but putting it into electrum/ also works because of the `os.add_dll_directory` call in
electrum/__init__.py)

[libsecp256k1](https://github.com/bitcoin-core/secp256k1) is a required dependency.
This is a C library, which you need to compile yourself.
Electrum needs a dll, named `libsecp256k1-0.dll` (or newer `libsecp256k1-*.dll`),
placed into the inner `electrum/` folder.

For Unix-like systems, the (`contrib/make_libsecp256k1.sh`) script does this for you,
however it does not work on Windows.
If you have access to a Linux machine (e.g. VM) or perhaps even using
WSL (Windows Subsystem for Linux), you can cross-compile from there to Windows,
and build this dll:
```
$ GCC_TRIPLET_HOST="x86_64-w64-mingw32" ./contrib/make_libsecp256k1.sh
```

Alternatively, MSYS2 and MinGW-w64 can be used directly on Windows, as follows.

- download and install [MSYS2](https://www.msys2.org/)
- run MSYS2
- inside the MSYS2 shell:
  ```
  $ pacman -Syu
  $ pacman -S --needed git base-devel mingw-w64-x86_64-toolchain mingw-w64-x86_64-autotools
  $ export PATH="$PATH:/mingw64/bin"
  ```
  `cd` into the git clone, e.g. `C:\wspace\electrum` (auto-mounted at `/c/wspace/electrum`)
  ```
  $ cd /c/wspace/electrum
  $ GCC_TRIPLET_HOST="x86_64-w64-mingw32" ./contrib/make_libsecp256k1.sh
  ```

(note: this is a bit cumbersome, see [issue #5976](https://github.com/spesmilo/electrum/issues/5976)
for discussion)

### 3. Check the offline ElectrumG CLI

```
> $profileDir = Join-Path $env:TEMP ([guid]::NewGuid().ToString())
> python3 ./run_electrum -D $profileDir --regtest --offline version
> python3 ./run_electrum -D $profileDir --regtest --offline --help
```

### Build and verify the native Windows QR decoder

ElectrumG 4.8.4 uses the pinned zxing-cpp 3.1.1 C API. Native Windows builds
require `electrum/ZXing.dll`; the build checks that this exact DLL loads, runs
an offscreen BTG URI QR decode, and verifies PyInstaller copied the same DLL
into its output. Ubuntu 22.04's MinGW GCC 10 fails the C++20 coroutine check.
Build with the minimal digest-pinned Trixie image from the checkout:

```sh
# On Windows checkouts that use CRLF, normalize the shell scripts first:
sed -i 's/\r$//' contrib/build-wine/build-native-zxing.sh contrib/make_zxing.sh contrib/build_tools_util.sh
docker build --network=host --platform=linux/amd64 \
  -f contrib/build-wine/Dockerfile.zxing-cross \
  -t electrumg-zxing-cross:trixie .
docker run --rm --network=host -v "$PWD:/workspace" -w /workspace \
  electrumg-zxing-cross:trixie bash contrib/build-wine/build-native-zxing.sh
```

The helper checks the MinGW compiler's C++20 coroutine support before building.
`contrib/build-wine/Dockerfile.zxing-cross` provides a minimal Debian Trixie
cross-build image pinned by base digest and signed package snapshot for
toolchains newer than Ubuntu 22.04's MinGW GCC 10. The helper uses upstream's
hash-pinned `contrib/make_zxing.sh` source/build machinery and keeps its cache under
`contrib/build-wine/.cache/native-zxing-x86_64-w64-mingw32/`. The first run
downloads the source archive; subsequent runs can use `--network=none` after
the archive is cached and verified. See
`contrib/build-wine/README.md` for the native build requirements and QR smoke.

