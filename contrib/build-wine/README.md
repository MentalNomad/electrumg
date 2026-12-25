# Windows binaries

## Native ElectrumG development builds

This is the supported native Windows build path for validating the Windows
TLS runtime. It requires the pinned project-local Python and OpenSSL versions
below. Wine builds are disabled until their TLS runtime is updated.

The upstream PyInstaller spec also supports a native Windows build with a
project-local Python 3.14.10 runtime. `prepare-local-python.ps1` downloads the
official CPython NuGet package `python` 3.14.10 x64, verifies its SHA-512 and
size against NuGet's [official registration metadata](https://api.nuget.org/v3/catalog0/data/2026.10.26.04.37.43/python.3.14.10.json),
and extracts its `tools` payload under `dependencies/python-3.14.10`. Python
3.14.10 is a security release with fixes for eMudhra certificate validation,
`tarfile`, and `http.cookiejar`. This avoids
running an installer that can update
another same-minor Python installation. Its runtime check confirms the actual
loaded OpenSSL DLLs come from that local runtime. Create an isolated venv from
it, bootstrap pip as shown, then install the normal wallet/Qt/crypto
dependencies, native `electrum-ecc` library, and
`contrib/requirements/requirements-build-native-windows.txt`.

```powershell
$ErrorActionPreference = 'Stop'
./contrib/build-wine/prepare-local-python.ps1 -ProjectRoot 'D:\path\to\electrumg-upgrade'
$python = 'D:\path\to\electrumg-upgrade\dependencies\python-3.14.10\python.exe'
# Use an isolated venv and bootstrap pip before installing network dependencies.
& $python -m venv .venv-secure
$wheel = Join-Path 'D:\path\to\electrumg-upgrade\dependencies' 'pip-26.2.2-py3-none-any.whl'
Invoke-WebRequest -Uri 'https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-26.2.2-py3-none-any.whl' -OutFile $wheel
if ((Get-FileHash -LiteralPath $wheel -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70') { throw 'Pinned pip wheel SHA256 mismatch' }
& .\.venv-secure\Scripts\python.exe -m pip install --disable-pip-version-check --no-index --no-deps --upgrade $wheel
if ($LASTEXITCODE -ne 0) { throw 'Could not install pinned pip 26.2.2' }
Remove-Item -LiteralPath $wheel
# Install the normal ElectrumG and native build requirements before building.
& .\.venv-secure\Scripts\python.exe -m pip install -e '.[gui,crypto,tests]'
& .\.venv-secure\Scripts\python.exe -m pip install -r contrib/requirements/requirements-build-native-windows.txt
./contrib/build-wine/build-native.ps1 -Python .\.venv-secure\Scripts\python.exe
```

The preflight rejects environments with pip below 26.2.2, certifi below
2026.10.19, or an older certifi bundle vendored by pip. It reports the versions
and leaves the environment unchanged; run the verified bootstrap and install
the project requirements yourself before retrying.

The native preflight requires Python 3.14.10 with OpenSSL 3.5.9 and verifies the
loaded `libssl-3.dll` and `libcrypto-3.dll` paths. The frozen build keeps those
Python libraries and excludes Qt's optional OpenSSL backend and x64-suffixed
OpenSSL DLLs that can otherwise be discovered from ambient `PATH`. Qt's
Schannel TLS backend remains packaged. The native Windows build requirements
pin PyQt6 6.12.0 and its Qt 6.12.0 runtime to include fixes for SVG
[CVE-2025-10728], [CVE-2025-10729], [CVE-2026-6210] and [CVE-2026-8168], plus
FFmpeg [CVE-2026-8461]. The previous PyQt6 6.11.0 / Qt 6.11.2 pair failed to
import `PyQt6.QtCore` when frozen by PyInstaller on the Windows build host; the
6.12.0 pair must pass the frozen Qt smoke before the build is accepted. The
shared deterministic requirements keep the existing Linux Qt wheels under
non-Windows markers because 6.12.0's Linux wheels raise the glibc floor. The
output is in `dist/native-windows`:
standalone and portable executables,
plus the `electrum` directory containing GUI and console executables for an
installer. The native build requires the pinned zxing-cpp 3.1.1 C API DLL
`electrum/ZXing.dll`; it fails before PyInstaller if the DLL is missing, if the
image decoder resolves to another copy, or if the QtMultimedia camera dialog
requirements cannot import. The PyInstaller spec checks that this DLL is
included, and the build verifies the copied DLL in the frozen output. The
preflight and smoke do not enumerate cameras or access a device. The build
first freezes and runs `windows-qt-smoke.py` with a sanitized `PATH`; this
prevents unrelated Qt or ICU libraries on the builder from being collected.

Qt 6.12.0 is not free of known advisories. Qt's [CVE-2026-114369 advisory]
affects Qt WebSockets through 6.12.0; the spec excludes `PyQt6.QtWebSockets`
and the build rejects a frozen `Qt6WebSockets.dll`. The [CVE-2026-110944
advisory] affects the separate Qt HTTP Server module, which is not shipped in
the PyQt6 wheel or used by ElectrumG; the build rejects `Qt6HttpServer.dll`.
The [CVE-2026-100140 advisory] affects Qt5Compat, which is excluded from the
spec and rejected from the frozen output. Qt Network remains present for
QtMultimedia and proxy configuration; ElectrumG's only Qt Network use is
`QNetworkProxy`, and the source does not use `QNetworkAccessManager` or another
Qt HTTP request API. Qt's [CVE-2026-116337 advisory] still affects Qt 6.12.0
HTTP response handling. QtCore is also present and remains affected by
[CVE-2026-105924], which concerns QCborValue-to-JSON conversion; the source
does not use `QCborValue`. The [native Windows x64 wheel for Qt 6.12.1](https://pypi.org/project/PyQt6-Qt6/6.12.1/)
became available on 2026-11-24. The builder still pins Qt 6.12.0. Reassess
that pin and repeat the frozen Qt checks before qualifying a new build.

[CVE-2026-114369 advisory]: https://www.qt.io/blog/security-advisory-cve-2026-114369
[CVE-2026-110944 advisory]: https://www.qt.io/blog/security-advisory-cve-2026-110944
[CVE-2026-100140 advisory]: https://www.qt.io/blog/security-advisory-cve-2026-100140
[CVE-2026-116337 advisory]: https://www.qt.io/blog/security-issue-cve-2026-116337
[CVE-2026-105924]: https://www.qt.io/blog/security-advisory-cve-2026-105924
[CVE-2025-10728]: https://www.qt.io/blog/security-advisory-uncontrolled-recursion-and-use-after-free-vulnerabilities-in-qt-svg-module-impact-qt
[CVE-2025-10729]: https://www.qt.io/blog/security-advisory-uncontrolled-recursion-and-use-after-free-vulnerabilities-in-qt-svg-module-impact-qt
[CVE-2026-6210]: https://www.qt.io/blog/security-advisory-type-confusion-and-heap-buffer-overflow-vulnerability-in-qt-svg-marker-handling
[CVE-2026-8168]: https://www.qt.io/blog/security-advisory-cve-2026-8168
[CVE-2026-8461]: https://www.qt.io/blog/security-advisory-cve-2026-8461

Build that DLL through upstream `contrib/make_zxing.sh`, which pins the source
commit and SHA-256. Ubuntu 22.04's MinGW GCC 10 fails the required coroutine
probe, so use the minimal Trixie image for the native build:

```sh
cd /path/to/electrumg
# If Windows checked shell scripts out as CRLF, normalize the WSL script copies first.
sed -i 's/\r$//' contrib/build-wine/build-native-zxing.sh contrib/make_zxing.sh contrib/build_tools_util.sh
docker build --network=host --platform=linux/amd64 \
  -f contrib/build-wine/Dockerfile.zxing-cross \
  -t electrumg-zxing-cross:trixie .
docker run --rm --network=host -v "$PWD:/workspace" -w /workspace \
  electrumg-zxing-cross:trixie bash contrib/build-wine/build-native-zxing.sh
```

The helper checks for the x64 MinGW C/C++ compilers, resource compiler,
stripper, CMake, make, tar, wget, and SHA-256 utility before building. It also
prints the MinGW compiler version and compiles a C++20 coroutine `co_yield`
capability probe before starting the dependency build; GCC 10 fails this probe.
For a reproducible newer toolchain, `Dockerfile.zxing-cross` pins a minimal
Debian Trixie base by digest, uses signature-checked Debian snapshot indexes
from 2026-10-24, and installs only MinGW, CMake, make, and the support
utilities. The isolated source and build state live under
`contrib/build-wine/.cache/native-zxing-x86_64-w64-mingw32/`, separate from
Linux AppImage and Wine caches. The upstream helper verifies its pinned source
hash and places `ZXing.dll` in `electrum/`. The first run needs network access
to download the pinned source archive; later runs can use `--network=none` once
the cache contains that verified archive. Run `build-native.ps1` after it
succeeds. `-OutputDirectory`, `-WorkDirectory` and `-Name` select separate
build outputs. These builds are unsigned. The software-wallet build omits
optional hardware-library metadata; runtime device and plugin gates still
apply.

`build-native.ps1` freezes and runs `integration/windows-qt-smoke.py` with the
same isolated Python environment and sanitized `PATH` before packaging. The
smoke imports QtCore, QtGui and QtWidgets, then initializes a `QApplication`.
To run it manually, set `QT_QPA_PLATFORM=offscreen` and use the same Python
environment.

The native build runs an actual QR decode against a generated BTG URI through
ElectrumG's Qt image-scanning path, using the pinned DLL from this checkout:

```powershell
$env:QT_QPA_PLATFORM = 'offscreen'
python .\integration\windows-zxing-smoke.py
```

The smoke creates a synthetic `bitcoingold:` URI QR image and checks that the
same `scan_qr_from_image` path used by the Qt wallet recovers the exact URI.

To package the `electrum` directory with NSIS, compile `electrum.nsi` with
`PRODUCT_VERSION` matching the executable suffix and `DIST_DIR` pointing at
that directory. `OUTPUT_FILE` selects the installer path. The installer uses
the current user's application directory and registers only `bitcoingold:`.
Upgrade/uninstall removes owned executables and the marked `_internal` runtime;
wallets, config and other files in the installation directory are preserved.
It refuses to overwrite an unrelated `_internal` directory. Uninstall leaves a
URI handler installed by another application alone.

For isolated installation tests, `PRODUCT_NAME` and `URI_SCHEME` can select a
separate test application/association. `EXECUTABLE_NAME` and
`DEBUG_EXECUTABLE_NAME` can point at a previously built pair of executables.
Do not run qualification installers over an existing user's installation.

Earlier native smoke evidence used Python 3.14.4 and PyInstaller 6.22.3. It does
not establish the upstream Windows minimum or certify an unsigned candidate.
Record the exact source revision and installed dependency versions when
qualifying an artifact. The Wine build is currently disabled because its
pinned Python/OpenSSL runtime does not meet this TLS baseline. Its entrypoint
fails before deleting output, building an image, or starting a container. It
is not a supported or qualified Windows build path.

## Wine build status

The previous deterministic Wine instructions are intentionally withheld until
its base image, bundled Python, and packaged TLS runtime are updated and
qualified against the patched TLS baseline. `contrib/build-wine/build.sh`
stops at its first lines with an explanatory error, before it modifies build
output or calls Docker.



## Upstream Bitcoin Electrum signing reference

The following notes describe upstream releases. ElectrumG candidates are unsigned.

Electrum Windows builds are signed with a Microsoft Authenticode™ code signing
certificate in addition to the GPG-based signatures.

The advantage of using Authenticode is that Electrum users won't receive a
Windows SmartScreen warning when starting it.

The release signing procedure involves a signer (the holder of the
certificate/key) and one or multiple trusted verifiers:


| Signer                                                    | Verifier                             |
|-----------------------------------------------------------|--------------------------------------|
| Build .exe files using `make_win.sh`                      |                                      |
| Sign .exe with `./sign.sh`                                |                                      |
| Upload signed files to download server                    |                                      |
|                                                           | Build .exe files using `make_win.sh` |
|                                                           | Compare files using `unsign.sh`      |
|                                                           | Sign .exe file using `gpg -b`        |

| Signer and verifiers:                                                                            |
|--------------------------------------------------------------------------------------------------|
| Upload signatures to 'electrum-signatures' repo, as `$version/$filename.$builder.asc`            |



## Verify Integrity of signed binary

Every user can verify that the official binary was created from the source code in this
repository. To do so, the Authenticode signature needs to be stripped since the signature
is not reproducible.

This procedure removes the differences between the signed and unsigned binary:

1. Remove the signature from the signed binary using osslsigncode or signtool.
2. Set the COFF image checksum for the signed binary to 0x0. This is necessary
   because pyinstaller doesn't generate a checksum.
3. Append null bytes to the _unsigned_ binary until the byte count is a multiple
   of 8.

The script `unsign.sh` performs these steps.

## FAQ

### How to investigate diff between binaries if reproducibility fails?
`pyi-archive_viewer` is needed, for that run `$ pip install pyinstaller`.
As a first pass overview, run:
```
pyi-archive_viewer -l electrum-*.exe1 > f1
pyi-archive_viewer -l electrum-*.exe2 > f2
diff f1 f2 > d
cat d
```
Then investigate manually:
```
$ pyi-archive_viewer electrum-*.exe1
? help
```
