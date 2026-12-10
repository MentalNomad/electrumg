param(
    [string]$Python = 'python.exe',
    [string]$Name = 'electrumg-4.8.4-dev',
    [string]$OutputDirectory = '',
    [string]$WorkDirectory = ''
)
$ErrorActionPreference = 'Stop'
$pythonCommand = Get-Command -Name $Python -CommandType Application -ErrorAction Stop | Select-Object -First 1
$Python = $pythonCommand.Source
$projectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
if ($Name -notmatch '^[A-Za-z0-9._-]+$') { throw 'Name must be a filename without directory separators.' }
if (-not $OutputDirectory) { $OutputDirectory = Join-Path $projectRoot 'dist\native-windows' }
if (-not $WorkDirectory) { $WorkDirectory = Join-Path $projectRoot 'build\native-windows' }
$zxingDll = Join-Path $projectRoot 'electrum\ZXing.dll'

if (-not (Test-Path -LiteralPath $zxingDll -PathType Leaf)) {
    throw @"
Missing required Windows QR decoder: $zxingDll
Build the pinned zxing-cpp C API from WSL in this checkout with:
  bash ./contrib/build-wine/build-native-zxing.sh
See contrib/build-wine/README.md for prerequisites and isolated build steps.
"@
}

$previousBuildEnvironment = @{}
foreach ($key in @('ELECTRUM_PROJECT_ROOT', 'ELECTRUM_CMDLINE_NAME', 'ELECTRUMG_SOFTWARE_ONLY', 'ELECTRUM_ZXING_DLL', 'PATH', 'QT_QPA_PLATFORM')) {
    $previousBuildEnvironment[$key] = [Environment]::GetEnvironmentVariable($key, 'Process')
}
Push-Location $projectRoot
try {
    $checkBuildEnvironment = @'
import sys, ssl, ctypes, os, electrum_ecc, PyInstaller, pip
from PyQt6.QtCore import PYQT_VERSION_STR, qVersion
from ctypes import wintypes
from pip._vendor import certifi as pip_certifi
from importlib.metadata import version

assert sys.platform == 'win32'
assert sys.version_info[:3] == (3, 14, 10), f'Expected project-local Python 3.14.10, found {sys.version}'
if not ssl.OPENSSL_VERSION.startswith('OpenSSL 3.5.9 '):
    raise SystemExit(f'Expected Python TLS runtime OpenSSL 3.5.9, found {ssl.OPENSSL_VERSION}')
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
kernel32.GetModuleHandleW.restype = ctypes.c_void_p
kernel32.GetModuleFileNameW.argtypes = [ctypes.c_void_p, wintypes.LPWSTR, wintypes.DWORD]
kernel32.GetModuleFileNameW.restype = wintypes.DWORD
def loaded_openssl_path(name):
    handle = kernel32.GetModuleHandleW(name)
    if not handle:
        raise SystemExit(f'Python TLS runtime did not load {name}')
    path = ctypes.create_unicode_buffer(32768)
    if not kernel32.GetModuleFileNameW(handle, path, len(path)):
        raise ctypes.WinError(ctypes.get_last_error())
    resolved = os.path.normcase(os.path.realpath(path.value))
    base = os.path.normcase(os.path.realpath(sys.base_prefix))
    if os.path.commonpath([resolved, base]) != base:
        raise SystemExit(f'{name} loaded outside the selected Python runtime: {resolved}')
    return resolved
openssl_dlls = {name: loaded_openssl_path(name) for name in ('libssl-3.dll', 'libcrypto-3.dll')}
qt = version('PyQt6')
qt_runtime = version('PyQt6-Qt6')
assert (qt, qt_runtime) == ('6.12.0', '6.12.0'), (
    f'Expected PyQt6 6.12.0 and PyQt6-Qt6 6.12.0, found {qt} and {qt_runtime}'
)
assert (PYQT_VERSION_STR, qVersion()) == ('6.12.0', '6.12.0'), (
    f'Expected native PyQt6/Qt 6.12.0 imports, found {PYQT_VERSION_STR} and {qVersion()}'
)
certifi_version = version('certifi')
def version_parts(value):
    return tuple(map(int, value.split('.')[:3]))

if version_parts(certifi_version) < (2026, 10, 19):
    raise SystemExit(
        f'Expected certifi >= 2026.10.19, found {certifi_version}; reinstall native Windows build requirements.'
    )
if version_parts(pip.__version__) < (26, 2, 2):
    raise SystemExit(
        f'Expected pip >= 26.2.2, found {pip.__version__}; run the hash-pinned bootstrap in README_windows.md.'
    )
vendored_certifi = pip_certifi.__version__
if version_parts(vendored_certifi) < (2026, 10, 19):
    raise SystemExit(
        f'Expected pip vendored certifi >= 2026.10.19, found {vendored_certifi}; bootstrap pinned pip again.'
    )
print(
    'Python', sys.version,
    'pip', pip.__version__,
    'pip vendored certifi', vendored_certifi,
    'certifi', certifi_version,
    'PyInstaller', PyInstaller.__version__,
    'PyInstaller hooks', version('pyinstaller-hooks-contrib'),
    'PyQt6', qt,
    'PyQt6-Qt6', qt_runtime,
    'PyQt6.QtCore', PYQT_VERSION_STR,
    'Qt runtime', qVersion(),
    'OpenSSL', ssl.OPENSSL_VERSION,
    'OpenSSL DLLs', openssl_dlls,
)
'@
    & $Python -c $checkBuildEnvironment
    if ($LASTEXITCODE -ne 0) { throw 'Install the native Windows build requirements, Python runtime and electrum-ecc dependency first.' }

    $checkZxing = @'
import ctypes, os
from pathlib import Path
from ctypes import wintypes

expected = Path('electrum/ZXing.dll').resolve()
expected_path = os.path.normcase(os.path.realpath(expected))
zxing_directory = os.add_dll_directory(str(expected.parent))
direct_decoder = ctypes.WinDLL(str(expected))
kernel32 = ctypes.WinDLL('kernel32', use_last_error=True)
kernel32.GetModuleFileNameW.argtypes = [wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
kernel32.GetModuleFileNameW.restype = wintypes.DWORD

def assert_expected_dll(label, handle):
    module_path = ctypes.create_unicode_buffer(32768)
    length = kernel32.GetModuleFileNameW(handle._handle, module_path, len(module_path))
    if not length:
        raise ctypes.WinError(ctypes.get_last_error())
    actual = os.path.normcase(os.path.realpath(module_path.value))
    if actual != expected_path:
        raise SystemExit(f'{label} loaded {actual}, expected checkout DLL {expected_path}')

assert_expected_dll('Direct zxing-cpp load', direct_decoder)

from electrum.qrreader.zxing import LIBZXING, LIBZXING_VERSION, ZXingQrCodeReader
from electrum.gui.qt.qrreader.qtmultimedia.camera_dialog import QrReaderCameraDialog

if LIBZXING is None:
    raise SystemExit(f'Could not load required QR image decoder: {expected}')
if LIBZXING_VERSION != '3.1.1':
    raise SystemExit(f'Expected pinned zxing-cpp 3.1.1, found {LIBZXING_VERSION}')
assert_expected_dll('QR image decoder', LIBZXING)
reader = ZXingQrCodeReader()
del reader
print('Required zxing-cpp QR image decoder', LIBZXING_VERSION, 'loaded from', expected)
print('Windows QtMultimedia QR camera dialog requirements imported')
'@
    & $Python -c $checkZxing
    if ($LASTEXITCODE -ne 0) { throw 'The required Windows QR decoder failed its load preflight.' }
    $env:QT_QPA_PLATFORM = 'offscreen'
    & $Python (Join-Path $projectRoot 'integration\windows-zxing-smoke.py')
    if ($LASTEXITCODE -ne 0) { throw 'The required Windows QR decoder failed its actual QR image decode smoke.' }

    $env:ELECTRUM_PROJECT_ROOT = $projectRoot
    $env:ELECTRUM_CMDLINE_NAME = $Name
    $env:ELECTRUMG_SOFTWARE_ONLY = '1'
    # PyInstaller searches PATH for transitive DLL dependencies. Keep ambient
    # OpenSSL binaries (such as ones bundled with unrelated desktop tools) out.
    $pythonPath = $Python
    $pythonDirectory = Split-Path -Parent $pythonPath
    $pythonBase = (& $Python -c 'import sys; print(sys.base_prefix)').Trim()
    $env:PATH = @($pythonDirectory, (Join-Path $pythonBase 'DLLs'), (Join-Path $env:SystemRoot 'System32'), $env:SystemRoot) -join [IO.Path]::PathSeparator

    # QtCore can import natively yet fail when frozen if an ambient Qt/ICU DLL
    # is collected. Verify the frozen Qt runtime under this isolated PATH first.
    $qtSmokeBuildDirectory = Join-Path $WorkDirectory 'qt-smoke-build'
    $qtSmokeDistDirectory = Join-Path $WorkDirectory 'qt-smoke-dist'
    $qtSmokeSpecDirectory = Join-Path $WorkDirectory 'qt-smoke-spec'
    New-Item -ItemType Directory -Force -Path $qtSmokeBuildDirectory, $qtSmokeDistDirectory, $qtSmokeSpecDirectory | Out-Null
    & $Python -m PyInstaller --clean --noconfirm --onedir --console --name electrumg-qt-smoke `
        --distpath $qtSmokeDistDirectory --workpath $qtSmokeBuildDirectory --specpath $qtSmokeSpecDirectory `
        (Join-Path $projectRoot 'integration\windows-qt-smoke.py')
    if ($LASTEXITCODE -ne 0) { throw 'PyInstaller could not freeze the Qt runtime smoke.' }
    & (Join-Path $qtSmokeDistDirectory 'electrumg-qt-smoke\electrumg-qt-smoke.exe')
    if ($LASTEXITCODE -ne 0) { throw 'Frozen QtCore/QtGui/QApplication startup smoke failed.' }

    & $Python -m PyInstaller --noconfirm --distpath $OutputDirectory --workpath $WorkDirectory (Join-Path $PSScriptRoot 'pyinstaller.spec')
    if ($LASTEXITCODE -ne 0) { throw "PyInstaller failed with exit code $LASTEXITCODE" }
    $looseBytecode = Get-ChildItem -LiteralPath $OutputDirectory -File -Recurse |
        Where-Object { $_.Extension -in @('.pyc', '.pyo') } |
        Select-Object -First 5 -ExpandProperty FullName
    if ($looseBytecode) {
        throw "Unexpected loose bytecode in the frozen output: $($looseBytecode -join ', ')"
    }
    $excludedQtRuntimeModules = @('Qt6WebSockets.dll', 'Qt6HttpServer.dll', 'Qt6Core5Compat.dll')
    $unexpectedQtModules = Get-ChildItem -LiteralPath $OutputDirectory -Filter '*.dll' -File -Recurse |
        Where-Object { $excludedQtRuntimeModules -contains $_.Name } |
        Select-Object -ExpandProperty FullName
    if ($unexpectedQtModules) {
        throw "Unexpected Qt modules with known advisories were frozen into the output: $($unexpectedQtModules -join ', ')"
    }
    $sourcePath = (Resolve-Path -LiteralPath $zxingDll).Path
    $frozenZxing = Get-ChildItem -LiteralPath $OutputDirectory -Filter 'ZXing.dll' -File -Recurse |
        Where-Object { (Resolve-Path -LiteralPath $_.FullName).Path -ne $sourcePath } |
        Select-Object -First 1
    if (-not $frozenZxing) { throw 'PyInstaller output is missing the required ZXing.dll QR decoder.' }
    $sourceHash = (Get-FileHash -LiteralPath $zxingDll -Algorithm SHA256).Hash
    $frozenHash = (Get-FileHash -LiteralPath $frozenZxing.FullName -Algorithm SHA256).Hash
    if ($sourceHash -ne $frozenHash) { throw "Frozen QR decoder differs from checkout DLL: $($frozenZxing.FullName)" }
    Write-Host "Frozen QR decoder verified: $($frozenZxing.FullName)"
    $env:ELECTRUM_ZXING_DLL = $frozenZxing.FullName
    & $Python (Join-Path $projectRoot 'integration\windows-zxing-smoke.py')
    if ($LASTEXITCODE -ne 0) { throw 'The frozen Windows QR decoder failed its actual QR image decode smoke.' }
} finally {
    Pop-Location
    foreach ($key in $previousBuildEnvironment.Keys) {
        [Environment]::SetEnvironmentVariable($key, $previousBuildEnvironment[$key], 'Process')
    }
}
