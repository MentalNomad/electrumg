param(
    [string]$ProjectRoot = '',
    [string]$PythonVersion = '3.14.10'
)
$ErrorActionPreference = 'Stop'
if ($PythonVersion -ne '3.14.10') { throw 'This helper is pinned to Python 3.14.10 and OpenSSL 3.5.9.' }
if (-not $ProjectRoot) { $ProjectRoot = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path }
$ProjectRoot = (Resolve-Path -LiteralPath $ProjectRoot).Path
$dependencies = Join-Path $ProjectRoot 'dependencies'
New-Item -ItemType Directory -Force -Path $dependencies | Out-Null
$dependencyBase = (Resolve-Path -LiteralPath $dependencies).Path
$dependencyRoot = Join-Path $dependencyBase 'python-3.14.10'
$package = Join-Path $dependencyBase 'python.3.14.10.nupkg'
$download = Join-Path $dependencyBase 'python.3.14.10.nupkg.download'
$packageUrl = 'https://api.nuget.org/v3-flatcontainer/python/3.14.10/python.3.14.10.nupkg'
$packageSha512 = '7d9967d913d899f64ba1511854d69ccd009ab64b99c8b1d2ba184c863ce682d1d214ffa694286ac95a559a3af95a2da8e994375b02be074bde7eacfd902a5371'
$packageSize = 15589216
$staging = Join-Path $dependencyBase 'python-3.14.10-nupkg-staging'
$dependencyBaseFull = [IO.Path]::GetFullPath($dependencyBase).TrimEnd('\', '/')
$dependencyPrefix = $dependencyBaseFull + [IO.Path]::DirectorySeparatorChar
$stagingFull = [IO.Path]::GetFullPath($staging)
if (-not $stagingFull.StartsWith($dependencyPrefix, [StringComparison]::OrdinalIgnoreCase) -or
    $stagingFull -ne [IO.Path]::GetFullPath((Join-Path $dependencyBase 'python-3.14.10-nupkg-staging'))) {
    throw "Refusing staging path outside project dependencies: $stagingFull"
}
if (-not (Test-Path -LiteralPath $package -PathType Leaf)) {
    Invoke-WebRequest -Uri $packageUrl -OutFile $download
    $downloadHash = (Get-FileHash -LiteralPath $download -Algorithm SHA512).Hash.ToLowerInvariant()
    if ($downloadHash -ne $packageSha512) { throw "Python NuGet package SHA512 mismatch: $downloadHash" }
    if ((Get-Item -LiteralPath $download).Length -ne $packageSize) { throw 'Python NuGet package size mismatch.' }
    Move-Item -LiteralPath $download -Destination $package
}
$actualHash = (Get-FileHash -LiteralPath $package -Algorithm SHA512).Hash.ToLowerInvariant()
if ($actualHash -ne $packageSha512) { throw "Python NuGet package SHA512 mismatch: $actualHash" }
if ((Get-Item -LiteralPath $package).Length -ne $packageSize) { throw 'Python NuGet package size mismatch.' }

$python = Join-Path $dependencyRoot 'python.exe'
if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    if (Test-Path -LiteralPath $dependencyRoot) { throw "Refusing to overwrite incomplete Python directory: $dependencyRoot" }
    if (Test-Path -LiteralPath $staging) { throw "Refusing to overwrite existing extraction staging directory: $staging" }
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    [System.IO.Compression.ZipFile]::ExtractToDirectory($package, $staging)
    $toolsDirectory = Join-Path $staging 'tools'
    if (-not (Test-Path -LiteralPath (Join-Path $toolsDirectory 'python.exe') -PathType Leaf)) {
        throw "NuGet package has no tools\python.exe: $package"
    }
    New-Item -ItemType Directory -Path $dependencyRoot | Out-Null
    Get-ChildItem -LiteralPath $toolsDirectory -Force | Copy-Item -Destination $dependencyRoot -Recurse -Force
    $resolvedStaging = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $staging).Path)
    if (-not $resolvedStaging.StartsWith($dependencyPrefix, [StringComparison]::OrdinalIgnoreCase) -or
        $resolvedStaging -ne $stagingFull) {
        throw "Refusing to remove staging path outside project dependencies: $resolvedStaging"
    }
    Remove-Item -LiteralPath $staging -Recurse -Force
}

$checkRuntime = @'
import ctypes, os, ssl, sys
if sys.version_info[:3] != (3, 14, 10):
    raise SystemExit(f'Expected Python 3.14.10, found {sys.version}')
if not ssl.OPENSSL_VERSION.startswith('OpenSSL 3.5.9 '):
    raise SystemExit(f'Expected OpenSSL 3.5.9, found {ssl.OPENSSL_VERSION}')
k = ctypes.WinDLL('kernel32', use_last_error=True)
k.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
k.GetModuleHandleW.restype = ctypes.c_void_p
k.GetModuleFileNameW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_ulong]
k.GetModuleFileNameW.restype = ctypes.c_ulong
for name in ('libssl-3.dll', 'libcrypto-3.dll'):
    handle = k.GetModuleHandleW(name)
    if not handle:
        raise SystemExit(f'Python did not load {name}')
    path = ctypes.create_unicode_buffer(32768)
    if not k.GetModuleFileNameW(handle, path, len(path)):
        raise ctypes.WinError(ctypes.get_last_error())
    actual = os.path.normcase(os.path.realpath(path.value))
    base = os.path.normcase(os.path.realpath(sys.base_prefix))
    if os.path.commonpath([actual, base]) != base:
        raise SystemExit(f'{name} is outside the project-local Python installation: {actual}')
    print(name, actual)
print('Python', sys.version)
print('OpenSSL', ssl.OPENSSL_VERSION)
'@
& $python -c $checkRuntime
if ($LASTEXITCODE -ne 0) { throw 'The project-local Python TLS runtime did not pass its version and DLL provenance checks.' }
Write-Output "Prepared verified Python $PythonVersion under $dependencyRoot"
