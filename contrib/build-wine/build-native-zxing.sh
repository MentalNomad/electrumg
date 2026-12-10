#!/usr/bin/env bash

set -euo pipefail

here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
project_root="$(cd "$here/../.." && pwd)"
contrib="$project_root/contrib"
triplet="${GCC_TRIPLET_HOST:-x86_64-w64-mingw32}"
if [[ "$triplet" != x86_64-w64-mingw32 ]]; then
    echo "This native Windows candidate requires x86_64-w64-mingw32, got: $triplet" >&2
    exit 2
fi

# Fail before invoking CMake or the upstream source helper if the WSL toolchain
# is incomplete. Install these distro-provided tools yourself; this script does
# not install or download build tools.
required_tools=(cmake make tar sha256sum wget "$triplet-gcc" "$triplet-g++" "$triplet-windres" "$triplet-strip")
missing=()
for tool in "${required_tools[@]}"; do
    command -v "$tool" >/dev/null 2>&1 || missing+=("$tool")
done
if ((${#missing[@]})); then
    printf 'Missing WSL cross-build tools: %s\n' "${missing[*]}" >&2
    echo 'Install CMake, make, and the x86_64 MinGW-w64 C/C++ toolchain, then retry.' >&2
    exit 2
fi

compiler_target="$("$triplet-gcc" -dumpmachine)"
if [[ "$compiler_target" != "$triplet" ]]; then
    echo "Unexpected MinGW compiler target: $compiler_target (expected $triplet)" >&2
    exit 2
fi

compiler_version="$("$triplet-g++" -dumpfullversion -dumpversion)"
printf 'MinGW C++ compiler: %s (%s)\n' "$triplet-g++" "$compiler_version"
probe_dir="$(mktemp -d)"
trap 'rm -rf "$probe_dir"' EXIT
cat > "$probe_dir/coroutine-probe.cpp" <<'CPP'
#include <coroutine>
struct task {
    struct promise_type {
        task get_return_object() { return {}; }
        std::suspend_never initial_suspend() noexcept { return {}; }
        std::suspend_never final_suspend() noexcept { return {}; }
        std::suspend_always yield_value(int) noexcept { return {}; }
        void return_void() noexcept {}
        void unhandled_exception() noexcept {}
    };
};
task check_co_yield() { co_yield 1; }
CPP
if ! "$triplet-g++" -std=c++20 -c "$probe_dir/coroutine-probe.cpp" -o "$probe_dir/coroutine-probe.o"; then
    echo "MinGW C++ compiler $compiler_version cannot compile C++20 coroutine co_yield; install a newer compiler (Debian Trixie toolchain is supported)." >&2
    exit 2
fi
printf 'C++20 coroutine co_yield capability: passed\n'

# Do not share extracted source/build state with the Linux AppImage builder or
# the Wine container builder. make_zxing.sh verifies its pinned source hash.
cache="$here/.cache/native-zxing-$triplet"
mkdir -p "$cache/dlls"
export ZXING_CACHE_DIR="$cache/zxing"
export GCC_TRIPLET_HOST="$triplet"
export BUILD_TYPE=wine
export GCC_TRIPLET_BUILD=x86_64-pc-linux-gnu
export GCC_STRIP_BINARIES=1
export DLL_TARGET_DIR="$cache/dlls"

bash "$contrib/make_zxing.sh"

test -s "$project_root/electrum/ZXing.dll"
test -s "$DLL_TARGET_DIR/ZXing.dll"
cmp "$project_root/electrum/ZXing.dll" "$DLL_TARGET_DIR/ZXing.dll"
printf 'Built pinned zxing-cpp Windows QR decoder with %s\n' "$triplet"
printf 'Isolated source/build cache: %s\n' "$ZXING_CACHE_DIR"
