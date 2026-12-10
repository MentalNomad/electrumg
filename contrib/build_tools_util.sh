#!/usr/bin/env bash

set -e

# Set a fixed umask as this leaks into docker containers
umask 0022

RED='\033[0;31m'
BLUE='\033[0;34m'
YELLOW='\033[0;33m'
NC='\033[0m' # No Color
function info {
    printf "\r💬 ${BLUE}INFO:${NC}  ${1}\n"
}
function fail {
    printf "\r🗯 ${RED}ERROR:${NC} ${1}\n"
    exit 1
}
function warn {
    printf "\r⚠️  ${YELLOW}WARNING:${NC}  ${1}\n"
}

function check_docker_security() {
    local build_tools_dir
    build_tools_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    python3 "$build_tools_dir/check_docker_security.py" \
        || fail "Docker client/daemon security requirements are not satisfied."
}


# based on https://superuser.com/questions/497940/script-to-verify-a-signature-with-gpg
function verify_signature() {
    local file=$1 keyring=$2 out=
    if out=$(gpg --no-default-keyring --keyring "$keyring" --status-fd 1 --verify "$file" 2>/dev/null) &&
        echo "$out" | grep -qs "^\[GNUPG:\] VALIDSIG "; then
        return 0
    else
        echo "$out" >&2
        exit 1
    fi
}

function verify_hash() {
    local file=$1 expected_hash=$2
    local actual_hash
    if command -v sha256sum >/dev/null 2>&1; then
        actual_hash=$(sha256sum "$file" | awk '{print $1}')
    elif command -v shasum >/dev/null 2>&1; then
        actual_hash=$(shasum -a 256 "$file" | awk '{print $1}')
    else
        fail "No SHA256 utility is available to verify $file"
    fi
    if [ "$actual_hash" == "$expected_hash" ]; then
        return 0
    else
        echo "$file $actual_hash (unexpected hash)" >&2
        rm -f "$file"
        fail "SHA256 mismatch for $file"
    fi
}

function download_if_not_exist() {
    local file_name=$1 url=$2
    if [ ! -e "$file_name" ] ; then
        wget -O "$file_name" "$url"
    fi
}

# Replace ensurepip's bundled pip with the pinned PyPA wheel before pip accesses an index.
# target_cache_dir is how the Python command sees the host cache; python_cmd is an
# executable plus arguments, e.g. (appdir_python) or (wine, python.exe, -B).
function bootstrap_pip() {
    local cache_dir="$1"
    local target_cache_dir="$2"
    shift 2
    local pip_wheel="$cache_dir/pip-26.2.2-py3-none-any.whl"
    local pip_wheel_target="$target_cache_dir/pip-26.2.2-py3-none-any.whl"
    local -a python_cmd=("$@")

    if [ "${#python_cmd[@]}" -eq 0 ]; then
        fail "bootstrap_pip: missing Python command"
    fi

    mkdir -p "$cache_dir"
    "${python_cmd[@]}" -m ensurepip --upgrade || fail "Could not run ensurepip"
    if [ ! -e "$pip_wheel" ]; then
        local pip_wheel_tmp="$pip_wheel.download"
        local pip_wheel_url="https://files.pythonhosted.org/packages/3f/06/3e4420302363fbb71be3c7f35ce042f54bfca330e3e66b3a2e3c4cca579f/pip-26.2.2-py3-none-any.whl"
        if command -v curl >/dev/null 2>&1; then
            curl --fail --location --output "$pip_wheel_tmp" "$pip_wheel_url" || fail "Could not download pinned pip wheel"
        else
            wget --output-document="$pip_wheel_tmp" "$pip_wheel_url" || fail "Could not download pinned pip wheel"
        fi
        mv "$pip_wheel_tmp" "$pip_wheel"
    fi
    verify_hash "$pip_wheel" "fd7f4dfa8190e014013b9f08f3e973f4e4c26ffd179a204895533a7254813a70"
    "${python_cmd[@]}" -m pip install --disable-pip-version-check --no-index --no-deps --upgrade "$pip_wheel_target" \
        || fail "Could not install pinned pip"
}

# Function to clone or update a git repository to a specific commit
clone_or_update_repo() {
    local repo_url=$1
    local commit_hash=$2
    local repo_dir=$3

    if [ -z "$repo_url" ] || [ -z "$commit_hash" ] || [ -z "$repo_dir" ]; then
        fail "clone_or_update_repo: invalid arguments: repo_url='$repo_url', commit_hash='$commit_hash', repo_dir='$repo_dir'"
    fi

    if [ -d "$repo_dir" ]; then
        info "Repository $repo_url exists in $repo_dir, updating..."
        git -C "$repo_dir" clean -ffxd >/dev/null 2>&1 || fail "Failed to clean repository $repo_dir"
        git -C "$repo_dir" fetch --all >/dev/null 2>&1 || fail "Failed to fetch from repository"
        git -C "$repo_dir" reset --hard "$commit_hash^{commit}" >/dev/null 2>&1 || fail "Failed to reset to commit $commit_hash"
    else
        info "Cloning repository: $repo_url to $repo_dir"
        git clone "$repo_url" "$repo_dir" >/dev/null 2>&1 || fail "Failed to clone repository $repo_url"
        git -C "$repo_dir" checkout "$commit_hash^{commit}" >/dev/null 2>&1 || fail "Failed to checkout commit $commit_hash"
    fi
}

apply_patch() {
    local patch=$1
    local path=$2

    if [ -z "$patch" ] || [ -z "$path" ]; then
        fail "apply_patch: invalid arguments: patch='$patch', path='$path'"
    fi

    if [ -d "$path" ]; then
        info "Patching: $patch"
        cd "$path"
        patch -p1 <"$patch"
        cd -
    else
        fail "apply_patch: path='$path' not found"
    fi
}

# https://github.com/travis-ci/travis-build/blob/master/lib/travis/build/templates/header.sh
function retry() {
    local result=0
    local count=1
    while [ $count -le 3 ]; do
        [ $result -ne 0 ] && {
            echo -e "\nThe command \"$@\" failed. Retrying, $count of 3.\n" >&2
        }
        ! { "$@"; result=$?; }
        [ $result -eq 0 ] && break
        count=$(($count + 1))
        sleep 1
    done

    [ $count -gt 3 ] && {
        echo -e "\nThe command \"$@\" failed 3 times.\n" >&2
    }

    return $result
}

function gcc_with_triplet()
{
    TRIPLET="$1"
    CMD="$2"
    shift 2
    if [ -n "$TRIPLET" ] ; then
        "$TRIPLET-$CMD" "$@"
    else
        "$CMD" "$@"
    fi
}

function gcc_host()
{
    gcc_with_triplet "$GCC_TRIPLET_HOST" "$@"
}

function gcc_build()
{
    gcc_with_triplet "$GCC_TRIPLET_BUILD" "$@"
}

function host_strip()
{
    if [ "$GCC_STRIP_BINARIES" -ne "0" ] ; then
        case "$BUILD_TYPE" in
            linux|wine)
                gcc_host strip "$@"
                ;;
            darwin)
                # dylibs have to keep their global symbols, so only strip debug and local symbols
                strip -S -x "$@"
                ;;
        esac
    fi
}

# on MacOS, there is no realpath by default
if ! [ -x "$(command -v realpath)" ]; then
    function realpath() {
        [[ $1 = /* ]] && echo "$1" || echo "$PWD/${1#./}"
    }
fi


export SOURCE_DATE_EPOCH=1530212462
export ZERO_AR_DATE=1 # for macOS
export PYTHONHASHSEED=22
# Set the build type, overridden by wine build
export BUILD_TYPE="${BUILD_TYPE:-$(uname | tr '[:upper:]' '[:lower:]')}"
# Add host / build flags if the triplets are set
if [ -n "$GCC_TRIPLET_HOST" ] ; then
    export AUTOCONF_FLAGS="$AUTOCONF_FLAGS --host=$GCC_TRIPLET_HOST"
fi
if [ -n "$GCC_TRIPLET_BUILD" ] ; then
    export AUTOCONF_FLAGS="$AUTOCONF_FLAGS --build=$GCC_TRIPLET_BUILD"
fi

export GCC_STRIP_BINARIES="${GCC_STRIP_BINARIES:-0}"

export CPU_COUNT="$(nproc 2> /dev/null || sysctl -n hw.ncpu)"
info "Found $CPU_COUNT CPUs, which we might use for building."


function break_legacy_easy_install() {
    # We don't want setuptools sneakily installing dependencies, invisible to pip.
    # This ensures that if setuptools calls distutils which then calls easy_install,
    # easy_install will not download packages over the network.
    # see https://pip.pypa.io/en/stable/reference/pip_install/#controlling-setup-requires
    # see https://github.com/pypa/setuptools/issues/1916#issuecomment-743350566
    info "Intentionally breaking legacy easy_install."
    DISTUTILS_CFG="${HOME}/.pydistutils.cfg"
    DISTUTILS_CFG_BAK="${HOME}/.pydistutils.cfg.orig"
    # If we are not inside docker, we might be overwriting a config file on the user's system...
    if [ -e "$DISTUTILS_CFG" ] && [ ! -e "$DISTUTILS_CFG_BAK" ]; then
        warn "Overwriting python distutils config file at '$DISTUTILS_CFG'. A copy will be saved at '$DISTUTILS_CFG_BAK'."
        mv "$DISTUTILS_CFG" "$DISTUTILS_CFG_BAK"
    fi
    cat <<EOF > "$DISTUTILS_CFG"
[easy_install]
index_url = ''
find_links = ''
EOF
}

