# Qt 6.12 wheels target manylinux_2_34, and CPython/OpenSSL are compiled on
# Debian 12 (Bookworm, glibc 2.36). Until an aggregate ELF symbol audit and
# lower-glibc runtime smoke prove a lower floor, declare glibc 2.36 as the
# AppImage host floor. Keep the image and Debian package archives pinned.

FROM --platform=linux/amd64 debian:bookworm-20261104@sha256:366a6da5efcceffbaa19c560a101b97b87a1a9664eeeac8bc3d24395ddbf14f3

ENV LC_ALL=C.UTF-8 LANG=C.UTF-8
ENV DEBIAN_FRONTEND=noninteractive

# pin the distro packages
COPY apt.sources.list /etc/apt/sources.list
COPY apt.preferences /etc/apt/preferences.d/snapshot

# Debian 12 base images ship a deb822 source pointing at the moving live
# mirrors. Remove it so every apt transaction uses only the pinned snapshot
# configured above.
RUN rm -f /etc/apt/sources.list.d/debian.sources

# fetch ca-certificates via http first so the snapshot packages below can be fetched via https
# FIXME: could be simplified back to the below when bumping the base image:
# https://github.com/spesmilo/electrum/blob/722f70238d8f719c0fa64940c5dd9c892782f8da/contrib/build-linux/appimage/Dockerfile#L10-L12
# PSF incident notice and certifi advisory: do not trust the affected emSign / AAA roots.
# https://discuss.python.org/t/information-for-python-users-regarding-emudhra-emsign-ca-certificate-security-incident/109576
# https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2
RUN sed -e 's#https://#http://#' /etc/apt/sources.list > /tmp/sources.list.bootstrap && \
    apt-get -o Dir::Etc::SourceList=/tmp/sources.list.bootstrap update -q && \
    apt-get -o Dir::Etc::SourceList=/tmp/sources.list.bootstrap install -qy --allow-downgrades --no-install-recommends \
        ca-certificates \
        && \
    rm -f /tmp/sources.list.bootstrap && \
    rm -rf /var/lib/apt/lists/*

# Refresh trust after signed HTTP package bootstrap and before snapshot HTTPS.
RUN set -eu; \
    [ -r /etc/ca-certificates.conf ] || { echo "Cannot read /etc/ca-certificates.conf" >&2; exit 1; }; \
    for certificate in \
        Comodo_AAA_Services_root.crt \
        emSign_ECC_Root_CA_-_G3.crt \
        emSign_Root_TLS_CA_-_G3.crt \
        emSign_Root_CS_CA_-_G3.crt; do \
        certificate_path="mozilla/$certificate"; \
        certificate_file="/usr/share/ca-certificates/$certificate_path"; \
        if [ -f "$certificate_file" ]; then \
            [ -r "$certificate_file" ] || { echo "Cannot read $certificate_file" >&2; exit 1; }; \
            [ -r /etc/ca-certificates.conf ] || { echo "Cannot read /etc/ca-certificates.conf" >&2; exit 1; }; \
            awk -v cert="$certificate_path" '$0 != cert && $0 != ("!" cert)' /etc/ca-certificates.conf > /tmp/ca-certificates.conf; \
            printf '!%s\n' "$certificate_path" >> /tmp/ca-certificates.conf; \
            cat /tmp/ca-certificates.conf > /etc/ca-certificates.conf; \
            awk -v cert="$certificate_path" '$0 == cert { active++ } $0 == ("!" cert) { disabled++ } END { if (active != 0 || disabled != 1) exit 1 }' /etc/ca-certificates.conf; \
        fi; \
    done; \
    rm -f /tmp/ca-certificates.conf; \
    update-ca-certificates --fresh

RUN apt-get update -q && \
    apt-get install -qy --allow-downgrades \
        sudo \
        git \
        wget \
        python3 \
        make \
        cmake \
        clang-16 \
        autotools-dev \
        autoconf \
        libtool \
        autopoint \
        pkg-config \
        xz-utils \
        build-essential \
        perl \
        zlib1g-dev \
        libffi-dev \
        libncurses5-dev \
        libncurses5 \
        libtinfo-dev \
        libtinfo5 \
        libsqlite3-dev \
        libusb-1.0-0-dev \
        libudev-dev \
        libudev1 \
        gettext \
        libdbus-1-3 \
        xutils-dev \
        libxkbcommon0 \
        libxkbcommon-x11-0 \
        libxcb1-dev \
        libxcb-xinerama0 \
        libxcb-randr0 \
        libxcb-render0 \
        libxcb-shm0 \
        libxcb-shape0 \
        libxcb-sync1 \
        libxcb-xfixes0 \
        libxcb-xkb1 \
        libxcb-icccm4 \
        libxcb-image0 \
        libxcb-keysyms1 \
        libxcb-util1 \
        libxcb-render-util0 \
        libxcb-cursor0 \
        libx11-xcb1 \
        libc6-dev \
        libc6 \
        libc-dev-bin \
        libx11-dev \
        libxrandr2 \
        desktop-file-utils \
        && \
    rm -rf /var/lib/apt/lists/* && \
    apt-get autoremove -y && \
    apt-get clean

# Reapply after package changes so a ca-certificates update cannot restore a selected root.
RUN set -eu; \
    [ -r /etc/ca-certificates.conf ] || { echo "Cannot read /etc/ca-certificates.conf" >&2; exit 1; }; \
    for certificate in \
        Comodo_AAA_Services_root.crt \
        emSign_ECC_Root_CA_-_G3.crt \
        emSign_Root_TLS_CA_-_G3.crt \
        emSign_Root_CS_CA_-_G3.crt; do \
        certificate_path="mozilla/$certificate"; \
        certificate_file="/usr/share/ca-certificates/$certificate_path"; \
        if [ -f "$certificate_file" ]; then \
            [ -r "$certificate_file" ] || { echo "Cannot read $certificate_file" >&2; exit 1; }; \
            awk -v cert="$certificate_path" '$0 != cert && $0 != ("!" cert)' /etc/ca-certificates.conf > /tmp/ca-certificates.conf; \
            printf '!%s\n' "$certificate_path" >> /tmp/ca-certificates.conf; \
            cat /tmp/ca-certificates.conf > /etc/ca-certificates.conf; \
            awk -v cert="$certificate_path" '$0 == cert { active++ } $0 == ("!" cert) { disabled++ } END { if (active != 0 || disabled != 1) exit 1 }' /etc/ca-certificates.conf; \
        fi; \
    done; \
    rm -f /tmp/ca-certificates.conf; \
    update-ca-certificates --fresh

# Bookworm binutils can corrupt patched Qt Multimedia libraries when
# stripping them. Use the upstream pinned source build for the QR camera path.
RUN cd /tmp && \
    wget -q "https://ftp.gnu.org/gnu/binutils/binutils-2.47.tar.xz" && \
    echo "154ab23b60070e8f27013c22977f1129425d67d1e8acd6e13010e617811e4cff  binutils-2.47.tar.xz" | sha256sum -c - && \
    tar xf binutils-2.47.tar.xz && \
    mkdir binutils-build && cd binutils-build && \
    ../binutils-2.47/configure --prefix=/usr/local --enable-deterministic-archives --disable-nls && \
    make -j"$(nproc)" all-binutils && \
    make install-binutils && \
    cd /tmp && rm -rf binutils-build binutils-2.47 binutils-2.47.tar.xz

# create new user to avoid using root; but with sudo access and no password for convenience.
ARG UID=1000
RUN useradd -u "$UID" -m -s /usr/bin/bash -d /home/user user
RUN usermod -aG sudo user
RUN echo "%sudo ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
ENV HOME_DIR=/home/user
ENV WORK_DIR="${HOME_DIR}/wspace"
ENV PATH="${HOME_DIR}/.local/bin:${PATH}"
WORKDIR ${WORK_DIR}
RUN chown -R user ${WORK_DIR}
USER user
