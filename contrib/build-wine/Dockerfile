FROM debian:trixie@sha256:13f29b6806e531c3ff3b565bb6eed73f2132506c8c9d41bb996065ca20fb27f2

# need ca-certificates before using snapshot packages
RUN apt update -qq > /dev/null && apt install -qq --yes --no-install-recommends \
    ca-certificates

# PSF incident notice and certifi advisory: do not trust the affected emSign / AAA roots.
# https://discuss.python.org/t/information-for-python-users-regarding-emudhra-emsign-ca-certificate-security-incident/109576
# https://github.com/certifi/python-certifi/security/advisories/GHSA-6q48-6c7w-9gw2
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

# pin the distro packages.
COPY apt.sources.list /etc/apt/sources.list
COPY apt.preferences /etc/apt/preferences.d/snapshot

ENV LC_ALL=C.UTF-8 LANG=C.UTF-8
ENV DEBIAN_FRONTEND=noninteractive

RUN dpkg --add-architecture i386 && \
    apt-get update -q && \
    apt-get install -qy --allow-downgrades \
        lsb-release \
        wget \
        gnupg2 \
        dirmngr \
        python3 \
        git \
        p7zip-full \
        make \
        cmake \
        pkgconf \
        mingw-w64 \
        mingw-w64-tools \
        autotools-dev \
        autoconf \
        autopoint \
        libtool \
        gettext \
        sudo \
        nsis \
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
            [ -r /etc/ca-certificates.conf ] || { echo "Cannot read /etc/ca-certificates.conf" >&2; exit 1; }; \
            awk -v cert="$certificate_path" '$0 != cert && $0 != ("!" cert)' /etc/ca-certificates.conf > /tmp/ca-certificates.conf; \
            printf '!%s\n' "$certificate_path" >> /tmp/ca-certificates.conf; \
            cat /tmp/ca-certificates.conf > /etc/ca-certificates.conf; \
            awk -v cert="$certificate_path" '$0 == cert { active++ } $0 == ("!" cert) { disabled++ } END { if (active != 0 || disabled != 1) exit 1 }' /etc/ca-certificates.conf; \
        fi; \
    done; \
    rm -f /tmp/ca-certificates.conf; \
    update-ca-certificates --fresh

RUN DEBIAN_CODENAME=$(lsb_release --codename --short) && \
    WINEVERSION="11.0.0.0~${DEBIAN_CODENAME}-1" && \
    wget -nc https://dl.winehq.org/wine-builds/winehq.key && \
        echo "d965d646defe94b3dfba6d5b4406900ac6c81065428bf9d9303ad7a72ee8d1b8 winehq.key" | sha256sum -c - && \
        cat winehq.key | gpg --dearmor -o /etc/apt/keyrings/winehq.gpg && \
        echo deb [signed-by=/etc/apt/keyrings/winehq.gpg] https://dl.winehq.org/wine-builds/debian/ ${DEBIAN_CODENAME} main >> /etc/apt/sources.list.d/winehq.list && \
        rm winehq.key && \
    apt-get update -q && \
    apt-get install -qy --allow-downgrades \
        wine-stable-amd64:amd64=${WINEVERSION} \
        wine-stable-i386:i386=${WINEVERSION} \
        wine-stable:amd64=${WINEVERSION} \
        winehq-stable:amd64=${WINEVERSION} \
        && \
    rm -rf /var/lib/apt/lists/* && \
    apt-get autoremove -y && \
    apt-get clean

# WineHQ's APT transaction may update ca-certificates too; enforce the selected-root exclusion last.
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

# create new user to avoid using root; but with sudo access and no password for convenience.
ARG UID=1000
RUN useradd -u "$UID" -m -s /usr/bin/bash -d /home/user user
RUN usermod -aG sudo user
RUN echo "%sudo ALL=(ALL) NOPASSWD: ALL" >> /etc/sudoers
ENV HOME_DIR=/home/user
ENV WORK_DIR="${HOME_DIR}/wspace"
ENV PATH="${HOME_DIR}/.local/bin:${PATH}"
WORKDIR ${WORK_DIR}
RUN chown -R user ${WORK_DIR} /opt
USER user

RUN mkdir --parents "/opt/wine64/drive_c/electrum"
