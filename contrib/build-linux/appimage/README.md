ElectrumG AppImage
==================

This uses ElectrumG's pinned Debian-based AppImage builder and emits
`dist/electrumg-<version>-x86_64.AppImage`. The launcher and desktop entry are
ElectrumG-specific (`electrumg` and `electrumg.desktop`); the Python import
package remains `electrum` for compatibility with the upstream codebase.

Compare builds from the same ElectrumG revision and pinned recipe when
checking reproducibility. The current AppImage is an unsigned candidate.

- _Minimum supported target system (i.e. what end-users need): x86_64, glibc 2.36 (Debian 12-equivalent)_

The builder uses the pinned Debian 12 (Bookworm) amd64 image and Debian snapshot
from 2026-11-04. PyQt6/Qt 6.12 wheels are tagged `manylinux_2_34_x86_64`; this
does not by itself prove the aggregate AppImage can run on glibc 2.34. CPython
and OpenSSL are compiled in the Bookworm builder, which provides glibc 2.36.
Declare glibc 2.36 as the host floor until an aggregate ELF symbol audit and
runtime smoke on an older glibc environment prove a lower floor. This raises
the supported floor from Debian 11/glibc 2.31 to Debian 12/glibc 2.36.

The bundled CPython is built from the official 3.12.16 source archive with its
SHA256 checked by `make_appimage.sh`. Qt/PyQt versions and artifact hashes are
locked in `contrib/deterministic-build/requirements-binaries.txt`. Qt 6.12.0
fixes earlier QtSvg and FFmpeg issues. Other advisories still apply to the
pinned runtime. CVE-2026-105924 affects QtCore's CBOR
to JSON conversion; CVE-2026-116337 affects QtNetwork HTTP response handling;
and CVE-2026-114366/CVE-2026-114369 affect Qt WebSockets. Qt 6.12.0 also has
CVE-2026-110944 in Qt HTTP Server and CVE-2026-111487 in Qt3D. The AppImage
cleanup removes the unused Qt WebSockets, Qt HTTP Server, Qt3D, QtXml, and
Qt5Compat bindings and native libraries. Source review found no product
`QCborValue`, `QNetworkAccessManager`, `QHttpServer`, or WebSockets call sites;
the only QtNetwork use disables Qt proxy support, and ElectrumG networking uses
Python. The built bundle's native module inventory and call-site reachability
must still be verified. The [native Linux x86_64 wheel for Qt 6.12.1](https://pypi.org/project/PyQt6-Qt6/6.12.1/)
became available on 2026-11-24. Reassess the Qt 6.12.0 pin and retest the
AppImage before qualifying a new build. See the advisories for
[Qt CVE-2026-105924](https://www.qt.io/blog/security-advisory-cve-2026-105924),
[CVE-2026-116337](https://www.qt.io/blog/security-issue-cve-2026-116337),
[CVE-2026-114366](https://www.qt.io/blog/security-issue-cve-2026-114366),
[CVE-2026-114369](https://www.qt.io/blog/security-advisory-cve-2026-114369),
[CVE-2026-110944](https://www.qt.io/blog/security-advisory-cve-2026-110944),
[CVE-2026-111487](https://www.qt.io/blog/security-advisory-cve-2026-111487).

The builder pins OpenSSL 3.5.9. [OpenSSL 3.5.10](https://openssl-library.org/news/openssl-3.5-notes/)
was released on 2026-12-01. Review the security fixes and retest TLS in the
packaged runtime before qualifying a replacement.

This assumes an Ubuntu host, but it should not be too hard to adapt to another
similar system. The host architecture should be x86_64 (amd64).

We currently only build a single AppImage, for x86_64 architecture.
Help to adapt these scripts to build for (some flavor of) ARM would be welcome,
see [issue #5159](https://github.com/spesmilo/electrum/issues/5159).


1. Install Docker

    See [`contrib/docker_notes.md`](../../docker_notes.md).

    (worth reading even if you already have docker)

2. Build from the repository root

    ```
    $ ./contrib/build-linux/appimage/build.sh
    ```
    If you want reproducibility, try instead e.g.:
    ```
    $ ELECBUILD_COMMIT=HEAD ./contrib/build-linux/appimage/build.sh
    ```

3. The generated binary is in `./dist`.


## FAQ

### How can I see what is included in the AppImage?
Execute the binary as follows: `./electrum*.AppImage --appimage-extract`

### How to investigate diff between binaries if reproducibility fails?
```
cd dist/
./electrumg-*-x86_64.AppImage1 --appimage-extract
mv squashfs-root/ squashfs-root1/
./electrumg-*-x86_64.AppImage2 --appimage-extract
mv squashfs-root/ squashfs-root2/
$(cd squashfs-root1; find -type f -exec sha256sum '{}' \; > ./../sha256sum1)
$(cd squashfs-root2; find -type f -exec sha256sum '{}' \; > ./../sha256sum2)
diff sha256sum1 sha256sum2 > d
cat d
```

For file metadata, e.g. timestamps:
```
rsync -n -a -i --delete squashfs-root1/ squashfs-root2/
```

Useful binary comparison tools:
- vbindiff
- diffoscope
