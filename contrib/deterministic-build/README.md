# Notes

The frozen dependency lists in this folder are *generated* files.

- Starting from `contrib/requirements/requirements*.txt`,
- we use the `contrib/freeze_packages.sh` script,
- to generate `contrib/deterministic-build/requirements*.txt`.

The source files list direct dependencies with loose version requirements,
while the output files list all transitive dependencies with exact version+hash pins.

The build scripts only use these hash pinned requirement files.

The pure-Python dnspython universal wheel is an explicit exception to the
source-only build preference. Its patched releases use a Rust build backend;
the hash-pinned wheel contains Python source and avoids adding that toolchain
to all desktop builders. `freeze_packages.sh` retains both wheel and source
hashes for this package.

dnspython 2.9's DNSSEC operations require `cryptography` 50.0.2 or newer.
The pinned cryptography source distribution, Linux manylinux2014 wheel, and
Windows x86-64 wheel are hash-checked. PyPI no longer publishes an x86_64 macOS
wheel, so the macOS builder compiles the pinned source distribution using Rust
and OpenSSL 3.5.9.
