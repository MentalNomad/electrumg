# Using the build scripts

The Linux AppImage build uses Docker. Windows candidates use the native
PowerShell builder; the legacy Wine entrypoint is disabled pending its runtime
update. macOS uses its native build environment.

Typically, the build flow is:

- build a docker image, based on debian
  - the apt sources mirror used is `snapshot.debian.org`
    - (except for the source tarball build, which is simple enough not to need this)
    - this helps with historical reproducibility
    - note that `snapshot.debian.org` is often slow and sometimes keeps timing out :/
      (see #8496)
      - a potential alternative would be `snapshot.notset.fr`, but that mirror is missing
        e.g. `binary-i386`, which is needed for the wine/windows build.
    - if you are just trying to build for yourself and don't need reproducibility,
      you can just switch back to the default debian apt sources mirror.
  - docker caches the build (locally), and so this step only needs to be rerun
    if we update the Dockerfile. This caching happens automatically and by default.
    - you can disable the caching by setting envvar `ELECBUILD_NOCACHE=1`. See below.
- create a docker container from the image, and build the final binary inside the container


## Notes about using Docker

- To install Docker:

    Follow the [official Docker Engine installation instructions](https://docs.docker.com/engine/install/ubuntu/)
    for the build host. The client and daemon must both be at least **29.9.2**,
    with Go **1.26.10**, **1.27.3** or a later fixed stable runtime. The desktop
    builder checks both before any Docker build operation. These minimums cover
    the registry/TLS fixes in the [Docker release notes](https://docs.docker.com/engine/release-notes/29/#2992).
    A corrected host CA bundle alone does not prove that the compiled Go runtime
    blocks the compromised intermediates.

    A separately managed local daemon can be selected through Docker's standard
    `DOCKER_HOST` and `DOCKER_CONFIG` variables; the scripts do not replace an
    installed service or copy credentials.

- To communicate with the docker daemon, the build scripts either need to be called via sudo,
  or the unix user on the host system (e.g. the user you run as) needs to be
  part of the `docker` group. i.e.:
  ```
  $ sudo usermod -aG docker ${USER}
  ```
  (and then reboot or similar for it to take effect)


## Environment variables

- `ELECBUILD_COMMIT`

    When unset or empty, we build directly from the local git clone. These builds
    are *not* reproducible.

    When non-empty, it should be set to a git ref. We will create a fresh git clone
    checked out at that reference in `/tmp/electrum_build/`, and build there.

- `ELECBUILD_NOCACHE=1`

    A non-empty value forces a rebuild of the docker image.

    Before we started using `snapshot.debian.org` for apt sources,
    setting this was necessary to properly test historical reproducibility.
    (we were version-pinning packages installed using `apt`, but it was not realistic to
     version-pin all transitive dependencies, and sometimes an update of those resulted in
     changes to our binary builds)

    I think setting this is no longer necessary for building reproducibly.

- `ELECBUILD_DOCKER_NETWORK`

    Optional network mode for the main AppImage builder image and container.
    For an isolated daemon without a managed bridge, `host` permits the trusted
    builder's pinned downloads without creating bridge/firewall rules. An empty
    value preserves Docker's default network. The cached Type2 runtime has its
    own upstream build script and is not covered by this setting.

