# cross-rs image for aarch64-unknown-linux-gnu (see Cross.toml).
#
# Debian bookworm: libpipewire-0.3-dev 0.3.65 / libspa-0.2-dev exist for arm64
# (cross's stock image is Ubuntu 20.04, which has neither, so the arm64 build died
# in libspa-sys from 0.6.0 through 0.9.4). glibc 2.36 = the floor of the binaries.
#
# cross mounts the host's Rust toolchain into the container and runs cargo in it;
# this image only has to provide the C/C++ cross toolchain, pkg-config for the
# arm64 sysroot, and the arm64 development libraries. The CARGO_TARGET_* / CC_* /
# PKG_CONFIG_* / BINDGEN_* variables below are what cross's own images set.
FROM debian:bookworm

RUN dpkg --add-architecture arm64 \
 && apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl git make cmake pkg-config \
      clang libclang-dev \
      gcc-aarch64-linux-gnu g++-aarch64-linux-gnu libc6-dev-arm64-cross \
      libx11-dev:arm64 libxext-dev:arm64 libxtst-dev:arm64 libxdamage-dev:arm64 \
      libxcb1-dev:arm64 libxkbcommon-dev:arm64 libwayland-dev:arm64 \
      libasound2-dev:arm64 \
      libpipewire-0.3-dev:arm64 libspa-0.2-dev:arm64 \
 && rm -rf /var/lib/apt/lists/*

ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
    CXX_aarch64_unknown_linux_gnu=aarch64-linux-gnu-g++ \
    AR_aarch64_unknown_linux_gnu=aarch64-linux-gnu-ar \
    PKG_CONFIG_ALLOW_CROSS=1 \
    PKG_CONFIG_PATH_aarch64_unknown_linux_gnu=/usr/lib/aarch64-linux-gnu/pkgconfig:/usr/share/pkgconfig \
    PKG_CONFIG_SYSROOT_DIR_aarch64_unknown_linux_gnu=/ \
    BINDGEN_EXTRA_CLANG_ARGS_aarch64_unknown_linux_gnu="--target=aarch64-linux-gnu -I/usr/include/aarch64-linux-gnu" \
    CROSS_SYSROOT=/
