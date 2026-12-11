#!/usr/bin/env bash
# Install the Linux x86-64 compilers for the Argent account, verifiers and validation replay.
set -euo pipefail
prefix=${1:?pass an installation directory}
mkdir -p "$prefix/bin"
prefix=$(cd "$prefix" && pwd)
install_release() {
    local binary=$1 project=$2 version=$3 digest=$4
    local archive="$binary-$version-x86_64-unknown-linux-gnu"
    curl --fail --location --silent --show-error --retry 3 \
        "https://github.com/$project/releases/download/$version/$archive.tar.gz" -o "$prefix/$archive.tar.gz"
    echo "$digest  $prefix/$archive.tar.gz" | sha256sum -c -
    tar -xzf "$prefix/$archive.tar.gz" -C "$prefix"
}
install_release scarb software-mansion/scarb v2.10.1 92a8790d070a6760f98784a26c3c86f7a8c163d5f77b661f8bb62bc82b6ff9c9
install_release scarb software-mansion/scarb v2.18.0 8e80c4017fed8047569247431fb52238f4c87e34808dfb4f475ed14bf0e9ad39
install_release starknet-foundry foundry-rs/starknet-foundry v0.59.0 cd0377defe199e397686e0803334d30138067988d594a079c20f8a3c621abbd4
install_release universal-sierra-compiler software-mansion/universal-sierra-compiler v2.9.0 c51bdb3fd5a544085c0b635de2431687f1decb224ff41a87be52f6afc518ab8a
for binary in "$prefix/scarb-v2.18.0-"*/bin/* "$prefix/starknet-foundry-"*/bin/* "$prefix/universal-sierra-compiler-"*/bin/*; do
    ln -sf "$binary" "$prefix/bin/"
done
ln -sf "$prefix/scarb-v2.10.1-x86_64-unknown-linux-gnu/bin/scarb" "$prefix/bin/scarb-argent"
