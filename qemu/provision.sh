#!/usr/bin/env bash
set -euo pipefail
root=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)
[[ $(uname -m) == aarch64 ]] || { echo 'Expected the ARM64 QEMU guest' >&2; exit 1; }
sudo apt-get -o APT::Update::Error-Mode=any update
sudo apt-get install -y --no-install-recommends "linux-headers-$(uname -r)" \
    cmake g++ make kmod python3 pahole curl libdrogon-dev libjsoncpp-dev libyaml-cpp-dev libyaml-dev \
    libsqlite3-dev libssl-dev libpq-dev libmariadb-dev libhiredis-dev uuid-dev zlib1g-dev libbrotli-dev
jobs=${JOBS:-2}
make -C "$root/kernel" -j "$jobs"
cmake -S "$root/userspace" -B "$root/build/cpp" -DCMAKE_BUILD_TYPE=Release
cmake --build "$root/build/cpp" -j "$jobs"
sudo "$root/deploy/install.sh" qemu
curl --fail --silent --retry 15 --retry-all-errors --retry-delay 2 http://127.0.0.1:8080/api/health
