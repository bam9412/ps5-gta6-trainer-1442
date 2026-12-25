#!/usr/bin/env bash
# Build gta6-trainer-1442.elf with ps5-payload-sdk.
# Set PS5_PAYLOAD_SDK to your installed ps5-payload-sdk folder, for example:
#   PS5_PAYLOAD_SDK=$HOME/ps5-payload-sdk/install ./build.sh
set -euo pipefail
cd "$(dirname "$0")"

if [ -z "${PS5_PAYLOAD_SDK:-}" ]; then
  echo "PS5_PAYLOAD_SDK is not set. Point it at your ps5-payload-sdk install." >&2
  exit 1
fi

make clean >/dev/null
make
