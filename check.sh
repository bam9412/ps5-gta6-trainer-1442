#!/usr/bin/env bash
# Run the host unit tests, then build the PS5 payload (needs PS5_PAYLOAD_SDK).
set -uo pipefail
cd "$(dirname "$0")"
fail=0
echo "== host syntax/logic test =="
if [ -f tests/test_host.c ]; then
  gcc -Wall -Wextra -Werror -std=gnu11 -O1 -I src -o tests/test_host tests/test_host.c && ./tests/test_host || fail=1
else
  echo "tests/test_host.c missing"; fail=1
fi
echo "== PS5 SDK build =="
./build.sh 2>&1 | tail -30
[ -f gta6-trainer-1442.elf ] || fail=1
exit $fail
