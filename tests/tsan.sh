#!/bin/sh
# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: MIT
#
# Runs the ctest suite of a ThreadSanitizer build: tests/tsan.sh <build-dir>.
#
# A TSan binary cannot start on a kernel whose mmap ASLR entropy is above
# what TSan's memory layout allows (vm.mmap_rnd_bits = 32 on current Ubuntu
# and Debian kernels): it dies with "unexpected memory mapping". This script
# tries a trivial TSan probe first, then the probe under `setarch -R` (ASLR
# off for that process; refused inside `docker build`'s default seccomp
# profile). If neither runs, TSAN=required fails the run and anything else
# skips it out loud. CI lowers vm.mmap_rnd_bits to 28 and passes
# TSAN=required, so CI never skips.
set -u
build="$1"
here="$(cd "$(dirname "$0")" && pwd)"
probe_dir="$(mktemp -d)"
printf 'int main(void) { return 0; }\n' > "$probe_dir/probe.c"
cc -fsanitize=thread "$probe_dir/probe.c" -o "$probe_dir/probe" || { echo "tsan.sh: cannot build a TSan probe"; exit 1; }
prefix=""
if "$probe_dir/probe" > /dev/null 2>&1; then
  prefix=""
elif setarch "$(uname -m)" -R "$probe_dir/probe" > /dev/null 2>&1; then
  prefix="setarch $(uname -m) -R"
else
  rm -rf "$probe_dir"
  why="TSan cannot run here: this kernel's ASLR entropy (vm.mmap_rnd_bits) is too high for TSan and setarch -R is not permitted"
  if [ "${TSAN:-auto}" = "required" ]; then
    echo "tsan.sh: $why (TSAN=required)"
    exit 1
  fi
  echo "tsan.sh: TSan SKIPPED. $why. Lower vm.mmap_rnd_bits to 28, or run the image with --security-opt seccomp=unconfined."
  exit 0
fi
rm -rf "$probe_dir"
TSAN_OPTIONS="halt_on_error=1 exitcode=66 second_deadlock_stack=1 suppressions=$here/tsan.supp"
export TSAN_OPTIONS
echo "tsan.sh: running the suite under ThreadSanitizer${prefix:+ ($prefix)}"
$prefix ctest --test-dir "$build" --output-on-failure
