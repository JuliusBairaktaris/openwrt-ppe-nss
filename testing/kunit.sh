#!/bin/bash
# kunit.sh <Linux tree> [cores]: the driver's tests on a PC, without any router
#
# Run it from the top of the OpenWrt tree. The Linux tree is a git checkout of the 6.18 stable release that OpenWrt uses
# (target/linux/generic/kernel-6.18), for example of version 6.18.71:
#   git clone --depth 1 -b v6.18.71 https://git.kernel.org/pub/scm/linux/kernel/git/stable/linux.git
# The script resets it when it ends. Needs gcc, make, python3, flex, bison, libelf,
# libssl and qemu-system-x86_64 with KVM and 3 GB of memory for the guest. The first run builds a kernel.
set -euo pipefail
O=$PWD/tmp/kunit
Q=drivers/net/ethernet/qualcomm/ppe_v1
W=$PWD/target/linux
L=$(realpath "${1:?the Linux tree}")
C=${2:-$(nproc)}
[ -d "$W/qualcommax/files/$Q" ] || { echo "run it from the top of the OpenWrt tree" >&2; exit 2; }
[ -z "$(git -C "$L" status --porcelain)" ] || { echo "$L has changes of yours, commit them first" >&2; exit 2; }
want=6.18$(sed -n 's/^LINUX_VERSION-6.18 = //p' "$W/generic/kernel-6.18")
have=$(make -s -C "$L" kernelversion)
[ "$have" = "$want" ] || { echo "$L is Linux $have, OpenWrt uses $want" >&2; exit 2; }

trap 'git -C "$L" checkout -q -- .; git -C "$L" clean -fdq' EXIT

# The kernel as OpenWrt builds it for qualcommax
for d in generic/files generic/backport-6.18 generic/pending-6.18 generic/hack-6.18 qualcommax/files qualcommax/patches-6.18; do
	case $d in */files) cp -r "$W/$d/." "$L/"; continue ;; esac
	for p in "$W/$d"/*.patch; do
		patch -d "$L" -s -p1 -E --no-backup-if-mismatch < "$p" || { echo "$p does not apply" >&2; exit 1; }
	done
done
# of_net.c names a property by a constant, which cannot be freed. Only the tests remove nodes.
sed -i 's/prop->name = "mac-address";/prop->name = kstrdup("mac-address", GFP_KERNEL);/' "$L/net/core/of_net.c"

mkdir -p "$O"
# These are numbers on newer kernels.
sed -E 's/^(CONFIG_BOOTPARAM_(SOFTLOCKUP|HUNG_TASK)_PANIC)=1/\1=y/' "$L/$Q/.kunitconfig" > "$O/ppe.kunitconfig"
cd "$L"
rc=0
python3 tools/testing/kunit/kunit.py run --arch=x86_64 --run_isolated=suite --qemu_args='-smp 4 -m 3G -mem-prealloc' \
	--timeout=5400 --jobs="$C" --build_dir="$O" --kunitconfig="$O/ppe.kunitconfig" 'qcom-ppe-v1*' | tee "$O/kunit.log" || rc=$?
if grep -aE 'WARNING: |BUG: |DMA-API: .*(error|warn|leak|not |exceed|disabl)|UBSAN: |possible recursive|circular locking' "$O/kunit.log"; then
	echo "the kernel complained during the tests, see $O/kunit.log" >&2
	exit 1
fi
exit $rc
