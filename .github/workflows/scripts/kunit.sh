#!/bin/bash
# The KUnit suites of ppe_v1 on x86_64, for ../kunit.yml. Run it from the top of the tree.
#
# kunit.sh build <version> <tree> <image directory>
#	the kernel of that version with the patches of <tree>, and with the driver of this one
# kunit.sh run <version> <group> <image directory> <log directory>
#	each suite of a group in a guest of its own
# kunit.sh table <directory of log directories>
#	what has run, in Markdown
set -euo pipefail
export LC_ALL=C.UTF-8

Q=drivers/net/ethernet/qualcomm/ppe_v1
HERE=$PWD/.github/workflows/scripts

# The suites that take longest. All others are in the group "rest".
declare -A LONG=([l2]=l2 [shape]=shape [flow]='flow tc' [edma]='edma lane')

# guest <image> <log> <seconds> <kernel argument>...
guest() {
	local image=$1 log=$2 seconds=$3 ram
	shift 3

	# A write of the log to a busy disk would stop a core of the guest.
	ram=$(mktemp -p /dev/shm)
	timeout "$seconds" qemu-system-x86_64 -nodefaults -nographic -no-reboot -accel kvm -cpu max \
		-smp 2 -m 3G -mem-prealloc -bios qboot.rom -kernel "$image" -serial "file:$ram" \
		-append "console=ttyS0 panic=-1 no_timer_check kunit.enable=1 kunit_shutdown=reboot $*" ||
		echo "the guest ended with $?" >&2
	tr -d '\r' < "$ram" > "$log"
	rm -f "$ram"
}

# What is wrong in the log of a suite
look() {
	local log=$1 stamp='^(\[[ 0-9.]+\] )?'

	grep -aE -m 3 \
		-e "$stamp(WARNING|BUG|UBSAN): |Oops: |kernel BUG at|Kernel panic" \
		-e 'DMA-API: .*(error|warn|leak|not |exceed|disabl|out of memory)' \
		-e 'possible recursive|circular locking' "$log" || :
	grep -aE '^ {4}not ok ' "$log" | sed -E 's/^ *not ok [0-9]+ //' || :
	grep -qaE '^(not )?ok 1 ' "$log" || echo 'no end'
}

# Cases of a suite, and how often they passed, failed and were skipped with all parameters
count() {
	awk -v OFS='\t' '
		function run(line) {
			if (line ~ /^ *not ok /)
				fail++
			else if (line ~ /# SKIP/)
				skip++
			else
				pass++
		}
		/^        (not )?ok [0-9]+ / {
			run($0)
			runs++
			red += /^ *not /
		}
		/^    (not )?ok [0-9]+ / {
			cases++
			# It has no parameters, or went wrong outside of them.
			if (!runs || (/^ *not / && !red))
				run($0)
			runs = red = 0
		}
		END { print cases + 0, pass + 0, fail + 0, skip + 0 }' "$1"
}

build() {
	local version=$1 tree out own=$PWD/target/linux/qualcommax/files linux=$PWD/tmp/linux o=$PWD/tmp/kunit
	local release hash d p
	tree=$(realpath "$2")/target/linux
	mkdir -p "$3" "$linux" "$o"
	out=$(realpath "$3")

	release=$version$(sed -n "s/^LINUX_VERSION-$version = //p" "$tree/generic/kernel-$version")
	hash=$(sed -n "s/^LINUX_KERNEL_HASH-$release = //p" "$tree/generic/kernel-$version")
	curl -fsSL --retry 5 -o tmp/linux.tar.xz \
		"https://cdn.kernel.org/pub/linux/kernel/v${version%%.*}.x/linux-$release.tar.xz"
	echo "$hash  tmp/linux.tar.xz" | sha256sum -c -
	tar -xJf tmp/linux.tar.xz -C "$linux" --strip-components=1

	for d in generic/files generic/{backport,pending,hack}-"$version" \
		 qualcommax/files qualcommax/patches-"$version"; do
		case $d in */files) cp -r "$tree/$d/." "$linux/"; continue ;; esac
		for p in "$tree/$d"/*.patch; do
			patch -d "$linux" -s -p1 -E --no-backup-if-mismatch < "$p" ||
				{ echo "${p##*/} does not apply" >&2; return 1; }
		done
	done

	rm -rf "${linux:?}/$Q"
	for d in $Q drivers/net/pcs include/linux/soc/qcom; do
		mkdir -p "$linux/$d"
		cp -r "$own/$d/." "$linux/$d/"
	done
	if [ -e "$HERE/ppe_v1-$version.patch" ]; then
		patch -d "$linux" -p1 -F 0 --no-backup-if-mismatch < "$HERE/ppe_v1-$version.patch"
	fi
	# of_net.c names a property by a constant, which cannot be freed. Only the tests remove nodes.
	sed -i 's/prop->name = "mac-address";/prop->name = kstrdup("mac-address", GFP_KERNEL);/' \
		"$linux/net/core/of_net.c"

	cp "$linux/$Q/.kunitconfig" "$o/ppe.kunitconfig"
	# These are numbers on newer kernels.
	case $version in
	6.*) sed -i -E 's/^(CONFIG_BOOTPARAM_(SOFTLOCKUP|HUNG_TASK)_PANIC)=1/\1=y/' "$o/ppe.kunitconfig" ;;
	esac

	cd "$linux"
	python3 tools/testing/kunit/kunit.py config --arch=x86_64 --build_dir="$o" \
		--kunitconfig="$o/ppe.kunitconfig"
	# The kernel's own tools have warnings of theirs.
	make O="$o" ARCH=x86_64 -j"$(nproc)" prepare
	make -k O="$o" ARCH=x86_64 W=1 -j"$(nproc)" $Q/ drivers/net/pcs/pcs-qcom-uniphy.o 2>&1 |
		tee "$o/driver.log"
	if grep -qiE '(warning|error)( \(\w+\))?:' "$o/driver.log"; then
		echo 'the driver does not build without warnings' >&2
		return 1
	fi
	python3 tools/testing/kunit/kunit.py build --arch=x86_64 --build_dir="$o" \
		--kunitconfig="$o/ppe.kunitconfig" --jobs="$(nproc)"
	cp "$o/arch/x86/boot/bzImage" "$out/"

	guest "$out/bzImage" "$o/list.log" 300 'kunit.filter_glob=qcom-ppe-v1*' kunit.action=list
	sed -n 's/^\(qcom-ppe-v1[^.]*\)\..*/\1/p' "$o/list.log" | sort -u > "$out/suites"
	if [ ! -s "$out/suites" ]; then
		tail -n 40 "$o/list.log" >&2
		echo 'the kernel lists no suites' >&2
		return 1
	fi
	cat "$out/suites"
}

# The suites of a group that the kernel has
members() {
	local group=$1 list=$2 rest=() names

	if [ "$group" = rest ]; then
		rest=(-v)
		names=${LONG[*]}
	else
		names=${LONG[$group]}
	fi
	tr ' ' '\n' <<< "$names" | sed 's/^/qcom-ppe-v1-/' | grep -xF "${rest[@]}" -f - "$list"
}

run() {
	local version=$1 group=$2 image=$3 logs=$4 suites suite start why red=0

	mkdir -p "$logs"
	sed "s/^/$version\t/" "$image/suites" > "$logs/suites.tsv"
	: > "$logs/result.tsv"
	suites=$(members "$group" "$image/suites")
	for suite in $suites; do
		start=$SECONDS
		guest "$image/bzImage" "$logs/$suite.log" 7200 "kunit.filter_glob=$suite"
		why=$(look "$logs/$suite.log" | paste -sd ';' | sed 's/;/; /g')
		printf '%s\t%s\t%s\t%s\t%s\n' "$version" "$suite" "$(count "$logs/$suite.log")" \
			$((SECONDS - start)) "$why" | tee -a "$logs/result.tsv"
		if [ -n "$why" ]; then
			red=1
			echo "::error title=$suite on $version::$why"
			grep -aE -B 12 -m 20 '^ {4,}not ok ' "$logs/$suite.log" || tail -n 60 "$logs/$suite.log"
		fi
	done

	return $red
}

table() {
	local dir=$1

	echo '| kernel | suite | cases | passed | failed | skipped | seconds | |'
	echo '|---|---|--:|--:|--:|--:|--:|---|'
	# A suite that is in the kernel and has no result is a failure as well.
	sort -u "$dir"/*/suites.tsv | awk -F '\t' -v OFS=' | ' '
		results {
			row[$1, $2] = $3 OFS $4 OFS $5 OFS $6 OFS $7 OFS $8
			for (i = 3; i <= 7; i++)
				sum[$1, i] += $i
			if ($8 != "")
				red = 1
			next
		}
		!(($1, $2) in row) {
			row[$1, $2] = "0 | 0 | 0 | 0 | 0 | has not run"
			red = 1
		}
		{
			print "| " $1, $2, row[$1, $2] " |"
			if (!seen[$1]++)
				kernel[++kernels] = $1
			suites[$1]++
		}
		END {
			for (i = 1; i <= kernels; i++) {
				k = kernel[i]
				print "| " k, "**" suites[k] " suites**", sum[k, 3] + 0, sum[k, 4] + 0,
				      sum[k, 5] + 0, sum[k, 6] + 0, sum[k, 7] + 0, " |"
			}
			exit (!kernels || red)
		}' results=1 <(cat "$dir"/*/result.tsv) results=0 -
}

case ${1:-} in
build | run | table) "$@" ;;
*)
	sed -n '2,/^set /{/^#/p}' "$0" >&2
	exit 2
	;;
esac
