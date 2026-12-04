#!/bin/bash
#
# Check "criu cpuinfo dump" and "criu cpuinfo check" on aarch64,
# and the cpuinfo check of "criu restore --cpu-cap".
#
# Each case dumps the cpuinfo of this host, optionally edits the image
# with crit, and checks that "criu cpuinfo check" accepts or refuses it.

set -eu

# shellcheck source=test/others/env.sh
source ../env.sh

if [ "$(uname -m)" != "aarch64" ]; then
	echo "Skip: aarch64 only"
	exit 0
fi

WORK=$(mktemp -d)
SLEEP_PID=
trap '[ -z "$SLEEP_PID" ] || kill -9 "$SLEEP_PID" 2>/dev/null; rm -rf "$WORK"' EXIT

FAILED=0

# edit_image <dir> <python statements>
# Runs the statements with "e" bound to the first aarch64 entry and
# "img" bound to the whole decoded image of <dir>.
edit_image() {
	local dir=$1 edit=$2

	$CRIT decode -i "$dir/cpuinfo.img" -o "$WORK/cpuinfo.json"
	python3 - "$WORK/cpuinfo.json" "$edit" <<'EOF'
import json
import sys

path, edit = sys.argv[1], sys.argv[2]
with open(path) as f:
    img = json.load(f)
e = img["entries"][0]["aarch64_entry"][0]
exec(edit, {"e": e, "img": img})
with open(path, "w") as f:
    json.dump(img, f)
EOF
	$CRIT encode -i "$WORK/cpuinfo.json" -o "$dir/cpuinfo.img"
}

# check_result <name> <expect: pass|fail> <got: pass|fail> <log> <expected error or "">
# For an expected failure, the expected error must appear in the log.
check_result() {
	local name=$1 expect=$2 got=$3 log=$4 expected_error=$5

	if [ "$got" != "$expect" ]; then
		echo "FAIL: $name: expected $expect, got $got"
		cat "$log"
		FAILED=1
		return
	fi
	if [ -n "$expected_error" ] && ! grep -q "$expected_error" "$log"; then
		echo "FAIL: $name: no \"$expected_error\" in $log"
		cat "$log"
		FAILED=1
		return
	fi
	echo "PASS: $name"
}

# run_case <name> <expect: pass|fail> <edit statements or ""> <expected error or ""> [check options]
run_case() {
	local name=$1 expect=$2 edit=$3 expected_error=$4
	shift 4
	local dir="$WORK/$name" got=pass

	mkdir -p "$dir"
	if ! $CRIU cpuinfo dump -D "$dir" -o dump.log -v4; then
		echo "FAIL: $name: cpuinfo dump failed"
		cat "$dir/dump.log"
		FAILED=1
		return
	fi

	if [ -n "$edit" ]; then
		edit_image "$dir" "$edit"
	fi

	$CRIU cpuinfo check -D "$dir" -o check.log -v4 "$@" || got=fail
	check_result "$name" "$expect" "$got" "$dir/check.log" "$expected_error"
}

# wait_for_comm <pid> <comm>
# Until exec, a background child is still a copy of this bash.
wait_for_comm() {
	local pid=$1 comm=$2 i

	for i in $(seq 50); do
		if [ "$(cat "/proc/$pid/comm" 2>/dev/null)" = "$comm" ]; then
			return 0
		fi
		sleep 0.1
	done
	echo "Process $pid does not run $comm after $i tries"
	return 1
}

# restore_case <name> <expect: pass|fail> <edit statements or ""> <expected error or ""> \
#              <dump --cpu-cap value or ""> <restore --cpu-cap value>
# Dumps a process and restores it. An empty dump value dumps without --cpu-cap.
restore_case() {
	local name=$1 expect=$2 edit=$3 expected_error=$4 dump_cap=$5 restore_cap=$6
	local dir="$WORK/$name" got=pass
	local dump_opts=()

	if [ -n "$dump_cap" ]; then
		dump_opts=("--cpu-cap=$dump_cap")
	fi

	mkdir -p "$dir"
	setsid sleep 1000 </dev/null >/dev/null 2>&1 &
	SLEEP_PID=$!
	if ! wait_for_comm "$SLEEP_PID" sleep ||
		! $CRIU dump -t "$SLEEP_PID" -D "$dir" -o dump.log -v4 "${dump_opts[@]}"; then
		echo "FAIL: $name: dump failed"
		cat "$dir/dump.log" 2>/dev/null || true
		FAILED=1
		return
	fi

	if [ -n "$edit" ]; then
		edit_image "$dir" "$edit"
	fi

	$CRIU restore -D "$dir" -o restore.log -v4 -d "--cpu-cap=$restore_cap" || got=fail
	kill -9 "$SLEEP_PID" 2>/dev/null || true
	SLEEP_PID=
	check_result "$name" "$expect" "$got" "$dir/restore.log" "$expected_error"
}

# first_clear_hwcap0_bit: print the first clear bit of the host AT_HWCAP
# that the check does not ignore. IGNORED must stay in sync with
# ins_ignored_hwcap_mask in criu/arch/aarch64/cpu.c (EVTSTRM, CPUID).
first_clear_hwcap0_bit() {
	python3 - <<'EOF'
import struct

AT_HWCAP = 16
IGNORED = (2, 11)
with open("/proc/self/auxv", "rb") as f:
    data = f.read()
hwcap = 0
for i in range(0, len(data), 16):
    key, val = struct.unpack_from("<QQ", data, i)
    if key == AT_HWCAP:
        hwcap = val
for bit in range(64):
    if bit not in IGNORED and not hwcap & (1 << bit):
        print(bit)
        break
EOF
}

# Bits from <asm/hwcap.h>, as AARCH64_FEATURE_SVE / _SME in compel
HWCAP_SVE=$((1 << 22))
HWCAP2_SME=$((1 << 23))
ABSENT_HWCAP_BIT=$(first_clear_hwcap0_bit)
ADD_ABSENT_HWCAP="e['hwcap'][0] |= 1 << $ABSENT_HWCAP_BIT"
MISSING_HWCAP_ERR="required by image are not supported on host"

# The check accepts the image of this host.
run_case same-host pass "" ""
run_case same-host-strict pass "" "" --cpu-cap=cpu

# The check accepts an image with fewer hwcaps than the host,
# except with --cpu-cap=cpu.
run_case host-has-more pass 'e["hwcap"][0] = 0' ""
run_case host-has-more-strict fail 'e["hwcap"][0] = 0' "do not match host" --cpu-cap=cpu

# The check refuses an image with a hwcap that the host lacks.
run_case missing-hwcap fail "$ADD_ABSENT_HWCAP" "$MISSING_HWCAP_ERR"
run_case missing-hwcap-ins fail "$ADD_ABSENT_HWCAP" "$MISSING_HWCAP_ERR" --cpu-cap=ins
run_case missing-hwcap-word4 fail 'e["hwcap"].append(1)' "$MISSING_HWCAP_ERR" --cpu-cap=ins

# Listed --cpu-cap values are added to the default fpu,ins: --cpu-cap=fpu
# still checks instructions, --cpu-cap=fpu,^ins does not.
run_case missing-hwcap-fpu fail "$ADD_ABSENT_HWCAP" "$MISSING_HWCAP_ERR" --cpu-cap=fpu
run_case missing-hwcap-fpu-only pass "$ADD_ABSENT_HWCAP" "" --cpu-cap=fpu,^ins

# With the fpu check, SVE / SME in the image require SVE / SME on the host.
# A host with SVE accepts an image without SVE.
if grep -qw sve /proc/cpuinfo; then
	run_case no-sve-image pass "e['hwcap'][0] &= ~$HWCAP_SVE; e.pop('sve_vl_max', None)" "" --cpu-cap=fpu,^ins
else
	run_case sve-missing fail "e['hwcap'][0] |= $HWCAP_SVE" "FPU feature sve" --cpu-cap=fpu,^ins
fi
if ! grep -qw sme /proc/cpuinfo; then
	run_case sme-missing fail "e['hwcap'][1] |= $HWCAP2_SME" "FPU feature sme" --cpu-cap=fpu,^ins
fi

# With SVE / SME in the image, the check refuses an image without a vector
# length: the probe failed on the dump side, so the length is unknown.
if grep -qw sve /proc/cpuinfo; then
	run_case sve-vl-unknown fail "e.pop('sve_vl_max', None)" \
		"SVE vector length of image is unknown" --cpu-cap=fpu,^ins
fi
if grep -qw sme /proc/cpuinfo; then
	run_case sme-vl-unknown fail "e.pop('sme_vl_max', None)" \
		"SME vector length of image is unknown" --cpu-cap=fpu,^ins
fi

# With the fpu check, the check refuses an image with a different vector length.
# A vector length counts only with SVE / SME, so this needs them on the host.
if grep -qw sve /proc/cpuinfo; then
	run_case sve-vl-mismatch fail "e['sve_vl_max'] += 16" \
		"SVE vector length mismatch" --cpu-cap=fpu,^ins
fi
if grep -qw sme /proc/cpuinfo; then
	run_case sme-vl-mismatch fail "e['sme_vl_max'] += 16" \
		"SME vector length mismatch" --cpu-cap=fpu,^ins
fi

# On a host with SVE / SME, the dump records the maximum vector length:
# a non-zero multiple of 16 bytes.
for feature in sve sme; do
	if ! grep -qw "$feature" /proc/cpuinfo; then
		continue
	fi
	dir="$WORK/$feature-vl-recorded"
	mkdir -p "$dir"
	$CRIU cpuinfo dump -D "$dir" -o dump.log -v4
	got=pass
	$CRIT decode -i "$dir/cpuinfo.img" | python3 -c "
import json, sys
vl = json.load(sys.stdin)['entries'][0]['aarch64_entry'][0].get('${feature}_vl_max', 0)
print('${feature}_vl_max', vl)
sys.exit(0 if vl > 0 and vl % 16 == 0 else 1)
" >"$dir/vl.log" 2>&1 || got=fail
	check_result "$feature-vl-recorded" pass "$got" "$dir/vl.log" ""
done

# The check refuses a different CPU model only with --cpu-cap=cpu.
# This needs the CPU identity of the host: sysfs or MRS emulation.
if [ -r /sys/devices/system/cpu/cpu0/regs/identification/midr_el1 ] || grep -qw cpuid /proc/cpuinfo; then
	OTHER_PART='e["part"] = (e.get("part", 0) + 1) & 0xfff'
	run_case other-part-default pass "$OTHER_PART" ""
	run_case other-part-strict fail "$OTHER_PART" "of image is not present on host" --cpu-cap=cpu
	run_case extra-cpu-id-strict fail 'img["entries"][0]["aarch64_entry"].append(dict(e))' \
		"CPU identities do not match host" --cpu-cap=cpu
fi

# A user without root dumps the cpuinfo with --unprivileged and
# CAP_CHECKPOINT_RESTORE, as the live daemon does. Root accepts the image.
# Older setpriv does not know checkpoint_restore: --unprivileged also
# accepts CAP_SYS_ADMIN, so use that there.
UNPRIV_DIR="$WORK/unprivileged-dump"
mkdir -p "$UNPRIV_DIR"
chmod 755 "$WORK"
chown nobody "$UNPRIV_DIR"
UNPRIV_CAP=${UNPRIV_CAP:-checkpoint_restore}
if ! setpriv --inh-caps="+$UNPRIV_CAP" true 2>/dev/null; then
	UNPRIV_CAP=sys_admin
fi
echo "unprivileged-dump: using CAP_${UNPRIV_CAP^^}"
got=pass
setpriv --reuid=nobody --regid=nogroup --clear-groups \
	--inh-caps="+$UNPRIV_CAP" --ambient-caps="+$UNPRIV_CAP" \
	"$CRIU" cpuinfo dump --unprivileged -D "$UNPRIV_DIR" -o dump.log -v4 || got=fail
if [ "$got" = pass ]; then
	$CRIU cpuinfo check -D "$UNPRIV_DIR" -o check.log -v4 || got=fail
	check_result unprivileged-dump pass "$got" "$UNPRIV_DIR/check.log" ""
else
	check_result unprivileged-dump pass "$got" "$UNPRIV_DIR/dump.log" ""
fi

# The check refuses a directory without cpuinfo.
mkdir -p "$WORK/no-image"
got=pass
$CRIU cpuinfo check -D "$WORK/no-image" -o check.log -v4 || got=fail
check_result no-image fail "$got" "$WORK/no-image/check.log" "No cpuinfo image"

# The check refuses an image of another architecture, without an aarch64 entry.
run_case other-arch-image fail 'img["entries"][0] = {"s390_entry": [{"hwcap": [1, 0]}]}' \
	"No aarch64 related cpuinfo"

# Restore with --cpu-cap checks the cpuinfo image of the dump.
restore_case restore-same-host pass "" "" fpu,ins fpu,ins
restore_case restore-missing-hwcap fail "$ADD_ABSENT_HWCAP" "$MISSING_HWCAP_ERR" fpu,ins fpu,ins
restore_case restore-cap-none pass "$ADD_ABSENT_HWCAP" "" fpu,ins none

# Restore with --cpu-cap refuses a dump made without --cpu-cap.
restore_case restore-no-image fail "" "No cpuinfo image" "" fpu,ins

exit $FAILED
