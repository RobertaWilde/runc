#!/usr/bin/env bash
#
# End-to-end acceptance for runc container-exit cleanup completeness.
#
# Covers three abnormal exits:
#   1. SIGKILL to the container init (with an unreaped child zombie).
#   2. Kernel OOM kill under a memory limit.
#   3. Container initialization failure (missing user executable).
#
# For every case it checks that no process, zombie, cgroup, mount reference,
# runc state directory, or runc list entry remains. It also runs focused Go
# unit tests that inject cgroup cleanup failures and assert Destroy returns an
# error.
#
# This script must run as root (real cgroup v2 and mounts are required).
# Example:
#   sudo GO=/path/to/go ./tests/cleanup_completeness.sh
#
# In the WSL development environment this can be run from the host user as:
#   /mnt/c/Windows/System32/wsl.exe -u root -- bash \
#     /home/dev/feedback/uid63751/tests/cleanup_completeness.sh

set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

if [[ "${EUID:-$(id -u)}" -ne 0 ]]; then
	echo "cleanup acceptance must run as root (current euid=${EUID:-unknown})" >&2
	exit 77
fi

GO_BIN="${GO:-}"
if [[ -z "$GO_BIN" ]]; then
	if command -v go >/dev/null 2>&1; then
		GO_BIN="$(command -v go)"
	elif [[ -x /home/dev/tools/go1.27.1/bin/go ]]; then
		GO_BIN=/home/dev/tools/go1.27.1/bin/go
	else
		echo "go toolchain not found; set GO=/path/to/go" >&2
		exit 77
	fi
fi

RUN_TAG="${RUN_TAG:-$(date +%Y%m%d%H%M%S)-$$}"
WORK_ROOT="${WORK_ROOT:-/var/tmp/runc-cleanup-$RUN_TAG}"
STATE_ROOT="$WORK_ROOT/state"
LOG_DIR="$WORK_ROOT/logs"
BUNDLE_ROOT="$WORK_ROOT/bundles"
mkdir -p "$WORK_ROOT" "$STATE_ROOT" "$LOG_DIR" "$BUNDLE_ROOT" \
	"$WORK_ROOT/gocache" "$WORK_ROOT/tmp"

export GOTOOLCHAIN=local
export GOFLAGS="${GOFLAGS:--mod=vendor}"
export GOPROXY="${GOPROXY:-off}"
if [[ -z "${GOCACHE:-}" && -d /home/dev/.cache/runc-gocache ]]; then
	export GOCACHE=/home/dev/.cache/runc-gocache
else
	export GOCACHE="${GOCACHE:-$WORK_ROOT/gocache}"
fi
export GOTMPDIR="$WORK_ROOT/tmp"
export TMPDIR="$WORK_ROOT/tmp"
export RUN_TAG

RUNC="$WORK_ROOT/runc"
HELPER="$WORK_ROOT/cleanup-helper"

echo "==> Building runc and cleanup helper with $GO_BIN"
"$GO_BIN" build -buildvcs=false -o "$RUNC" "$REPO_ROOT"
CGO_ENABLED=0 "$GO_BIN" build -buildvcs=false -o "$HELPER" "$REPO_ROOT/tests/cleanup-accept"

PASS_COUNT=0
FAIL_COUNT=0

log() { printf '[%s] %s\n' "$(date +%H:%M:%S)" "$*"; }

fail_case() {
	local name="$1"
	echo "FAIL: $name" >&2
	FAIL_COUNT=$((FAIL_COUNT + 1))
}

write_config() {
	local bundle="$1" name="$2" mode="$3" memory_limit="${4:-}"
	local token="runc-cleanup-$RUN_TAG-$name"
	local mount_src="$WORK_ROOT/mount-src-$name"
	local cgroup_rel="runc-cleanup-$RUN_TAG-$name"
	mkdir -p "$bundle/rootfs/bin" "$bundle/rootfs/mnt/cleanup" "$mount_src"
	cp "$HELPER" "$bundle/rootfs/bin/cleanup-helper"
	echo "RESIDUE_TOKEN=$token" >"$mount_src/marker.txt"

	TOKEN="$token" MOUNT_SRC="$mount_src" CGROUP_REL="$cgroup_rel" MEMORY_LIMIT="$memory_limit" \
		BUNDLE_CONFIG="$bundle/config.json" MODE="$mode" NAME="$name" RUN_TAG="$RUN_TAG" \
		python3 - <<'PY'
import json
import os

mode = os.environ["MODE"]
name = os.environ["NAME"]
tag = os.environ["RUN_TAG"]
token = os.environ["TOKEN"]
mount_src = os.environ["MOUNT_SRC"]
cgroup_rel = os.environ["CGROUP_REL"]
memory_limit = os.environ["MEMORY_LIMIT"]

if mode == "missing":
    args = ["/bin/cleanup-missing", f"init-fail-{name}-{tag}"]
else:
    args = ["/bin/cleanup-helper", mode, f"{name}-{tag}"]

linux = {
    "namespaces": [
        {"type": "pid"},
        {"type": "mount"},
        {"type": "ipc"},
        {"type": "uts"},
        {"type": "cgroup"},
    ],
    "cgroupsPath": cgroup_rel,
    "resources": {},
}
if memory_limit:
    linux["resources"]["memory"] = {"limit": int(memory_limit)}
    # OCI memory.swap is the combined memory+swap limit. Setting it equal to
    # memory.limit makes the cgroup-v2 mapping write memory.swap.max=0, so the
    # OOM scenario cannot be postponed by host swap.
    linux["resources"]["memory"]["swap"] = int(memory_limit)

config = {
    "ociVersion": "1.3.0",
    "process": {
        "terminal": False,
        "user": {"uid": 0, "gid": 0},
        "args": args,
        "env": ["PATH=/bin:/usr/bin", f"CLEANUP_TOKEN={token}"],
        "cwd": "/",
    },
    "root": {"path": "rootfs", "readonly": False},
    "hostname": f"runc-cleanup-{name}",
    "mounts": [
        {"destination": "/proc", "type": "proc", "source": "proc",
         "options": ["nosuid", "noexec", "nodev"]},
        {"destination": "/mnt/cleanup", "type": "bind", "source": mount_src,
         "options": ["rbind", "rw"]},
        {"destination": "/mnt/tmp", "type": "tmpfs", "source": "tmpfs",
         "options": ["rw", "size=8m"]},
    ],
    "linux": linux,
}
with open(os.environ["BUNDLE_CONFIG"], "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2)
    f.write("\n")
PY

	echo "$token" >"$bundle/token"
	echo "$cgroup_rel" >"$bundle/cgroup-rel"
}

wait_for_status() {
	local id="$1" wanted="$2" timeout_ms="${3:-20000}"
	local elapsed=0
	while ((elapsed < timeout_ms)); do
		local status
		if status=$("$RUNC" --root "$STATE_ROOT" state "$id" 2>/dev/null |
			python3 -c 'import json,sys; print(json.load(sys.stdin).get("status",""))' 2>/dev/null); then
			if [[ "$status" == "$wanted" ]]; then
				return 0
			fi
		fi
		sleep 0.1
		elapsed=$((elapsed + 100))
	done
	return 1
}

assert_no_residue() {
	local name="$1" id="$2" bundle="$3" pid="${4:-0}"
	local token cgroup_rel failures=0
	token="$(cat "$bundle/token")"
	cgroup_rel="$(cat "$bundle/cgroup-rel")"

	if "$RUNC" --root "$STATE_ROOT" state "$id" >/dev/null 2>&1; then
		echo "  residual: runc state for $id still exists" >&2
		failures=$((failures + 1))
	fi
	if [[ -e "$STATE_ROOT/$id" ]]; then
		echo "  residual: state directory $STATE_ROOT/$id" >&2
		failures=$((failures + 1))
	fi
	if [[ -e "/sys/fs/cgroup/$cgroup_rel" ]]; then
		echo "  residual: cgroup /sys/fs/cgroup/$cgroup_rel" >&2
		find "/sys/fs/cgroup/$cgroup_rel" -maxdepth 2 -print >&2 || true
		failures=$((failures + 1))
	fi
	if find /sys/fs/cgroup -maxdepth 5 -name "*$RUN_TAG*" -print -quit 2>/dev/null | grep -q .; then
		echo "  residual: cgroup path containing $RUN_TAG" >&2
		find /sys/fs/cgroup -maxdepth 5 -name "*$RUN_TAG*" -print >&2 || true
		failures=$((failures + 1))
	fi

	local cgroup_proc_hits
	cgroup_proc_hits=$(grep -l "$cgroup_rel" /proc/[0-9]*/cgroup 2>/dev/null | wc -l)
	if ((cgroup_proc_hits != 0)); then
		echo "  residual: processes still in cgroup $cgroup_rel" >&2
		grep -H "$cgroup_rel" /proc/[0-9]*/cgroup 2>/dev/null | head -20 >&2 || true
		failures=$((failures + 1))
	fi

	local mount_hits
	mount_hits=$(grep -l "$token" /proc/[0-9]*/mountinfo 2>/dev/null | wc -l)
	if ((mount_hits != 0)); then
		echo "  residual: mount references to $token" >&2
		grep -H "$token" /proc/[0-9]*/mountinfo 2>/dev/null | head -20 >&2 || true
		failures=$((failures + 1))
	fi

	local zombie_hits
	zombie_hits=$(ps -eo pid,ppid,stat,args | awk -v token="$token" '$3 ~ /^Z/ && index($0, token) > 0 {print}' | wc -l)
	if ((zombie_hits != 0)); then
		echo "  residual: zombie process with token $token" >&2
		ps -eo pid,ppid,stat,args | awk -v token="$token" '$3 ~ /^Z/ && index($0, token) > 0 {print}' >&2 || true
		failures=$((failures + 1))
	fi

	if [[ "$pid" != "0" ]] && [[ -d "/proc/$pid" ]]; then
		if grep -qa "$token" "/proc/$pid/cmdline" 2>/dev/null ||
			grep -q "$cgroup_rel" "/proc/$pid/cgroup" 2>/dev/null; then
			echo "  residual: recorded init pid $pid still belongs to the container" >&2
			ps -p "$pid" -o pid,ppid,stat,args >&2 || true
			failures=$((failures + 1))
		fi
	fi

	if ((failures != 0)); then
		fail_case "$name"
		return 1
	fi
	log "PASS: $name has no process, zombie, cgroup, mount, or state residue"
	PASS_COUNT=$((PASS_COUNT + 1))
	return 0
}

run_detached_case() {
	local name="$1" mode="$2" memory_limit="${3:-}"
	local bundle="$BUNDLE_ROOT/$name"
	local id="cleanup-$RUN_TAG-$name"
	local start_log="$LOG_DIR/$name.start.log"
	local delete_log="$LOG_DIR/$name.delete.log"
	local pid_file="$WORK_ROOT/$name.pid"
	local scenario_failed=0

	write_config "$bundle" "$name" "$mode" "$memory_limit"
	log "[$name] starting detached container $id (mode=$mode)"
	if ! "$RUNC" --root "$STATE_ROOT" run --detach \
		--pid-file "$pid_file" --bundle "$bundle" "$id" >"$start_log" 2>&1; then
		echo "[$name] run failed; log:" >&2
		cat "$start_log" >&2 || true
		fail_case "$name start"
		return 1
	fi

	if ! wait_for_status "$id" running 10000; then
		echo "[$name] did not reach running; log:" >&2
		cat "$start_log" >&2 || true
		scenario_failed=1
	fi

	local pid=0
	if [[ -r "$pid_file" ]]; then
		pid="$(tr -d '[:space:]' <"$pid_file")"
	fi
	echo "$pid" >"$bundle/init-pid"
	log "[$name] init pid=$pid"

	case "$name" in
		kill9)
			if [[ "$pid" == "0" || ! -d "/proc/$pid" ]]; then
				echo "[$name] missing init pid $pid" >&2
				scenario_failed=1
			fi
			if [[ "$pid" != "0" && -d "/proc/$pid" ]]; then
				log "[$name] sending SIGKILL to init $pid"
				kill -9 "$pid"
				local waited=0
				while ((waited < 100)); do
					if ! kill -0 "$pid" 2>/dev/null; then break; fi
					sleep 0.1
					waited=$((waited + 1))
				done
			fi
			;;
		oom)
			log "[$name] waiting for kernel OOM kill"
			if ! wait_for_status "$id" stopped 30000; then
				echo "[$name] container did not stop after OOM workload; start log:" >&2
				cat "$start_log" >&2 || true
				scenario_failed=1
			fi
			local cgroup_rel oom_events
			cgroup_rel="$(cat "$bundle/cgroup-rel")"
			oom_events="$(cat "/sys/fs/cgroup/$cgroup_rel/memory.events" 2>/dev/null || true)"
			echo "[$name] memory.events: $oom_events"
			if ! awk '/^oom_kill / { killed = ($2 > 0 ? 1 : 0) } END { exit(killed ? 0 : 1) }' <<<"$oom_events"; then
				echo "[$name] kernel OOM kill was not observed" >&2
				scenario_failed=1
			fi
			;;
		*)
			echo "unknown detached case $name" >&2
			scenario_failed=1
			;;
	esac

	log "[$name] running runc delete --force"
	if ! "$RUNC" --root "$STATE_ROOT" delete --force "$id" >"$delete_log" 2>&1; then
		echo "[$name] runc delete failed; delete log:" >&2
		cat "$delete_log" >&2 || true
		echo "[$name] start log tail:" >&2
		tail -80 "$start_log" >&2 || true
		fail_case "$name delete"
		return 1
	fi

	if ! assert_no_residue "$name" "$id" "$bundle" "$pid"; then
		return 1
	fi
	if ((scenario_failed != 0)); then
		fail_case "$name scenario"
		return 1
	fi
}

run_init_failure_case() {
	local name="init-failure"
	local bundle="$BUNDLE_ROOT/$name"
	local id="cleanup-$RUN_TAG-$name"
	local run_log="$LOG_DIR/$name.run.log"

	write_config "$bundle" "$name" missing
	log "[$name] running foreground container with missing executable"
	set +e
	"$RUNC" --root "$STATE_ROOT" run --bundle "$bundle" "$id" >"$run_log" 2>&1
	local rc=$?
	set -e
	if [[ "$rc" -eq 0 ]]; then
		echo "[$name] expected runc run to fail, but it succeeded" >&2
		cat "$run_log" >&2 || true
		fail_case "$name expected failure"
		return 1
	fi
	if ! grep -q "cleanup-missing" "$run_log"; then
		echo "[$name] failure log does not mention missing init executable:" >&2
		cat "$run_log" >&2 || true
		fail_case "$name error cause"
		return 1
	fi

	assert_no_residue "$name" "$id" "$bundle" 0
}

run_detached_case kill9 zombie || true
run_detached_case oom oom 16777216 || true
run_init_failure_case || true

log "==> Running fault-injection unit tests (cleanup failures must be returned)"
"$GO_BIN" test "$REPO_ROOT/libcontainer" \
	-buildvcs=false \
	-run 'Test(RemoveContainerCgroupRetriesUntilGone|CleanupContainerResourcesFailureIsReportedAndStateKept|KillContainerCgroupProcessesReportsUndrainedPids|ReapChildZombies|PathIsWithin|UnmountMountsBelowAndVerify)' \
	-count=1

log "==> Acceptance workspace: $WORK_ROOT"
if ((FAIL_COUNT != 0)); then
	echo "ACCEPTANCE_FAILED: $FAIL_COUNT scenario(s) failed; logs in $LOG_DIR" >&2
	exit 1
fi
echo "ACCEPTANCE_PASS: 3 abnormal-exit scenarios and fault-injection checks passed"
echo "PASS_COUNT=$PASS_COUNT"
