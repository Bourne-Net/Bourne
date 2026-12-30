#!/usr/bin/env bash
set -euo pipefail

APP_DIR="${BOURNE_APP_DIR:-/opt/bourne}"
KVER="${BOURNE_KVER:-$(uname -r)}"
KO="${BOURNE_KO:-${APP_DIR}/bourne_${KVER}.ko}"
POOL_QUEUES="${BOURNE_POOL_QUEUES:-0}"
KEEP_ON_EXIT="${BOURNE_KEEP_ON_EXIT:-0}"

log() {
    echo "[bourne-sidecar] $*"
}

die() {
    echo "[bourne-sidecar] ERROR: $*" >&2
    exit 1
}

# Read the CPU list granted to this container (works across Docker --cpuset-cpus,
# cgroup v1/v2, taskset, and Kubernetes Guaranteed pods).
detect_container_cpus() {
    awk -F':\t' '/^Cpus_allowed_list:/ { print $2; exit }' /proc/self/status
}

TX_CPUS="${BOURNE_TX_CPUS:-$(detect_container_cpus)}"
[[ -n "${TX_CPUS}" ]] || die "failed to detect container CPU set"
[[ -f "${KO}" ]] || die "kernel module not found at ${KO} (rebuild image with 'make -C kernel docker' for kernel ${KVER})"

if [[ -d /sys/module/bourne ]]; then
    log "unloading existing bourne module..."
    rmmod bourne || die "failed to unload existing bourne module (channels still open?)"
fi

log "loading ${KO} (tx_cpus=${TX_CPUS}, pool_queues=${POOL_QUEUES})"
insmod "${KO}" "tx_cpus=${TX_CPUS}" "pool_queues=${POOL_QUEUES}"

dmesg 2>/dev/null | grep -E 'bourne:' | tail -n 10 || true

cleanup() {
    log "received stop signal"
    if [[ "${KEEP_ON_EXIT}" != "1" && -d /sys/module/bourne ]]; then
        log "unloading bourne module..."
        rmmod bourne || log "warning: rmmod bourne failed (active channels may still be open)"
    fi
    exit 0
}

trap cleanup SIGTERM SIGINT

log "sidecar ready (holding container cpuset=${TX_CPUS} for bourne.ko TX NAPIs)"
while true; do
    sleep 3600 &
    wait $! || true
done
