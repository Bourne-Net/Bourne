# Bourne Kernel Sidecar Container (`bourne.ko`)
#
# Always build via `make -C kernel docker`:
#   1. Runs `make -C kernel clean build` against the host kernel headers
#   2. Bakes the freshly compiled `bourne_$(uname -r).ko` into this minimal image
#
# Run (host network + container-owned CPUs; ZERO volume mounts required):
#   docker run -d --name bourne-sidecar \
#     --network host \
#     --cpuset-cpus="0,4,6,8" \
#     --cap-add SYS_MODULE --cap-add NET_ADMIN \
#     bourne-sidecar
#
# Optional env vars:
#   BOURNE_TX_CPUS      Override detected container cpuset (default: Cpus_allowed_list)
#   BOURNE_POOL_QUEUES  Cap per-NIC sidecar pool queues (default: 0 = backend default)
#   BOURNE_KO           Override .ko path inside container
#   BOURNE_KEEP_ON_EXIT Set to 1 to keep bourne.ko loaded when container stops

FROM ubuntu:26.04

ENV DEBIAN_FRONTEND=noninteractive \
    LANG=C.UTF-8 \
    LC_ALL=C.UTF-8

RUN apt-get update && apt-get install -y --no-install-recommends \
    ethtool \
    iproute2 \
    kmod \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/bourne
COPY entrypoint.sh /opt/bourne/entrypoint.sh
COPY bourne_*.ko /opt/bourne/
RUN chmod +x /opt/bourne/entrypoint.sh

ENTRYPOINT ["/opt/bourne/entrypoint.sh"]
