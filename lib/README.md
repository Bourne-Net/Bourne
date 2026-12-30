# Bourne 用户态发送库 (`lib/`)

基于 C++20 实现的 **Per-Worker 独立 UMEM 单环零拷贝 UDP 发送库**，配对内核态 [`kernel/`](../kernel/README.md)（免字符设备的容器原生 `AF_INET` Sidecar TX 队列池引擎 + 零 Livepatch 网卡后端）工作。

每个 worker（线程、进程或容器）调用 `bourne_open(ifname)` 创建**完全独立的 `bourne_channel_t`**（独占私有 8 MiB 透明大页 UMEM、私有 `AF_INET proto 253` Socket、**单条 `mmap` 共享 TX Ring** 与私有 ARP 缓存），**用户态全程零锁、零 `comp_ring`、零空闲帧栈**。每条描述符自带 `status`（`FREE=0 / READY=1`），槽位 `i` 1:1 对应 `UMEM[i * 4096]`；内核 Sidecar 池发包完成后原位将 `status` 写回 `FREE`，无锁支持跨多硬件队列乱序完成。

## 核心设计

```text
Worker 0 / Container 0                      Worker M / Container M
  ch0 = bourne_open("eth0")                   chM = bourne_open("eth0")
  ┌────────────────────────────┐              ┌────────────────────────────┐
  │ 私有 UMEM (2048 * 4KB THP)  │              │ 私有 UMEM (2048 * 4KB THP)  │
  │ 单环 tx_descs[2048]         │              │ 单环 tx_descs[2048]         │
  │ slot i <-> UMEM[i*4096]    │              │ slot i <-> UMEM[i*4096]    │
  │ status: FREE(0) / READY(1) │              │ status: FREE(0) / READY(1) │
  └─────────────┬──────────────┘              └─────────────┬──────────────┘
                │ bourne_send(ch, frames, n)                │
                │  1. 前向扫描 status == FREE 推进 free_end │
                │  2. copy_and_csum64 写 UMEM[slot*4096]    │
                │  3. 填 desc{addr,len,READY} + tx_prod     │
                │  4. 仅 NEED_WAKEUP 置位时发 0B sendto()   │
════════════════╪═══════════════════════════════════════════╪════════════════
                ▼                                           ▼
   bourne.ko 内核态独立发包 Sidecar 池（M Channels -> K HWQs，动态选队 & 迁移）
     • 每条 hwq 配 1 个独立绑核 TX NAPI（异步 CSD IPI + 钉核 25us hrtimer）
     • 硬件完成后无锁原位写回 tx_descs[slot].status = FREE（零 comp_lock）
```

1. **Per-Worker 独立单环 + 1:1 UMEM 槽位映射（`lib/channel.h`）**：
   - `bourne_open(ifname)` 分配 `kFrames * 4096B`（默认 `2048 * 4KB = 8 MiB` = 4 个 2MB THP）的 UMEM 与 `2048` 槽位单环（ABI v3，见 [`../include/uapi.h`](../include/uapi.h)）。
   - 无 `comp_ring`、无 `free_frames_[]` 空闲栈：用户态仅维护单调水位指针 `free_end`，不足时顺扫 `descs[free_end & mask].status == FREE` 即可零拷贝复用槽位。
   - 若 `ifname` 为容器内的 `macvlan` 接口，内核 `bourne.ko` 自动穿透接入底层宿主机真实网卡的 Sidecar 队列池，并强制执行源 MAC 防伪造校验。
2. **单遍拷贝 + RFC 768 UDP L4 校验和 + 直写单环**：
   - `detail::copy_and_csum64()` 在拷贝 payload 到 UMEM 的同一遍遍历中完成 64 位反码求和，`build_udp_headers_csum()` 原地构造 42B `Eth + IPv4 + UDP` 头并写入完整 L3/L4 校验和（`0x0000` 映射为 `0xffff`）。
3. **Per-Channel `need_wakeup` 按需异步唤醒**：
   - 仅当内核置位 `BOURNE_RING_FLAG_NEED_WAKEUP`（或 `tx_cons` 停滞超 `200 µs`）时才调用 0 字节 `sendto(MSG_DONTWAIT)`，唤醒 Sidecar TX NAPI 异步发包；停止发包时可调用 `bourne_poll(ch)` 推进回收。

## 目录结构

- `../include/bourne.h`：对外 C/C++ 接口声明（`bourne_channel_t`、`bourne_frame_t`、`bourne_stats_t`、`bourne_open`、`bourne_send`、`bourne_poll`、`bourne_close`、`bourne_max_payload`、`bourne_get_stats`）。
- `../include/uapi.h`：用户态与内核态共享的单环 Socket ABI。
- `channel.h`：`Bourne::Channel` 单环完整实现（私有 UMEM、`AF_INET proto 253` 建链、单环 `mmap`、`copy_and_csum64` / `build_udp_headers`、Netlink/ARP 缓存与 `need_wakeup`）。
- `bourne.cc`：零 `libstdc++` 依赖的 C ABI 句柄封装实现（`posix_memalign` + placement new）。
- `test_bourne.cc`：单环乱序完成协议校验、IPv4 UDP L4 校验和验证与多 worker 独立 channel 并发发包测试。
- `Makefile`：构建静态库 `build/lib/libbourne.a` 与测试二进制 `build/lib/test_bourne`。

## 编译与测试

```bash
# 1. 构建并启动内核 Sidecar 容器
make -C kernel docker
docker run --rm -it --name bourne-sidecar --network host --cpuset-cpus="0" \
  -e BOURNE_POOL_QUEUES=1 --cap-add SYS_MODULE --cap-add NET_ADMIN bourne-sidecar

# 2. 编译用户态静态库 build/lib/libbourne.a 与测试程序 build/lib/test_bourne
make -C lib

# 3. 运行单元测试与指定网卡多 worker 独立 channel 并发发包验证
sudo ./build/lib/test_bourne enp4s0f1np1
```

## 使用示例

```cpp
#include "bourne.h"

bourne_channel_t *ch = bourne_open("eth0");
if (!ch) {
    // 处理错误（errno）
}

bourne_frame_t frames[16];
for (int i = 0; i < 16; ++i) {
    frames[i].data  = payload_buf[i];
    frames[i].len   = payload_len[i];
    frames[i].peer  = peer_addr;
    frames[i].local = local_addr;
}

ssize_t sent = bourne_send(ch, frames, 16);
if (sent == -EAGAIN) {
    bourne_poll(ch);
}

bourne_close(ch);
```
