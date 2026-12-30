# Bourne 内核态独立发包 Sidecar 引擎 (`kernel/` -> 单模块 `bourne.ko`)

全系统 **单模块 `bourne.ko`、0 Livepatch、0 字符设备、0 `sk_buff`、0 原厂驱动改动、单环无 `comp_lock`** 架构（不依赖 `CONFIG_LIVEPATCH` 或 `CONFIG_XDP_SOCKETS`，不触碰全局 `rtnl_lock`，且对原厂网卡模块零硬依赖）。

---

## 整体架构图

```text
  Worker 0 / Container 0       Worker 1 / Container 1       Worker M / Container M
  bourne_open("eth0")          bourne_open("eth0")          bourne_open("eth0")
  ┌─────────────────────┐      ┌─────────────────────┐      ┌─────────────────────┐
  │ 私有 UMEM (8MB THP) │      │ 私有 UMEM (8MB THP) │      │ 私有 UMEM (8MB THP) │
  │ 单环 tx_descs[2048] │      │ 单环 tx_descs[2048] │      │ 单环 tx_descs[2048] │
  │ status: FREE/READY  │      │ status: FREE/READY  │      │ status: FREE/READY  │
  └──────────┬──────────┘      └──────────┬──────────┘      └──────────┬──────────┘
             │ 写 tx_descs[] = READY      │                            │
             │ 仅 NEED_WAKEUP 时 sendto() │                            │
═════════════╪════════════════════════════╪════════════════════════════╪═══════════ 用户态 / 内核态
             ▼                            ▼                            ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│  1. Socket 与 Channel 层 (`sock.c` + `include/uapi.h` ABI v3)                    │
│     • 容器原生 AF_INET (proto=253) 协议，免 /dev 挂载，兼容默认 AppArmor          │
│     • pin_user_pages_fast 锁页 + 1 次全池复用 DMA/物理地址映射                    │
│     • 自动穿透容器 macvlan 到底层真实网卡 + 源 MAC 防伪造校验 (mac_guard)          │
│     • 每 channel 独立状态位 (CH_OWNED / CH_KICKED)，无 comp_ring / 无 comp_lock   │
└─────────────────────────────────────────┬───────────────────────────────────────┘
                                          │ bourne_kick_ch()
                                          ▼
┌─────────────────────────────────────────────────────────────────────────────────┐
│  2. Per-NIC 队列池与动态数据面 (`pool.c` + `datapath.c`)                         │
│     • 首次 bind 懒创建 `bourne_dev_pool`，末个 channel 关闭自动拆池               │
│     • 动态 M:K 选队：粘滞亲和 -> 最小负载 / Power-of-Two Choices -> 拥塞实时迁移   │
│     • 唤醒：本核选队入 ready_list -> 异步 CSD IPI 通知目标 Sidecar 核 (无阻塞)     │
│                                                                                 │
│     ┌───────────────────────┐  ┌───────────────────────┐  ┌───────────────────┐ │
│     │ hwq[0] (CPU sidecar0) │  │ hwq[1] (CPU sidecar1) │..│ hwq[K-1] (CPU ...)│ │
│     │ • ready_list (DRR)    │  │ • ready_list (DRR)    │  │ • ready_list(DRR) │ │
│     │ • TX NAPI #0 (无锁)   │  │ • TX NAPI #1 (无锁)   │  │ • TX NAPI #(K-1)  │ │
│     │ • 钉核 25us hrtimer   │  │ • 钉核 25us hrtimer   │  │ • 钉核 25us timer │ │
│     │ • inflight FIFO       │  │ • inflight FIFO       │  │ • inflight FIFO   │ │
│     │   (ch*, slot)         │  │   (ch*, slot)         │  │   (ch*, slot)     │ │
│     │   -> 原位写 FREE      │  │   -> 原位写 FREE      │  │   -> 原位写 FREE  │ │
│     └───────────┬───────────┘  └───────────┬───────────┘  └─────────┬─────────┘ │
└─────────────────┼──────────────────────────┼────────────────────────┼───────────┘
                  │ 窄腰契约：`struct bourne_ops` (`bourne.h`)，传递 `struct bourne_pkt[]` (0 skb)
                  ▼                          ▼                        ▼
┌────────────────────────────┐ ┌────────────────────────────┐ ┌────────────────────────────┐
│ kernel/net/mlx5_core.c     │ │ kernel/net/i40e.c          │ │ kernel/net/virtio_net.c    │
│ • ConnectX-4/5/6/7         │ │ • Intel X710/XXV710/XL710  │ │ • KVM / QEMU virtio_net    │
│ • 默认 K = real_num_txq    │ │ • 从 pf->qp_pile 高位分配  │ │ • 默认共享活跃 sq[0..K-1]  │
│ • 独立固件 TIS+CQ+SQ+UAR   │ │ • 无需缩减 combined        │ │ • BTF 自动跳过 XSK 队列    │
│ • 无锁批量发包 + 轮询 CQE  │ │ • Fortville HMC + Head WB  │ │ • trylock + tx_reserve     │
└────────────────────────────┘ └────────────────────────────┘ └────────────────────────────┘
```

### 单环发包与无锁原位回收时序

```text
Worker 核 (用户态 + 轻唤醒)                         Sidecar 核 hwq[q]->cpu (TX NAPI 软中断)
─────────────────────────                         ────────────────────────────────────────
1. 检查 free_end - tx_prod >= n (不足则前向扫 status == FREE)
2. copy_and_csum64 写 UMEM[slot * 4096]
3. 填 tx_descs[slot]{addr,len,READY} + store_release(tx_prod)
4. smp_mb() 读 tx_flags:
   ├─ NEED_WAKEUP == 0 ──▶ 直接返回 (0 syscall)
   └─ NEED_WAKEUP == 1 ──▶ 0B sendto()
        ├─ 抢 CH_OWNED, 清 NEED_WAKEUP
        ├─ bourne_pick_hwq() 挑最闲 hwq[q]
        ├─ 挂入 hwq[q]->ready_list
        └─ 异步 CSD IPI ─────────────────────────▶ 5. bourne_hwq_csd_fn() -> napi_schedule_irqoff()
   (sendto 立即返回用户态)                         6. bourne_hwq_napi_poll():
                                                      ├─ 先 bourne_hwq_do_reap() 原位写 status = FREE
                                                      ├─ DRR 轮转 ready_list: 每 ch 最多 1 批 (256 包)
                                                      ├─ 遇满环/锁竞争 -> 主动把 ch 迁移到更闲 hwq[q']
                                                      ├─ 校验 + 预取 -> ops->xmit_batch() 敲一次门铃
                                                      ├─ 记录 (ch, slot) 入 hwq->inflight FIFO
                                                      ├─ 排空 ch 后 Dekker 屏障置 NEED_WAKEUP + 放 CH_OWNED
                                                      └─ 若仍有在途包 -> 启钉核 25us hrtimer 兜底回收
7. 后续 send/poll 扫到 status == FREE 复用槽位 ◀─── 8. reap 无锁原位 smp_store_release(&tx_descs[slot].status, FREE)
```

---

## 模块代码结构

| 文件 | 职责 |
| :--- | :--- |
| `kernel/main.c` | 模块入口/出口（`bourne_init`/`exit`）、模块参数（`pool_queues`/`tx_cpus`）与后端驱动注册表 |
| `kernel/pool.c` | Per-NIC Sidecar 队列池懒创建/拆池/释放、Sidecar CPU 分配与 `netdev` 状态通知监听 |
| `kernel/datapath.c` | 异步 CSD IPI 唤醒、钉核 `25 µs` `hrtimer`、动态 M:K 选队与拥塞迁移、零 `skb` 发包与无锁原位回收 |
| `kernel/sock.c` | 容器原生 `AF_INET proto 253` Socket 协议实现、Per-Worker Channel UMEM 锁页/DMA 映射与 `macvlan` 穿透 |
| `kernel/internal.h` | 内部核心结构体（`bourne_dev_pool`/`bourne_hwq`/`bourne_ch`/`bourne_sock`）与跨文件声明 |
| `kernel/bourne.h` | 内核核心层与网卡后端之间的窄腰契约（`struct bourne_ops`、`struct bourne_pkt`、`struct bourne_txq_config`） |
| `include/uapi.h` | 用户态 `libbourne` 与内核态共享的单环 Socket ABI（v3）与 `mmap` 内存布局 |
| `kernel/kcompat.h` / `btf.h` | Linux 5.4 ~ 7.x 跨版本兼容封装与运行时 BTF 偏移解析 |
| `kernel/net/{mlx5_core,i40e,virtio_net}.c` | 内置 3 个零改动原厂网卡机制后端（全部编入单模块 `bourne.ko`） |
| `kernel/Dockerfile` / `entrypoint.sh` | 极简 Sidecar 容器镜像，自动读取容器 `Cpus_allowed_list` 作为 `tx_cpus` 托管 `bourne.ko` |

---

## 模块参数

- `pool_queues`（默认 `0`）：单张网卡 Sidecar 池最大队列数上限（`0` 表示跟随后端默认值，最大 `64`）；
- `tx_cpus`（默认空）：Sidecar TX NAPI 绑核列表（例如 `tx_cpus=0,4,6` 或 `tx_cpus=0-7`；留空时自动取网卡所在 NUMA 节点的在线核）。

---

## 编译与启动

### 方式一：一键构建 Sidecar 容器镜像（推荐：自动 `clean` + 编译 `.ko` + 打入镜像）

```bash
# 一条命令自动 clean -> 编译最新 bourne_$(uname -r).ko -> 打进极简 bourne-sidecar 镜像
make -C kernel docker

# 前台启动 Sidecar 容器（直接看日志，Ctrl+C 退出时自动 rmmod bourne 并清理容器）
docker run --rm -it --name bourne-sidecar \
  --network host \
  --cpuset-cpus="0" \
  -e BOURNE_POOL_QUEUES=1 \
  --cap-add SYS_MODULE --cap-add NET_ADMIN \
  bourne-sidecar

# 后台启动 Sidecar 容器（直接复用容器自带 --cpuset-cpus，无需挂载 .ko 或内核源码）
docker run -d --name bourne-sidecar \
  --network host \
  --cpuset-cpus="0,4,6,8" \
  -e BOURNE_POOL_QUEUES=4 \
  --cap-add SYS_MODULE --cap-add NET_ADMIN \
  bourne-sidecar
```

### 方式二：宿主机直接编译加载

```bash
make -C kernel clean build
sudo -E make -C kernel install
# 或手动指定参数：
sudo insmod build/kernel/bourne_$(uname -r).ko tx_cpus=0,4,6 pool_queues=3
sudo insmod build/kernel/bourne_$(uname -r).ko tx_cpus=0 pool_queues=1
# 卸载：
sudo make -C kernel uninstall
```
