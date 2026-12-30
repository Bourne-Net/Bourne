# Bourne

Bourne 是面向用户态传输协议的高效 UDP 发送引擎：用户态库 `libbourne` 负责单环零拷贝封装，内核模块 `bourne.ko` 作为 Sidecar 发包池把报文直接交给网卡。

## 目录

```text
include/     对外头文件与用户态/内核共享 ABI
lib/         用户态静态库 libbourne
kernel/      内核模块 bourne.ko 与 Sidecar 镜像
```

- [`include/bourne.h`](include/bourne.h)：`bourne_open` / `bourne_send` / `bourne_poll` / `bourne_close`
- [`include/uapi.h`](include/uapi.h)：AF_INET proto 253 单环 ABI
- [`lib/`](lib/README.md)：Per-worker 独立 UMEM 发送库
- [`kernel/`](kernel/README.md)：容器原生 Sidecar TX 引擎与 mlx5 / i40e / virtio_net 后端

## 编译

```bash
make          # 同时编译 lib 与 kernel
make lib      # 产出 build/lib/libbourne.a 与 build/lib/test_bourne
make kernel   # 产出 build/kernel/bourne_$(uname -r).ko
```

加载内核模块需要对应内核的 headers，以及 root 权限：

```bash
sudo -E make -C kernel install
```

也可以构建 Sidecar 容器：

```bash
make -C kernel docker
docker run --rm -it --name bourne-sidecar --network host --cpuset-cpus="0" \
  -e BOURNE_POOL_QUEUES=1 --cap-add SYS_MODULE --cap-add NET_ADMIN bourne-sidecar
```

## 测试

先加载 `bourne.ko`，再对指定网卡跑用户态测试：

```bash
sudo ./build/lib/test_bourne enp4s0f1np1
```

## 使用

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

编译应用时加上 `-I/path/to/Bourne/include`，并链接 `build/lib/libbourne.a`。
