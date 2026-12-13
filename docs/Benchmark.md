# libatbus 节点层完整协议栈性能压测报告

- **测试日期**：2026-12-12 至 2026-12-13
- **源码版本**：libatbus `4d71928`（协议版本 6）。测试完成后对共享内存通道写入超时保护的修改不包含在本报告的数据中，见 4.4 节。`snappy@default` 的数据为后补：各平台用 `4c0691c`（只比 `4d71928` 多出上述修改和压测工具的 snappy 支持）单独构建并单独运行，没有补测 `shm://` 和重复轮，见 4.3.4 节
- **协议栈范围**：`atbus::node` v2 完整协议栈（帧封装 + Protobuf + 握手 + X25519 密钥交换 + 加密 + 压缩）
- **测试形态**：本机回环单向满载吞吐测试（TCP 与共享内存 `shm://`），包含单对基线（1 发 1 收）与多节点汇聚（最多 1000 节点，999 发 1 收）

本报告衡量 `atbus::node` 在完整协议栈开启时的单核处理上限、不同加密与压缩组合的开销、共享内存通道收益、内存分配器影响，以及单接收节点在多连接并发下的扩展表现。流通道的帧校验使用负载 XXH3-64 的低 32 位，`mem://` 与 `shm://` 通道使用完整的 XXH3-64 校验值。

---

## 1. 核心结论与配置建议

### 1.1 关键数据速览（无加密无压缩）

下表列出单核满载下的典型实测上限（`1 KB = 1024 B`，`1 MB = 1024 KB`，`1 GB = 1024 MB`）：

| 场景 | 通道 | 分配器 | 200B QPS / 吞吐量 | 1KB QPS / 吞吐量 | 64KB QPS / 吞吐量 | 300KB QPS / 吞吐量 |
|---|---|---|---:|---:|---:|---:|
| Linux（单对） | TCP | mimalloc | 3.96M / 755.9 MB/s | 2.51M / 2.39 GB/s | 92.2K / 5.63 GB/s | 24.8K / 7.09 GB/s |
| WSL2（单对） | TCP | mimalloc | 4.40M / 839.6 MB/s | 2.02M / 1.93 GB/s | 65.1K / 3.97 GB/s | 14.4K / 4.13 GB/s |
| WSL2（单对） | TCP | glibc | 4.01M / 765.2 MB/s | 1.63M / 1.55 GB/s | 23.1K / 1.41 GB/s | 4.9K / 1.41 GB/s |
| Windows（单对） | TCP | MSVC CRT | 1.16M / 220.7 MB/s | 220.5K / 215.4 MB/s | 7.9K / 496.7 MB/s | 2.8K / 825.9 MB/s |
| Linux（单对） | `shm://` | mimalloc | 2.90M / 553.9 MB/s | 2.26M / 2.16 GB/s | 158.3K / 9.66 GB/s | 23.0K / 6.58 GB/s |
| Windows（单对） | `shm://` | MSVC CRT | 1.02M / 193.7 MB/s | 1.07M / 1.02 GB/s | 61.8K / 3.77 GB/s | 16.4K / 4.69 GB/s |
| Linux（1000 节点汇聚） | TCP | mimalloc | 4.09M / 779.5 MB/s | 1.97M / 1.88 GB/s | 150.2K / 4.58 GB/s（32KB） | 18.5K / 5.29 GB/s |

### 1.2 主要发现

1. **单接收节点的处理上限由单个 CPU 核心决定。** Linux TCP 无加密无压缩时，单个接收节点在 200B 小包下可达 3.96M QPS（755.9 MB/s），1KB 下可达 2.51M QPS（2.39 GB/s），300KB 大包下可达 24.8K QPS（7.09 GB/s）。小包高 QPS 受益于协议栈对 `<= 64KB` 消息的合并发送。发送节点从 2 个增至 1000 个时，200B 和 256B 小包的接收端 QPS 基本不变（200B 在 3.95M–4.11M 之间）；1KB、32KB 和 300KB 随连接数增加逐步下降，1000 节点时比 2 节点分别低 24%、15% 和 28%。全部 576 组多节点测试中接收端 CPU 均占满单核（99.6%–100%）。
2. **不压缩的大包场景下 mimalloc 收益明确，其余场景没有一致优势。** 在 WSL2 同机对照中，mimalloc 把无加密无压缩的 64KB 吞吐从 glibc 的 1.41–1.82 GB/s（两轮）提升到 3.97 GB/s，300KB 从 1.41–1.62 GB/s 提升到 4.13 GB/s；`aes-128-gcm` 在这两档提升 125%–198%。开启压缩后差异明显变小，与 glibc 重复轮相比各包长的中位差异在 11% 以内。以 glibc 首轮数据计 mimalloc 在 97/110 组更快，以重复轮计只有 62/110。代价是接收端峰值内存增加 6.0–8.1 MB。
3. **同分配器下 WSL2 与 Linux 的吞吐处于同一量级。** 两侧均启用 mimalloc 时，110 组测试的 WSL2/Linux 吞吐比值中位数为 116%，101 组落在 70%–130% 之间，WSL2 仍可用于日常开发与回归压测，但单次运行的波动比独立 Linux 大（见 3.3 节）。偏离最远的是无加密无压缩的 8KB 档：WSL2 为 1.36 GB/s，只有 Linux（3.24 GB/s）的 42%，且与分配器和是否压缩无关，原因尚未定位。两台机器的 CPU 不同，这些比值只用于判断量级。
4. **Windows 原生 TCP 回环明显慢于 Linux，同机通信应优先考虑共享内存。** Windows TCP 无加密无压缩的吞吐只有 Linux 的 9%–30%（110 组比值中位数 38.1%），瓶颈在每次收发的系统调用开销。切换到 `shm://` 后 Windows 在 1KB 及以上达到 TCP 的 4.1–7.8 倍，200B 仍比 TCP 慢 12%。在 Linux 上，`shm://` 只在 8KB 和 64KB 快于 TCP（2.15 倍和 1.72 倍），200B、1KB 和 300KB 反而比 TCP 慢 7%–27%；WSL2（glibc）在 1KB 及以上达到首轮 TCP 数据的 1.20–5.88 倍。同时每个共享内存段默认映射 256 MB，两端进程峰值 RSS 会升至约 270 MB（TCP 为 11–40 MB）。
5. **加密开销因平台和算法而异。** Linux 上（支持 AES-NI）AES-GCM 在大包上损耗较小：64KB 档明文 5.63 GB/s，开启 `aes-128-gcm` / `aes-256-gcm` 后为 4.66–4.79 GB/s（-15% 到 -17%）；300KB 档为 5.05–5.18 GB/s（-27% 到 -29%）。200B 小包因每包固定加解密开销占比高，吞吐只有明文的 42%–43%。128 / 192 / 256 三种密钥长度在多数档位相差 1%–4%，按安全规范选型即可。`chacha20-poly1305-ietf` 在 Linux 64KB 下为 1.84 GB/s（明文的 33%），适合无 AES-NI 环境。裸 `chacha20` 吞吐低且没有认证标签，不要选用（Linux 上只有明文的 1%–8%，Windows 上也不超过明文的 96%）。Windows TCP 上 AES-GCM 在 8KB 及以上只有明文的 10%–26%，反而慢于 `chacha20-poly1305-ietf`（15%–47%），原因尚未定位。
6. **内网高带宽环境下不建议默认开启压缩，同时开压缩和加密时额外加密开销很低。** 协议栈在消息体 `>= 1024B` 时才执行压缩（200B 不压缩，压缩有字典，包体过小很可能反而不如不压缩），且按**先压缩、再加密**的顺序处理。千兆级以上的本机或内网环境下，压缩消耗的 CPU 会拉低单核吞吐（Linux 64KB 明文 5.63 GB/s，lz4 约 1.34 GB/s，zstd 约 539–544 MB/s）。`lz4@fast` 与 `lz4@default` 的压缩率（约 38%–56%）和速度几乎一致；`zstd@high-ratio` 的压缩率（约 21%–33%）高于 `zstd@default`（约 23%–35%）且速度相近。由于加密只作用于压缩后的较小数据，在 Linux 64KB 下 `lz4@default`（1.34 GB/s）叠加 `aes-128-gcm` 后为 1.32 GB/s（仅降 1.9%），叠加 `chacha20-poly1305-ietf` 后为 1.12 GB/s（降 16.8%）。后补的 `snappy@default` 压缩率略低于 `lz4@default`（约 36%–51% 对 38%–56%），Linux 上的吞吐在 1KB–64KB 下比 `lz4@default` 低 7%–18%，300KB 下高 17%，是 `zstd@default` 的 2.1–4.5 倍（单对时 snappy 已受限于接收端解压，见 4.5.2 节）。
7. **多节点汇聚时压缩瓶颈从发送端转移到接收端，但压缩组合仍低于无压缩。** 单发单收时，lz4 和 zstd 的发送端先打满单核；发送节点增至 10 个以上后，多核并行压缩不再受限，接收端成为唯一瓶颈，聚合吞吐明显抬升并在此后保持平稳（如 300KB `lz4@fast` 从 2 节点的 3.4K 升至 10 节点的 13.3K）。但接收端解压同样只占用单核，1000 节点下压缩组合低于无加密无压缩：300KB 档 lz4 为 11.7K–11.9K QPS（约 3.4 GB/s），无压缩为 18.5K QPS（5.29 GB/s）；`zstd@default` 在 1KB 为 307.9K，无压缩为 1.97M。后补的 `snappy@default` 是例外：接收端解压 snappy 的单核上限与单个发送端的压缩速度相当，聚合 QPS 不随发送端数量抬升，1000 节点下 1KB 及以上都低于 `lz4@default`，32KB 和 300KB 档也低于 `zstd@default`（见 4.5.2 节）。非压缩组合的 1KB、32KB 和 300KB 档随连接数增加出现下降，原因尚未定位（见 5.2 节）。

> [!IMPORTANT]
> **设计说明与运行注意事项**
> 1. **共享内存通道（`shm://`）按设计不启用加密与压缩。** 共享内存只用于本机进程间高性能通信，不需要考虑跨网传输加密，也避免多消耗一次压缩和解压开销。因此即使配置了加密或压缩参数，shm 数据通道仍按明文无压缩传输（三平台共 315 组带加密或压缩参数的测试协商结果均为 `none/none`，实测速率与明文相当）。若本机通信仍有加密要求，请改用 TCP。另外，本轮发现该通道的写入超时保护（原默认 4ms）会在发送端被调度走时丢弃正在写入的消息，测试后已把默认超时调到 1000ms，详见 4.4 节。
> 2. **1000 节点满载时接收端事件循环会被长时间占住。** 1000 节点的 144 组测试全部稳定跑完，接收端峰值 RSS 最高 348.2 MB，系统可用内存始终在 3350 MB 以上；但其中 129 组出现过超过 1.5 秒的单次采样间隔，最长 15.6 秒。这是因为单次 `poll()` 会持续处理各连接上已到达的数据后再返回事件循环。虽然按实际时间折算 QPS 不受影响，但满载期间同线程上的定时器会被推迟同等时长。

### 1.3 典型部署场景配置建议

| 使用场景 | 推荐通道 | 推荐加密 | 推荐压缩 | 分配器 / 构建建议 | 说明 |
|---|---|---|---|---|---|
| Linux 跨机内网（万兆/千兆） | TCP | 按安全要求选 `aes-128-gcm` 或 `aes-256-gcm` | 关闭（`none`） | 大包高频场景用 `LD_PRELOAD` 加载 mimalloc；优先静态链接 libatbus | AES-GCM 在 64KB 档吞吐为明文的 83%–85%，300KB 档约 71%–73%；高带宽下压缩会浪费 CPU |
| 跨机房 / 带宽受限网络 | TCP | `aes-128-gcm` / `aes-256-gcm`（无 AES-NI 时选 `chacha20-poly1305-ietf`） | 偏低延迟选 `lz4@default`；偏高压缩率选 `zstd@high-ratio` | Linux 大包场景建议启用 mimalloc | 先压缩再加密，lz4 叠加 AES-GCM 后吞吐变化在 5% 以内；`snappy@default` 的压缩率比 `lz4@default` 好 2.0–7.4 个百分点，但只有单对的 300KB 档快于 lz4，多发送端下各档都更慢（见 4.3.4、4.5.2 节） |
| Linux 同机进程间通信（无加密要求） | 8KB–64KB 消息用 `shm://`；小包和大包为主用 TCP | 关闭（shm 按设计不加密） | 关闭（shm 按设计不压缩） | 注意每段默认占用 256 MB 共享内存 | 8KB 和 64KB 吞吐为 TCP 的 2.15 倍和 1.72 倍；200B、1KB 和 300KB 下 TCP 更快 |
| Windows 同机进程间通信（无加密要求） | `shm://` | 关闭（shm 按设计不加密） | 关闭（shm 按设计不压缩） | 无需管理员权限；非管理员创建的映射位于会话命名空间，只能被同一会话的进程打开 | 1KB 及以上吞吐为 TCP 的 4.1–7.8 倍（1.02–4.69 GB/s） |
| 任意平台生产环境 | — | 禁用裸 `chacha20` | — | 数据只与同一构建方式（静态库或动态库）的结果比较 | 裸 `chacha20` 吞吐低且没有认证标签（Linux 上不足明文的 8%）；批量脚本的说明中指出动态库构建与静态库构建在小包 QPS 上约有 20% 差异 |

---

## 2. 测试范围与环境

### 2.1 测试矩阵总览

| 测试组 | 拓扑与通道 | 组合配置 | 包长档位 | 平台 | 单组时长 | 有效组数 |
|---|---|---|---|---:|---:|---|
| 单对基线（TCP） | 1 发 1 收，ctrl + data 双连接 | 26 种（6 加密 + 5 压缩 + 15 压缩×加密） | 200B、1KB、8KB、64KB、300KB | Linux / WSL2 / Windows | 15s | 各 130 / 130 |
| 分配器对照（TCP） | 同上 | 同上 26 种 | 同上 5 档 | WSL2（mimalloc vs glibc） | 15s | 130 / 130 |
| 单对基线（`shm://`） | TCP 控制 + 单向 shm 数据（256 MB） | 22 种，不含后补的 snappy（shm 按设计不加密不压缩，见 4.4 节） | 同上 5 档 | Linux / WSL2 / Windows | 15s | 各 110 / 110 |
| 多节点互联（TCP） | 1 收 + (N-1) 发，星型，N = 2 / 10 / 100 / 1000 | 24 种（无加密无压缩 + 5 压缩 + 3 加密 + 15 压缩×加密） | 200B、256B、1KB、8KB、32KB、300KB | Linux（mimalloc） | 10s | 576 / 576（含 2 组重跑） |

Windows 上裸 `chacha20` 的 15 组由补入 libsodium 的构建测得，其余 105 组来自未带 libsodium 的同一份源码的构建，两者只在这一种算法上不同（见 6.2 节）；后补的 snappy 25 组来自 `4c0691c` 的另一次构建，这些组合不使用裸 `chacha20`，不受 libsodium 影响。另外，`shm://` 矩阵中有 6 组接收端收到的消息少于发送端（Windows 5 组、WSL2 1 组），原因见 4.4 节。

组合明细说明：
- **仅加密（6 组，无压缩）**：`none`、`aes-128-gcm`、`aes-192-gcm`、`aes-256-gcm`、`chacha20`、`chacha20-poly1305-ietf`。多节点测试去掉了 `aes-192-gcm` 和裸 `chacha20`。
- **仅压缩（5 组，无加密）**：`lz4@fast`、`lz4@default`、`zstd@default`（对应协议等级 `BALANCED`，zstd level 3）、`zstd@high-ratio`（level 6）、`snappy@default`（snappy 只有一种配置，各协议等级都按默认级别处理）。
- **压缩 + 加密（15 组）**：上述 5 种压缩 × `aes-128-gcm` / `aes-256-gcm` / `chacha20-poly1305-ietf`。
- **压缩触发阈值**：协议栈 `_allow_compress` 要求数据消息体 `>= 1024B` 才压缩——压缩算法存在字典等固定开销，包体过小压缩后往往反而不如不压缩。因此 **200B 和 256B 档实际均不压缩**，其压缩组结果等同于同加密算法下不压缩的重复采样。

### 2.2 软硬件与构建环境

| 项目 | Linux（独立测试机） | WSL2（Debian） | Windows 原生 |
|---|---|---|---|
| 宿主机/角色 | Proxmox LXC 容器（独立测试机） | 本机 WSL2 虚拟机 | 本机物理系统 |
| CPU | AMD Ryzen 9 9950X 宿主，分配 12 vCPU | AMD Ryzen 9 9950X3D，32 逻辑处理器（16 物理核 × 2 SMT） | AMD Ryzen 9 9950X3D（16 核 32 线程） |
| 内存 | 24 GB | 32 GB | 125 GB |
| 操作系统与内核 | Debian GNU/Linux 13 (trixie)，PVE 7.0.14-30-pve | Debian GNU/Linux 13，6.18.58.1-microsoft-standard-WSL2 | Windows 11 专业版 26H2（build 26300） |
| 编译器与选项 | GCC 14.2.0，Release（`-O3 -DNDEBUG`，Ninja） | 同左 | MSVC 14.52（VS 2026 Community），Release（`/O2`） |
| 产物与文件位置 | WSL2 构建后传输二进制（glibc 2.41 一致，仅依赖系统 `libcrypto.so.3`/`libzstd`/`libz`） | WSL 原生 ext4（`~/workspace`），未经过 `/mnt` | NTFS（`D:\`） |
| 内存分配器 | **mimalloc v2.1.9（`LD_PRELOAD`）** | glibc PtMalloc（主表）；mimalloc 单独跑对照组 | MSVC CRT |
| 加密后端 | 系统 OpenSSL 3.5.7 | 系统 OpenSSL 3.5.9 | LibreSSL 4.4.0（静态链接） |
| 帧校验算法 | xxHash 0.8.4（XXH3，静态链接） | 同左 | 同左 |
| CMake 选项 | `-DPROJECT_ENABLE_TOOLS=ON -DBUILD_SHARED_LIBS=OFF` | 同左 | 同左 |
| 网络 | 本机 TCP 回环 `ipv4://127.0.0.1` | 同左 | 同左 |

> 说明：Linux 测试机以 mimalloc 运行以测出高性能部署上限；WSL2 额外使用 mimalloc 跑了完整 110 组，用于剥离分配器差异、单独评估 WSL2 虚拟化影响。Linux 与 WSL2 链接系统 OpenSSL，Windows 静态构建链接 LibreSSL，三平台的加密实现并不相同，比较跨平台的加密组合时需注意这一点。后补的 snappy 组合在上述四个环境（含 WSL2 的两种分配器）中各自重新构建、单独运行，见 4.3.4 节。

---

## 3. 测试方法与统计说明

### 3.1 拓扑与发包方式

- **单对基线**：
  1. 收发各启一个独立进程，各自运行一个 `atbus::node`。双方均监听并广播地址（sender 自动监听 `port+1`），sender 主动连入 receiver 后，receiver 反向建立数据连接，还原真实的 ctrl + data 双连接形态。
  2. sender 按固定包长全速调用 `send_data`，写满 8 MB 发送缓冲区并收到 `EN_ATBUS_ERR_BUFF_LIMIT` 后，通过 `poll()` 等待队列排空再继续，测出单连接最大可持续速率。
  3. receiver 循环调用 `node->poll()`（以及用于 shm 的 `node->proc()`），逐条计数并检查消息头内嵌的 8 字节递增序号。
  4. `shm://` 通道为单向共享内存：receiver 额外监听 `shm://key` 创建 256 MB 共享内存段作为读端；sender 经 TCP 完成握手后，按通道优先级（`mem > shm > fd`）自动建立写端连接。
  5. 测试负载为固定随机种子生成的类 JSON 文本（含可变字段名、数字与标签），`zstd@default` 对该数据的独立压缩率约为 35%（8KB–300KB 约 21%–24%），`snappy@default` 约为 51%（8KB–300KB 约 36%–38%）。
  6. 加密握手统一采用 X25519 + HKDF-SHA256，密钥刷新周期 24 小时，单组运行期间不触发重协商。
- **多节点互联**：
  1. 1 个接收节点 + `N-1` 个发送进程，星型连接到 `ipv4://127.0.0.1`，每对节点均建立 ctrl + data 双连接。
  2. 接收进程绑定到容器内 CPU 0（其超线程兄弟核心不在容器内，独占一个物理核），发送进程轮转分配到其余 11 个逻辑核。对照显示绑核是必要的：100 节点全部不绑核时，100 个满载进程争用 12 个逻辑核，接收端只能分到公平份额，200B、1KB 和 300KB 的 QPS 分别比绑核时低 81%、84% 和 69%，9 组不绑核对照中有 3 组因稳定阶段不足 3 秒而无效。
  3. 所有发送进程先完成建连和注册并等待同步文件，全部就绪后同时开始满载发送 10 秒。
  4. 发送缓冲上限在 `N <= 256` 时沿用默认 8 MB；`N = 1000` 时调为 1 MB。单对基线上，把发送缓冲上限从默认 8 MB 调为 1 MB 会让 200B 吞吐下降 5.0%，300KB 下降 29.3%；而在 1000 节点下瓶颈在接收端，发送缓冲取 1 MB、2 MB、4 MB 时 200B 的接收端 QPS 相差不到 3%，300KB 在 1 MB 与 2 MB 下相差 1.5%，4 MB 下低 14%（系统可用内存降至 905 MB）。
  5. 接收端按连接统计的诊断开关默认关闭：连接数达到几百上千时该统计会额外消耗接收端 3%–7% 的吞吐（1000 节点 200B 档下降 7.4%），对 300KB 大包没有可见影响。该选项只有 `--per-conn=<值>` 的写法生效。

### 3.2 指标定义与统计方式

- **QPS（msg/s）**：接收端每秒收到的应用消息条数（不含协议控制帧）。
- **吞吐量（payload）**：接收端每秒收到的应用层原始负载字节数，不含协议头、加密膨胀或压缩缩减。采用二进制单位：`1 KB = 1024 B`，`1 MB = 1024 KB`，`1 GB = 1024 MB`。
- **CPU 占用**：通过 `uv_getrusage` 统计进程 user + system 时间占比。满载模式下瓶颈端会接近 100%（单核满载）。
- **峰值内存（RSS）**：通过 `uv_getrusage` 的 `ru_maxrss` 获取进程运行期间的峰值常驻内存。
- **实测压缩率**：由发送端独立调用 `atfw::util::compression` 压缩测试负载测得（压缩后字节数 / 原始字节数），反映测试数据本身的可压缩比例；协议栈实际压缩对象为 Protobuf body，200B/256B 不触发压缩。
- **统计聚合方式**：
  - **单对基线**：每组跑 15 秒，接收端每秒采样一次。丢弃前 2 秒（建连、握手与预热）以及空闲和收尾不完整的样本（低于峰值速率 20% 或间隔不足 0.2 秒），对其余样本按实际覆盖时长做加权中位数得到 QPS 和吞吐量，CPU 取加权均值。TCP 组全部核验协商算法与配置一致，每组接收端收到的消息条数均与发送端发出的条数相等。序号跳变/回退只出现在被丢弃的预热阶段：详细日志显示它们全部发生在接收端第 1–2 秒内，此时控制连接正切换到数据连接，两条连接上的消息交错到达；稳定期内没有出现。
  - **多节点互联**：每组跑 10 秒，接收端每次采样记录实际覆盖时长（事件循环被占住时可能超过 1 秒）。丢弃前 2 秒后，取达到峰值速率 80% 以上的样本作为稳定阶段，按时长加权取中位数。有效运行须同时满足：接收端报告完整、全部 `N-1` 个发送端均提交报告且发出过消息、稳定阶段不少于 3 秒、系统可用内存未低于 512 MB。首轮 480 组中 478 组有效。另 2 组未通过检查，各按原配置重跑 3 次且全部有效，表中采用第一次有效的重跑结果：`zstd@high-ratio` 8KB 组首轮有 88 个发送端未在计时窗口内发出消息，重跑为 122.4K–125.7K QPS；`aes-256-gcm` 300KB 组首轮稳定阶段仅 1 秒，重跑为 14.0K–14.2K QPS。后补的 snappy 矩阵 96 组全部有效。
  - **两种统计方式的对比**：平稳运行时两者结果一致。同机同天的单对基线与 2 节点结果共 80 对，QPS 偏差的中位数为 1.4%，64 对在 3% 以内、79 对在 10% 以内；相差最大的是无加密无压缩 8KB（424.1K 对比 356.1K，16%），单对基线这次运行中途从高档切到低档。

### 3.3 运行波动与读数基准

本机 TCP 回环的单流吞吐存在**高低档波动**：同一配置在不同批次可能落在不同的吞吐区间，偶尔在单次运行中途切换。各平台的稳定程度差别很大（“稳定样本”指统计时保留的样本）：

- **Linux**：单次运行内的逐秒波动通常在 10% 以内（110 组中 104 组的最高/最低比不超过 1.10）。最典型的一次中途切换是无加密无压缩 8KB：前 7 个稳定样本在 463K–610K msg/s，之后 7 个样本在 337K–385K msg/s（1.81 倍）。同机重复运行（单对基线对 2 节点，见 3.2 节）的偏差中位数为 1.4%，最大 16%。
- **WSL2**：首轮矩阵单次运行内的波动较大（TCP 110 组中 52 组的最高/最低比不超过 1.10，最大 4.8 倍），重复轮稳定得多（93 组不超过 1.10）。两轮相比，110 组的偏差中位数为 5.3%，77 组在 10% 以内，19 组超过 20%，这 19 组全部是重复轮更高，其中 12 组在 8KB 档（如 `chacha20-poly1305-ietf` 从 60.3K 升到 187.6K msg/s）。最大的一组是 64KB 档 `aes-256-gcm`，从 14.3K 升到 55.3K。无加密无压缩的 1KB 和 64KB 两轮相差 26% 和 29%。
- **Windows**：单次运行内的波动最大（TCP 110 组中只有 12 组的最高/最低比不超过 1.10，`shm://` 矩阵为 8 组）。TCP 完整矩阵重复运行一次，110 组的偏差中位数为 14.5%，43 组在 10% 以内，39 组超过 20%，最大 57%。这 39 组中 29 组是重复轮更低（200B、1KB、8KB 档各有 8–9 组，如 `aes-128-gcm` 8KB 从 25.4K 降到 14.5K），10 组是重复轮更高。无加密无压缩的 1KB、8KB 和 300KB 两轮分别相差 31%、28% 和 26%。

后补的 snappy 组合（每平台 20 组）同样符合这个次序：单次运行内最高/最低比不超过 1.10 的组数，Linux 为 20/20，WSL2（mimalloc）为 10/20，WSL2（glibc）为 5/20，Windows 为 0/20；最大分别为 1.03、2.64、3.45、4.24 倍。本节和 4.2 节的组数统计仍只基于首轮的 22 种组合。

读表原则：
- 同平台内跨算法的大幅排序（数倍以上的差异）可信，相邻数值的比较需要结合上面各平台的波动范围。
- Linux 上 10% 以内（8KB 档 20% 以内）、WSL2 上 20% 以内、Windows 上 30% 以内的差异不作优劣结论。WSL2 与 Windows 上单个数值明显偏离相邻组合时，先对照重复轮数据和逐秒曲线，判断它是否落在另一档；本报告在 4.1、4.2 和 4.4 节列出了受此影响的结论。

---

## 4. 测试结果与分析

全部图表均为离线渲染的静态 SVG（GitHub 可直接显示），每个测试组均配有**吞吐量**与**QPS**成对曲线。单对基线的交互式筛选与逐秒序列见 [benchmark_charts.html](benchmark/2026-12/benchmark_charts.html)（自包含 HTML，下载后浏览器打开）。

### 4.1 跨平台 TCP 基线对比（无加密无压缩）

本节对比 Linux（mimalloc）、WSL2（mimalloc）、WSL2（glibc）和 Windows（MSVC）在无加密无压缩 TCP 通道上的单对满载表现。同时列出 WSL2 的两种分配器，以便区分“平台差异”与“分配器差异”。

![跨平台 TCP 吞吐量对比](benchmark/2026-12/line-throughput-platforms.svg)

![跨平台 TCP QPS 对比](benchmark/2026-12/line-qps-platforms.svg)

| 包长 | Linux (mimalloc) | WSL2 (mimalloc) | WSL2 (glibc) | Windows (MSVC) | WSL2(mi) / Linux | Windows / Linux |
|---|---:|---:|---:|---:|---:|---:|
| 200B | 3.96M / 755.9 MB/s | 4.40M / 839.6 MB/s | 4.01M / 765.2 MB/s | 1.16M / 220.7 MB/s | 111% | 29% |
| 1KB | 2.51M / 2.39 GB/s | 2.02M / 1.93 GB/s | 1.63M / 1.55 GB/s | 220.5K / 215.4 MB/s | 81% | 9% |
| 8KB | 424.1K / 3.24 GB/s | 178.7K / 1.36 GB/s | 167.5K / 1.28 GB/s | 129.1K / 1008.9 MB/s | 42% | 30% |
| 64KB | 92.2K / 5.63 GB/s | 65.1K / 3.97 GB/s | 23.1K / 1.41 GB/s | 7.9K / 496.7 MB/s | 71% | 9% |
| 300KB | 24.8K / 7.09 GB/s | 14.4K / 4.13 GB/s | 4.9K / 1.41 GB/s | 2.8K / 825.9 MB/s | 58% | 11% |

- **Linux vs WSL2**：在相同 mimalloc 分配器下，两台机器的吞吐处于同一量级（110 组全矩阵比值中位数 116%，101 组在 70%–130% 内）。按包长看无加密无压缩的结果，WSL2 的 200B 略高（839.6 对 755.9 MB/s），1KB、64KB 和 300KB 分别为 Linux 的 81%、71% 和 58%，8KB 明显偏低（1.36 对 3.24 GB/s，42%）。两台机器的 CPU 不同，这些比值只用于判断量级。
- **Linux vs Windows**：Windows 原生 TCP 回环在各包长下的吞吐仅为 Linux 的 9%–30%（110 组比值中位数 38.1%），两端 CPU 在 87%–100%，主要受限于 Windows 回环 socket 的系统调用开销。
- **分配器**：WSL2 默认 glibc 在 64KB 和 300KB 的两轮结果都在 1.4–1.8 GB/s 之间，是 WSL2（glibc）与 Linux（mimalloc）大包差距的主要来源（见 4.2 节）。
- **重复轮**：表中的 WSL2（glibc）与 Windows 均为首轮数据。WSL2（glibc）的重复轮在无加密无压缩的 1KB 和 64KB 上更高（2.05M / 1.95 GB/s、29.8K / 1.82 GB/s）；Windows 的重复轮在 1KB 上更高（289.0K / 282.2 MB/s），在 8KB 和 300KB 上更低，见 3.3 节。

---

### 4.2 内存分配器影响（WSL2：mimalloc vs glibc）

为排除平台与硬件差异，在 WSL2 上使用同一份二进制分别以默认 glibc 和 `LD_PRELOAD` 注入 mimalloc 跑完完整 110 组矩阵（后补的 snappy 组合另跑，本节的组数统计不含它们）。下图选取四类典型负载（无加密无压缩、`aes-128-gcm`、`lz4@default`、`zstd@default`）对比吞吐量与 QPS。

![WSL2 内存分配器吞吐量对比](benchmark/2026-12/line-throughput-allocator.svg)

![WSL2 内存分配器 QPS 对比](benchmark/2026-12/line-qps-allocator.svg)

| 负载组合 | 包长 | WSL2 glibc 首轮（QPS / 吞吐量） | WSL2 glibc 重复轮（QPS / 吞吐量） | WSL2 mimalloc（QPS / 吞吐量） | 变化（对首轮 / 对重复轮） | 峰值 RSS 变化（收/发） |
|---|---:|---:|---:|---:|---:|---|
| 无加密无压缩 | 200B | 4.01M / 765.2 MB/s | 4.22M / 804.3 MB/s | 4.40M / 839.6 MB/s | +9.7% / +4.4% | +7.7 / +10.1 MB |
| 无加密无压缩 | 1KB | 1.63M / 1.55 GB/s | 2.05M / 1.95 GB/s | 2.02M / 1.93 GB/s | +24.2% / -1.1% | +7.7 / +13.0 MB |
| 无加密无压缩 | 8KB | 167.5K / 1.28 GB/s | 179.3K / 1.37 GB/s | 178.7K / 1.36 GB/s | +6.7% / -0.3% | +8.0 / +9.7 MB |
| 无加密无压缩 | 64KB | 23.1K / 1.41 GB/s | 29.8K / 1.82 GB/s | 65.1K / 3.97 GB/s | **+181.6%** / **+118.1%** | +7.5 / +5.9 MB |
| 无加密无压缩 | 300KB | 4.9K / 1.41 GB/s | 5.6K / 1.62 GB/s | 14.4K / 4.13 GB/s | **+192.8%** / **+155.5%** | +6.8 / -1.3 MB |
| `aes-128-gcm` | 64KB | 19.6K / 1.19 GB/s | 24.7K / 1.51 GB/s | 55.7K / 3.40 GB/s | **+184.9%** / **+125.4%** | +7.5 / +6.5 MB |
| `aes-128-gcm` | 300KB | 4.6K / 1.31 GB/s | 5.2K / 1.49 GB/s | 13.7K / 3.91 GB/s | **+197.6%** / **+161.9%** | +6.9 / +3.6 MB |
| `lz4@default` | 64KB | 22.6K / 1.38 GB/s | 25.4K / 1.55 GB/s | 25.8K / 1.58 GB/s | +14.3% / +1.7% | +7.7 / +7.2 MB |
| `lz4@default` | 300KB | 3.2K / 940.4 MB/s | 3.4K / 987.0 MB/s | 3.8K / 1.07 GB/s | +16.9% / +11.4% | +6.8 / +10.2 MB |
| `zstd@default` | 64KB | 9.9K / 620.9 MB/s | 10.2K / 639.6 MB/s | 10.2K / 635.3 MB/s | +2.3% / -0.7% | +7.6 / +10.6 MB |
| `zstd@default` | 300KB | 1.8K / 518.5 MB/s | 1.8K / 522.7 MB/s | 1.7K / 492.8 MB/s | -5.0% / -5.7% | +7.0 / +4.4 MB |

- **不压缩的大包收益明确**：无加密无压缩与 `aes-128-gcm` 的 64KB、300KB 档，mimalloc 把吞吐提升到 glibc 首轮的 2.8–3.0 倍、重复轮的 2.2–2.6 倍（无加密无压缩 64KB：1.41 / 1.82 GB/s 提升到 3.97 GB/s）。这也是 WSL2（glibc）大包明显低于 Linux（mimalloc）的主要来源。
- **开启压缩后收益很小**：压缩本身占满发送端单核。与 glibc 重复轮相比，各包长的中位差异在 lz4 下为 −7%–11%，在 zstd 下约为 ±2%。
- **整体计数取决于对照的 glibc 轮次**：mimalloc 更快的组数对 glibc 首轮为 97/110，对重复轮为 62/110（8KB 档 5/22）。8KB 档的差异主要来自单次运行的波动而不是分配器，例如 `chacha20-poly1305-ietf` + `zstd@default` 的 mimalloc 为 55.1K，比 glibc 首轮（15.3K）高 259%，与重复轮（55.5K）持平。代价是接收端峰值 RSS 增加 6.0–8.1 MB、发送端增加 -1.3–17.7 MB。完整数据见 [summary.wsl_mimalloc.csv](benchmark/2026-12/summary.wsl_mimalloc.csv)，glibc 重复轮见 [summary.wsl_repeat.csv](benchmark/2026-12/summary.wsl_repeat.csv)。

---

### 4.3 加密与压缩组合（单对 TCP 基线）

以下三组曲线图分别展示 Linux、WSL2 和 Windows 在 TCP 通道上的全部 26 种组合 × 5 种包长表现。图例按统一规则排列：
- **颜色**区分压缩算法（每行一种压缩）；
- **线型**区分加密家族（实线 = 无加密，虚线 = AES-GCM，点线 = chacha20，点划线 = chacha20-poly1305-ietf）；
- **标记形状**区分具体算法（AES-128 / 192 / 256 依次为 ▲ ■ ◆）。

#### 4.3.1 Linux (Debian 13, GCC 14.2, -O3, mimalloc)

![Linux 吞吐量曲线](benchmark/2026-12/line-throughput-combos-linux.svg)

![Linux QPS 曲线](benchmark/2026-12/line-qps-combos-linux.svg)

关键档位对比速览（200B、1KB、64KB、300KB）：

| 加密 | 压缩 | 200B QPS / 吞吐 | 1KB QPS / 吞吐 | 64KB QPS / 吞吐 | 300KB QPS / 吞吐 | 64KB 实测压缩率 |
|---|---|---:|---:|---:|---:|---:|
| none | 无 | 3.96M / 755.9 MB/s | 2.51M / 2.39 GB/s | 92.2K / 5.63 GB/s | 24.8K / 7.09 GB/s | - |
| aes-128-gcm | 无 | 1.70M / 323.7 MB/s | 1.21M / 1.15 GB/s | 78.5K / 4.79 GB/s | 18.1K / 5.18 GB/s | - |
| aes-256-gcm | 无 | 1.68M / 320.4 MB/s | 1.21M / 1.16 GB/s | 76.3K / 4.66 GB/s | 17.6K / 5.05 GB/s | - |
| chacha20-poly1305-ietf | 无 | 934.9K / 178.3 MB/s | 712.9K / 696.2 MB/s | 30.2K / 1.84 GB/s | 6.6K / 1.89 GB/s | - |
| chacha20 | 无 | 314.0K / 59.9 MB/s | 81.3K / 79.4 MB/s | 1.4K / 85.4 MB/s | 285 / 83.4 MB/s | - |
| none | lz4@default | 4.00M / 763.8 MB/s | 936.9K / 915.0 MB/s | 22.0K / 1.34 GB/s | 3.3K / 975.3 MB/s | 43.6% |
| none | zstd@default | 3.96M / 755.7 MB/s | 184.6K / 180.3 MB/s | 8.7K / 543.9 MB/s | 1.6K / 466.5 MB/s | 23.8% |
| none | zstd@high-ratio | 3.98M / 758.8 MB/s | 182.7K / 178.4 MB/s | 8.6K / 538.9 MB/s | 1.6K / 465.2 MB/s | 21.0% |
| none | snappy@default | 3.94M / 751.5 MB/s | 838.8K / 819.1 MB/s | 18.1K / 1.11 GB/s | 3.9K / 1.11 GB/s | 36.2% |
| aes-128-gcm | lz4@default | 1.68M / 321.3 MB/s | 669.3K / 653.7 MB/s | 21.6K / 1.32 GB/s | 3.3K / 976.2 MB/s | 43.6% |
| aes-128-gcm | zstd@high-ratio | 1.66M / 316.7 MB/s | 177.3K / 173.2 MB/s | 8.4K / 525.0 MB/s | 1.6K / 471.7 MB/s | 21.0% |
| aes-128-gcm | snappy@default | 1.63M / 310.8 MB/s | 619.0K / 604.5 MB/s | 17.6K / 1.07 GB/s | 3.8K / 1.10 GB/s | 36.2% |
| chacha20-poly1305-ietf | lz4@default | 931.9K / 177.7 MB/s | 489.2K / 477.7 MB/s | 18.3K / 1.12 GB/s | 2.9K / 836.7 MB/s | 43.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 927.2K / 176.9 MB/s | 159.1K / 155.4 MB/s | 8.0K / 503.0 MB/s | 1.5K / 444.0 MB/s | 21.0% |
| chacha20-poly1305-ietf | snappy@default | 935.5K / 178.4 MB/s | 450.8K / 440.3 MB/s | 15.3K / 954.0 MB/s | 3.4K / 988.1 MB/s | 36.2% |

<details>
<summary>展开 Linux 全部 130 组完整数据表</summary>

##### 仅加密（无压缩）

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| none | none@default | 200B | 3.96M | 755.9MB/s | 100%/100% | 15.2/27.3MB | - |
| aes-128-gcm | none@default | 200B | 1.70M | 323.7MB/s | 100%/100% | 14.8/29.6MB | - |
| aes-192-gcm | none@default | 200B | 1.70M | 324.4MB/s | 100%/100% | 15.5/29.5MB | - |
| aes-256-gcm | none@default | 200B | 1.68M | 320.4MB/s | 100%/100% | 15.5/29.6MB | - |
| chacha20 | none@default | 200B | 314.0K | 59.9MB/s | 100%/100% | 15.5/27.1MB | - |
| chacha20-poly1305-ietf | none@default | 200B | 934.9K | 178.3MB/s | 100%/100% | 14.8/31.7MB | - |
| none | none@default | 1KB | 2.51M | 2.39GB/s | 100%/100% | 15.4/25.4MB | - |
| aes-128-gcm | none@default | 1KB | 1.21M | 1.15GB/s | 100%/100% | 15.6/29.6MB | - |
| aes-192-gcm | none@default | 1KB | 1.25M | 1.19GB/s | 100%/100% | 15.7/29.5MB | - |
| aes-256-gcm | none@default | 1KB | 1.21M | 1.16GB/s | 100%/100% | 15.6/29.6MB | - |
| chacha20 | none@default | 1KB | 81.3K | 79.4MB/s | 100%/100% | 15.4/31.6MB | - |
| chacha20-poly1305-ietf | none@default | 1KB | 712.9K | 696.2MB/s | 100%/100% | 15.3/29.6MB | - |
| none | none@default | 8KB | 424.1K | 3.24GB/s | 100%/100% | 15.3/25.3MB | - |
| aes-128-gcm | none@default | 8KB | 282.2K | 2.15GB/s | 100%/100% | 15.4/27.4MB | - |
| aes-192-gcm | none@default | 8KB | 280.9K | 2.14GB/s | 100%/100% | 15.6/27.6MB | - |
| aes-256-gcm | none@default | 8KB | 272.0K | 2.08GB/s | 100%/100% | 15.5/25.6MB | - |
| chacha20 | none@default | 8KB | 10.5K | 82.4MB/s | 100%/100% | 15.3/33.2MB | - |
| chacha20-poly1305-ietf | none@default | 8KB | 162.6K | 1.24GB/s | 100%/100% | 15.0/39.4MB | - |
| none | none@default | 64KB | 92.2K | 5.63GB/s | 100%/100% | 15.2/25.6MB | - |
| aes-128-gcm | none@default | 64KB | 78.5K | 4.79GB/s | 100%/100% | 15.7/29.6MB | - |
| aes-192-gcm | none@default | 64KB | 89.6K | 5.47GB/s | 100%/100% | 15.5/27.8MB | - |
| aes-256-gcm | none@default | 64KB | 76.3K | 4.66GB/s | 100%/100% | 15.6/27.6MB | - |
| chacha20 | none@default | 64KB | 1.4K | 85.4MB/s | 100%/100% | 15.4/37.3MB | - |
| chacha20-poly1305-ietf | none@default | 64KB | 30.2K | 1.84GB/s | 100%/100% | 15.5/39.2MB | - |
| none | none@default | 300KB | 24.8K | 7.09GB/s | 100%/100% | 15.3/23.4MB | - |
| aes-128-gcm | none@default | 300KB | 18.1K | 5.18GB/s | 100%/100% | 15.0/25.9MB | - |
| aes-192-gcm | none@default | 300KB | 17.8K | 5.10GB/s | 100%/100% | 15.4/25.8MB | - |
| aes-256-gcm | none@default | 300KB | 17.6K | 5.05GB/s | 100%/100% | 15.4/25.9MB | - |
| chacha20 | none@default | 300KB | 285 | 83.4MB/s | 100%/100% | 15.3/29.6MB | - |
| chacha20-poly1305-ietf | none@default | 300KB | 6.6K | 1.89GB/s | 100%/100% | 15.3/29.7MB | - |

##### 仅压缩（无加密）

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| none | none@default | 200B | 3.96M | 755.9MB/s | 100%/100% | 15.2/27.3MB | - |
| none | lz4@fast | 200B | 3.99M | 761.7MB/s | 100%/100% | 15.1/27.6MB | 76.6% |
| none | lz4@default | 200B | 4.00M | 763.8MB/s | 100%/100% | 15.6/23.3MB | 76.6% |
| none | zstd@default | 200B | 3.96M | 755.7MB/s | 100%/100% | 15.6/23.6MB | 66.1% |
| none | zstd@high-ratio | 200B | 3.98M | 758.8MB/s | 100%/100% | 15.1/27.4MB | 65.6% |
| none | snappy@default | 200B | 3.94M | 751.5MB/s | 100%/100% | 15.3/27.2MB | 74.5% |
| none | none@default | 1KB | 2.51M | 2.39GB/s | 100%/100% | 15.4/25.4MB | - |
| none | lz4@fast | 1KB | 927.0K | 905.3MB/s | 100%/100% | 15.3/29.3MB | 55.5% |
| none | lz4@default | 1KB | 936.9K | 915.0MB/s | 100%/100% | 15.5/23.2MB | 55.5% |
| none | zstd@default | 1KB | 184.6K | 180.3MB/s | 100%/100% | 15.3/31.5MB | 35.2% |
| none | zstd@high-ratio | 1KB | 182.7K | 178.4MB/s | 100%/100% | 15.6/31.5MB | 33.3% |
| none | snappy@default | 1KB | 838.8K | 819.1MB/s | 100%/100% | 15.4/29.3MB | 50.8% |
| none | none@default | 8KB | 424.1K | 3.24GB/s | 100%/100% | 15.3/25.3MB | - |
| none | lz4@fast | 8KB | 144.2K | 1.10GB/s | 100%/100% | 15.0/25.3MB | 45.9% |
| none | lz4@default | 8KB | 141.1K | 1.08GB/s | 100%/100% | 15.3/31.3MB | 45.9% |
| none | zstd@default | 8KB | 49.0K | 383.0MB/s | 100%/100% | 15.3/29.6MB | 24.2% |
| none | zstd@high-ratio | 8KB | 48.7K | 380.7MB/s | 100%/100% | 15.3/25.6MB | 21.9% |
| none | snappy@default | 8KB | 130.9K | 1022.8MB/s | 100%/100% | 15.3/23.2MB | 38.4% |
| none | none@default | 64KB | 92.2K | 5.63GB/s | 100%/100% | 15.2/25.6MB | - |
| none | lz4@fast | 64KB | 21.7K | 1.33GB/s | 100%/100% | 15.3/23.4MB | 43.6% |
| none | lz4@default | 64KB | 22.0K | 1.34GB/s | 100%/100% | 15.3/29.4MB | 43.6% |
| none | zstd@default | 64KB | 8.7K | 543.9MB/s | 100%/100% | 15.2/23.7MB | 23.8% |
| none | zstd@high-ratio | 64KB | 8.6K | 538.9MB/s | 100%/100% | 15.3/29.6MB | 21.0% |
| none | snappy@default | 64KB | 18.1K | 1.11GB/s | 100%/100% | 15.2/23.6MB | 36.2% |
| none | none@default | 300KB | 24.8K | 7.09GB/s | 100%/100% | 15.3/23.4MB | - |
| none | lz4@fast | 300KB | 3.2K | 936.3MB/s | 100%/100% | 15.3/27.4MB | 38.3% |
| none | lz4@default | 300KB | 3.3K | 975.3MB/s | 100%/100% | 15.1/27.6MB | 38.3% |
| none | zstd@default | 300KB | 1.6K | 466.5MB/s | 100%/100% | 15.3/33.5MB | 23.4% |
| none | zstd@high-ratio | 300KB | 1.6K | 465.2MB/s | 100%/100% | 15.1/33.6MB | 20.6% |
| none | snappy@default | 300KB | 3.9K | 1.11GB/s | 100%/100% | 15.6/33.4MB | 36.3% |

##### 压缩 + 加密组合

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| aes-128-gcm | lz4@fast | 200B | 1.68M | 320.6MB/s | 100%/100% | 15.8/29.7MB | 76.6% |
| aes-256-gcm | lz4@fast | 200B | 1.66M | 316.3MB/s | 100%/100% | 15.5/29.6MB | 76.6% |
| chacha20-poly1305-ietf | lz4@fast | 200B | 932.9K | 177.9MB/s | 100%/100% | 15.3/31.5MB | 76.6% |
| aes-128-gcm | lz4@default | 200B | 1.68M | 321.3MB/s | 100%/100% | 15.9/29.6MB | 76.6% |
| aes-256-gcm | lz4@default | 200B | 1.67M | 318.1MB/s | 100%/100% | 15.2/29.6MB | 76.6% |
| chacha20-poly1305-ietf | lz4@default | 200B | 931.9K | 177.7MB/s | 100%/100% | 15.6/31.4MB | 76.6% |
| aes-128-gcm | zstd@default | 200B | 1.68M | 320.9MB/s | 100%/100% | 15.3/29.6MB | 66.1% |
| aes-256-gcm | zstd@default | 200B | 1.65M | 315.3MB/s | 100%/100% | 15.5/29.1MB | 66.1% |
| chacha20-poly1305-ietf | zstd@default | 200B | 925.9K | 176.6MB/s | 100%/100% | 15.5/31.5MB | 66.1% |
| aes-128-gcm | zstd@high-ratio | 200B | 1.66M | 316.7MB/s | 100%/100% | 15.4/29.5MB | 65.6% |
| aes-256-gcm | zstd@high-ratio | 200B | 1.64M | 313.2MB/s | 100%/100% | 15.6/29.5MB | 65.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 200B | 927.2K | 176.9MB/s | 100%/100% | 15.6/31.2MB | 65.6% |
| aes-128-gcm | snappy@default | 200B | 1.63M | 310.8MB/s | 100%/100% | 15.5/29.5MB | 74.5% |
| aes-256-gcm | snappy@default | 200B | 1.62M | 309.9MB/s | 100%/100% | 15.4/29.6MB | 74.5% |
| chacha20-poly1305-ietf | snappy@default | 200B | 935.5K | 178.4MB/s | 100%/100% | 15.6/31.6MB | 74.5% |
| aes-128-gcm | lz4@fast | 1KB | 662.3K | 646.8MB/s | 100%/100% | 15.5/27.6MB | 55.5% |
| aes-256-gcm | lz4@fast | 1KB | 658.6K | 643.2MB/s | 100%/100% | 15.7/27.6MB | 55.5% |
| chacha20-poly1305-ietf | lz4@fast | 1KB | 492.8K | 481.2MB/s | 100%/100% | 15.4/29.6MB | 55.5% |
| aes-128-gcm | lz4@default | 1KB | 669.3K | 653.7MB/s | 100%/100% | 15.4/27.6MB | 55.5% |
| aes-256-gcm | lz4@default | 1KB | 662.8K | 647.2MB/s | 100%/100% | 15.6/27.8MB | 55.5% |
| chacha20-poly1305-ietf | lz4@default | 1KB | 489.2K | 477.7MB/s | 100%/100% | 15.3/29.6MB | 55.5% |
| aes-128-gcm | zstd@default | 1KB | 172.2K | 168.2MB/s | 100%/100% | 15.8/29.9MB | 35.2% |
| aes-256-gcm | zstd@default | 1KB | 172.6K | 168.5MB/s | 100%/100% | 15.9/29.7MB | 35.2% |
| chacha20-poly1305-ietf | zstd@default | 1KB | 153.6K | 150.0MB/s | 100%/100% | 15.4/29.8MB | 35.2% |
| aes-128-gcm | zstd@high-ratio | 1KB | 177.3K | 173.2MB/s | 100%/100% | 15.7/29.8MB | 33.3% |
| aes-256-gcm | zstd@high-ratio | 1KB | 171.3K | 167.3MB/s | 100%/100% | 15.4/29.4MB | 33.3% |
| chacha20-poly1305-ietf | zstd@high-ratio | 1KB | 159.1K | 155.4MB/s | 100%/100% | 15.6/29.6MB | 33.3% |
| aes-128-gcm | snappy@default | 1KB | 619.0K | 604.5MB/s | 100%/100% | 15.4/29.8MB | 50.8% |
| aes-256-gcm | snappy@default | 1KB | 602.4K | 588.3MB/s | 100%/100% | 15.2/29.7MB | 50.8% |
| chacha20-poly1305-ietf | snappy@default | 1KB | 450.8K | 440.3MB/s | 100%/100% | 15.2/29.6MB | 50.8% |
| aes-128-gcm | lz4@fast | 8KB | 134.3K | 1.02GB/s | 100%/100% | 15.8/31.7MB | 45.9% |
| aes-256-gcm | lz4@fast | 8KB | 134.1K | 1.02GB/s | 100%/100% | 15.9/31.3MB | 45.9% |
| chacha20-poly1305-ietf | lz4@fast | 8KB | 108.9K | 851.0MB/s | 100%/100% | 15.6/31.3MB | 45.9% |
| aes-128-gcm | lz4@default | 8KB | 131.0K | 1023.2MB/s | 100%/100% | 15.6/31.4MB | 45.9% |
| aes-256-gcm | lz4@default | 8KB | 131.8K | 1.01GB/s | 100%/100% | 15.6/31.7MB | 45.9% |
| chacha20-poly1305-ietf | lz4@default | 8KB | 111.1K | 868.1MB/s | 100%/100% | 15.3/31.6MB | 45.9% |
| aes-128-gcm | zstd@default | 8KB | 48.0K | 374.8MB/s | 100%/100% | 15.8/29.9MB | 24.2% |
| aes-256-gcm | zstd@default | 8KB | 49.2K | 384.7MB/s | 100%/100% | 15.5/29.8MB | 24.2% |
| chacha20-poly1305-ietf | zstd@default | 8KB | 45.8K | 358.1MB/s | 100%/100% | 15.5/29.8MB | 24.2% |
| aes-128-gcm | zstd@high-ratio | 8KB | 48.0K | 374.9MB/s | 100%/100% | 15.6/29.9MB | 21.9% |
| aes-256-gcm | zstd@high-ratio | 8KB | 48.1K | 375.6MB/s | 100%/100% | 15.7/29.7MB | 21.9% |
| chacha20-poly1305-ietf | zstd@high-ratio | 8KB | 46.3K | 361.5MB/s | 100%/100% | 15.5/29.6MB | 21.9% |
| aes-128-gcm | snappy@default | 8KB | 123.6K | 966.0MB/s | 100%/100% | 15.5/29.7MB | 38.4% |
| aes-256-gcm | snappy@default | 8KB | 123.4K | 964.0MB/s | 100%/100% | 15.6/29.6MB | 38.4% |
| chacha20-poly1305-ietf | snappy@default | 8KB | 103.5K | 808.8MB/s | 100%/100% | 15.2/29.1MB | 38.4% |
| aes-128-gcm | lz4@fast | 64KB | 21.4K | 1.30GB/s | 100%/100% | 15.7/29.6MB | 43.6% |
| aes-256-gcm | lz4@fast | 64KB | 21.0K | 1.28GB/s | 100%/100% | 15.6/29.5MB | 43.6% |
| chacha20-poly1305-ietf | lz4@fast | 64KB | 17.7K | 1.08GB/s | 100%/100% | 15.6/29.3MB | 43.6% |
| aes-128-gcm | lz4@default | 64KB | 21.6K | 1.32GB/s | 100%/100% | 15.6/29.7MB | 43.6% |
| aes-256-gcm | lz4@default | 64KB | 21.0K | 1.28GB/s | 100%/100% | 15.6/29.7MB | 43.6% |
| chacha20-poly1305-ietf | lz4@default | 64KB | 18.3K | 1.12GB/s | 100%/100% | 15.6/29.5MB | 43.6% |
| aes-128-gcm | zstd@default | 64KB | 8.7K | 544.8MB/s | 100%/100% | 15.5/25.6MB | 23.8% |
| aes-256-gcm | zstd@default | 64KB | 8.7K | 544.0MB/s | 100%/100% | 15.9/25.8MB | 23.8% |
| chacha20-poly1305-ietf | zstd@default | 64KB | 7.9K | 492.4MB/s | 100%/100% | 15.5/29.9MB | 23.8% |
| aes-128-gcm | zstd@high-ratio | 64KB | 8.4K | 525.0MB/s | 100%/100% | 15.8/29.9MB | 21.0% |
| aes-256-gcm | zstd@high-ratio | 64KB | 8.7K | 541.4MB/s | 100%/100% | 15.8/29.5MB | 21.0% |
| chacha20-poly1305-ietf | zstd@high-ratio | 64KB | 8.0K | 503.0MB/s | 100%/100% | 15.5/29.5MB | 21.0% |
| aes-128-gcm | snappy@default | 64KB | 17.6K | 1.07GB/s | 100%/100% | 15.5/29.7MB | 36.2% |
| aes-256-gcm | snappy@default | 64KB | 17.6K | 1.07GB/s | 100%/100% | 15.6/29.6MB | 36.2% |
| chacha20-poly1305-ietf | snappy@default | 64KB | 15.3K | 954.0MB/s | 100%/100% | 15.5/29.3MB | 36.2% |
| aes-128-gcm | lz4@fast | 300KB | 3.1K | 916.4MB/s | 100%/100% | 15.6/39.6MB | 38.3% |
| aes-256-gcm | lz4@fast | 300KB | 3.3K | 976.2MB/s | 100%/100% | 15.5/39.9MB | 38.3% |
| chacha20-poly1305-ietf | lz4@fast | 300KB | 2.8K | 808.2MB/s | 100%/100% | 15.3/29.4MB | 38.3% |
| aes-128-gcm | lz4@default | 300KB | 3.3K | 976.2MB/s | 100%/100% | 15.4/35.5MB | 38.3% |
| aes-256-gcm | lz4@default | 300KB | 3.2K | 949.4MB/s | 100%/100% | 15.4/39.6MB | 38.3% |
| chacha20-poly1305-ietf | lz4@default | 300KB | 2.9K | 836.7MB/s | 100%/100% | 15.6/29.5MB | 38.3% |
| aes-128-gcm | zstd@default | 300KB | 1.6K | 460.0MB/s | 100%/100% | 15.9/33.8MB | 23.4% |
| aes-256-gcm | zstd@default | 300KB | 1.6K | 471.7MB/s | 100%/100% | 15.6/33.6MB | 23.4% |
| chacha20-poly1305-ietf | zstd@default | 300KB | 1.5K | 443.6MB/s | 100%/100% | 15.4/33.5MB | 23.4% |
| aes-128-gcm | zstd@high-ratio | 300KB | 1.6K | 471.7MB/s | 100%/100% | 15.7/33.3MB | 20.6% |
| aes-256-gcm | zstd@high-ratio | 300KB | 1.6K | 471.7MB/s | 100%/100% | 15.9/33.6MB | 20.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 300KB | 1.5K | 444.0MB/s | 100%/100% | 15.3/33.6MB | 20.6% |
| aes-128-gcm | snappy@default | 300KB | 3.8K | 1.10GB/s | 100%/100% | 15.6/33.6MB | 36.3% |
| aes-256-gcm | snappy@default | 300KB | 3.8K | 1.09GB/s | 100%/100% | 15.5/33.6MB | 36.3% |
| chacha20-poly1305-ietf | snappy@default | 300KB | 3.4K | 988.1MB/s | 100%/100% | 15.5/33.7MB | 36.3% |

</details>

#### 4.3.2 WSL2 (Debian 13, GCC 14.2, -O3, glibc)

![WSL2 吞吐量曲线](benchmark/2026-12/line-throughput-combos-wsl.svg)

![WSL2 QPS 曲线](benchmark/2026-12/line-qps-combos-wsl.svg)

WSL2（glibc）的结果需要结合两轮运行的波动来看：
- 64KB 档 `chacha20-poly1305-ietf`（28.8K / 1.75 GB/s）比明文（23.1K / 1.41 GB/s）高 24%，`aes-256-gcm` 只有明文的 62%；300KB 档三种 AES-GCM 与明文的比值在 93%–99%。这些排序落在两轮运行的波动范围内（见 3.3 节），不能据此认为加密或压缩没有开销。
- 首轮 8KB 档的加密与压缩组合明显偏低，重复轮大幅上升：`chacha20-poly1305-ietf` 从 60.3K 升到 187.6K，`aes-128-gcm` + `lz4@fast` 从 56.6K 升到 167.0K（偏差超过 20% 的组合有 19 组，全部是重复轮更高）。评估这些组合在 WSL2 上的能力时应参考重复轮（[summary.wsl_repeat.csv](benchmark/2026-12/summary.wsl_repeat.csv)）。
- 裸 `chacha20` 同样极慢，吞吐只有明文的 6%–10%。

<details>
<summary>展开 WSL2 (glibc) 全部 130 组完整数据表</summary>

##### 仅加密（无压缩）

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| none | none@default | 200B | 4.01M | 765.2MB/s | 100%/100% | 11.8/21.3MB | - |
| aes-128-gcm | none@default | 200B | 1.85M | 352.3MB/s | 100%/100% | 12.1/25.5MB | - |
| aes-192-gcm | none@default | 200B | 1.90M | 362.5MB/s | 100%/100% | 12.2/25.7MB | - |
| aes-256-gcm | none@default | 200B | 1.90M | 361.7MB/s | 100%/100% | 12.2/25.3MB | - |
| chacha20 | none@default | 200B | 395.3K | 75.4MB/s | 100%/100% | 11.9/25.8MB | - |
| chacha20-poly1305-ietf | none@default | 200B | 1.10M | 210.3MB/s | 100%/100% | 12.0/25.2MB | - |
| none | none@default | 1KB | 1.63M | 1.55GB/s | 100%/100% | 11.8/20.5MB | - |
| aes-128-gcm | none@default | 1KB | 1.02M | 993.5MB/s | 100%/100% | 12.3/25.5MB | - |
| aes-192-gcm | none@default | 1KB | 1.15M | 1.10GB/s | 100%/100% | 12.1/24.8MB | - |
| aes-256-gcm | none@default | 1KB | 1.11M | 1.06GB/s | 100%/100% | 12.0/24.4MB | - |
| chacha20 | none@default | 1KB | 98.0K | 95.7MB/s | 100%/100% | 12.1/25.9MB | - |
| chacha20-poly1305-ietf | none@default | 1KB | 740.8K | 723.4MB/s | 100%/100% | 11.9/25.5MB | - |
| none | none@default | 8KB | 167.5K | 1.28GB/s | 100%/100% | 11.5/19.9MB | - |
| aes-128-gcm | none@default | 8KB | 105.7K | 825.9MB/s | 100%/100% | 11.8/20.3MB | - |
| aes-192-gcm | none@default | 8KB | 133.6K | 1.02GB/s | 100%/100% | 12.5/20.6MB | - |
| aes-256-gcm | none@default | 8KB | 118.8K | 928.3MB/s | 100%/100% | 12.5/20.6MB | - |
| chacha20 | none@default | 8KB | 13.5K | 105.2MB/s | 100%/100% | 12.3/25.5MB | - |
| chacha20-poly1305-ietf | none@default | 8KB | 60.3K | 471.2MB/s | 100%/100% | 12.1/20.4MB | - |
| none | none@default | 64KB | 23.1K | 1.41GB/s | 100%/100% | 12.0/23.5MB | - |
| aes-128-gcm | none@default | 64KB | 19.6K | 1.19GB/s | 100%/100% | 12.3/25.5MB | - |
| aes-192-gcm | none@default | 64KB | 20.1K | 1.23GB/s | 100%/100% | 12.8/25.6MB | - |
| aes-256-gcm | none@default | 64KB | 14.3K | 893.1MB/s | 100%/100% | 12.5/25.2MB | - |
| chacha20 | none@default | 64KB | 1.6K | 101.6MB/s | 100%/100% | 12.1/25.7MB | - |
| chacha20-poly1305-ietf | none@default | 64KB | 28.8K | 1.75GB/s | 100%/100% | 12.1/25.2MB | - |
| none | none@default | 300KB | 4.9K | 1.41GB/s | 100%/100% | 12.5/28.6MB | - |
| aes-128-gcm | none@default | 300KB | 4.6K | 1.31GB/s | 100%/100% | 13.1/26.6MB | - |
| aes-192-gcm | none@default | 300KB | 4.9K | 1.40GB/s | 100%/100% | 13.3/24.5MB | - |
| aes-256-gcm | none@default | 300KB | 4.8K | 1.38GB/s | 100%/100% | 13.6/24.7MB | - |
| chacha20 | none@default | 300KB | 291 | 85.2MB/s | 100%/100% | 13.5/26.8MB | - |
| chacha20-poly1305-ietf | none@default | 300KB | 3.8K | 1.07GB/s | 100%/100% | 13.4/24.2MB | - |

##### 仅压缩（无加密）

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| none | none@default | 200B | 4.01M | 765.2MB/s | 100%/100% | 11.8/21.3MB | - |
| none | lz4@fast | 200B | 4.17M | 796.1MB/s | 100%/100% | 11.8/21.3MB | 76.6% |
| none | lz4@default | 200B | 4.17M | 794.5MB/s | 100%/100% | 11.3/23.5MB | 76.6% |
| none | zstd@default | 200B | 4.17M | 794.6MB/s | 100%/100% | 11.6/23.0MB | 66.1% |
| none | zstd@high-ratio | 200B | 4.16M | 793.0MB/s | 100%/100% | 11.7/21.5MB | 65.6% |
| none | snappy@default | 200B | 3.98M | 760.1MB/s | 100%/100% | 11.8/21.3MB | 74.5% |
| none | none@default | 1KB | 1.63M | 1.55GB/s | 100%/100% | 11.8/20.5MB | - |
| none | lz4@fast | 1KB | 1.00M | 980.1MB/s | 100%/100% | 11.8/20.5MB | 55.5% |
| none | lz4@default | 1KB | 998.8K | 975.3MB/s | 100%/100% | 11.5/24.8MB | 55.5% |
| none | zstd@default | 1KB | 183.4K | 179.1MB/s | 100%/100% | 11.5/21.5MB | 35.2% |
| none | zstd@high-ratio | 1KB | 180.7K | 176.5MB/s | 100%/100% | 12.0/26.0MB | 33.3% |
| none | snappy@default | 1KB | 881.6K | 860.9MB/s | 100%/100% | 11.7/25.5MB | 50.8% |
| none | none@default | 8KB | 167.5K | 1.28GB/s | 100%/100% | 11.5/19.9MB | - |
| none | lz4@fast | 8KB | 140.5K | 1.07GB/s | 100%/100% | 11.7/24.5MB | 45.9% |
| none | lz4@default | 8KB | 132.6K | 1.01GB/s | 100%/100% | 11.5/24.5MB | 45.9% |
| none | zstd@default | 8KB | 47.1K | 368.1MB/s | 100%/100% | 11.9/26.5MB | 24.2% |
| none | zstd@high-ratio | 8KB | 48.7K | 380.5MB/s | 100%/100% | 11.7/26.0MB | 21.9% |
| none | snappy@default | 8KB | 147.5K | 1.13GB/s | 100%/100% | 11.7/20.2MB | 38.4% |
| none | none@default | 64KB | 23.1K | 1.41GB/s | 100%/100% | 12.0/23.5MB | - |
| none | lz4@fast | 64KB | 24.4K | 1.49GB/s | 100%/100% | 11.9/25.3MB | 43.6% |
| none | lz4@default | 64KB | 22.6K | 1.38GB/s | 100%/100% | 11.7/20.3MB | 43.6% |
| none | zstd@default | 64KB | 9.9K | 620.9MB/s | 100%/100% | 12.1/21.1MB | 23.8% |
| none | zstd@high-ratio | 64KB | 10.1K | 628.6MB/s | 100%/100% | 11.8/20.9MB | 21.0% |
| none | snappy@default | 64KB | 16.0K | 998.8MB/s | 100%/100% | 12.0/21.0MB | 36.2% |
| none | none@default | 300KB | 4.9K | 1.41GB/s | 100%/100% | 12.5/28.6MB | - |
| none | lz4@fast | 300KB | 3.2K | 942.5MB/s | 100%/100% | 12.6/21.3MB | 38.3% |
| none | lz4@default | 300KB | 3.2K | 940.4MB/s | 100%/100% | 12.7/21.2MB | 38.3% |
| none | zstd@default | 300KB | 1.8K | 518.5MB/s | 100%/100% | 12.7/27.5MB | 23.4% |
| none | zstd@high-ratio | 300KB | 1.8K | 518.8MB/s | 100%/100% | 12.6/27.7MB | 20.6% |
| none | snappy@default | 300KB | 1.1K | 315.1MB/s | 100%/100% | 12.5/26.3MB | 36.3% |

##### 压缩 + 加密组合

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| aes-128-gcm | lz4@fast | 200B | 1.74M | 332.0MB/s | 100%/100% | 12.2/25.1MB | 76.6% |
| aes-256-gcm | lz4@fast | 200B | 1.83M | 348.6MB/s | 100%/100% | 12.0/25.4MB | 76.6% |
| chacha20-poly1305-ietf | lz4@fast | 200B | 1.10M | 210.5MB/s | 100%/100% | 12.0/25.6MB | 76.6% |
| aes-128-gcm | lz4@default | 200B | 1.90M | 361.7MB/s | 100%/100% | 12.3/25.4MB | 76.6% |
| aes-256-gcm | lz4@default | 200B | 1.89M | 361.0MB/s | 100%/100% | 12.3/25.4MB | 76.6% |
| chacha20-poly1305-ietf | lz4@default | 200B | 1.10M | 210.1MB/s | 100%/100% | 12.0/25.4MB | 76.6% |
| aes-128-gcm | zstd@default | 200B | 1.93M | 367.7MB/s | 100%/100% | 12.2/25.2MB | 66.1% |
| aes-256-gcm | zstd@default | 200B | 1.88M | 359.4MB/s | 100%/100% | 12.0/25.5MB | 66.1% |
| chacha20-poly1305-ietf | zstd@default | 200B | 1.10M | 209.6MB/s | 100%/100% | 11.9/25.5MB | 66.1% |
| aes-128-gcm | zstd@high-ratio | 200B | 1.91M | 365.2MB/s | 100%/100% | 12.2/25.5MB | 65.6% |
| aes-256-gcm | zstd@high-ratio | 200B | 1.85M | 353.0MB/s | 100%/100% | 12.2/25.5MB | 65.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 200B | 1.10M | 210.1MB/s | 100%/100% | 12.0/25.9MB | 65.6% |
| aes-128-gcm | snappy@default | 200B | 1.89M | 360.9MB/s | 100%/100% | 12.3/25.4MB | 74.5% |
| aes-256-gcm | snappy@default | 200B | 1.41M | 269.0MB/s | 100%/100% | 12.3/24.9MB | 74.5% |
| chacha20-poly1305-ietf | snappy@default | 200B | 993.3K | 189.5MB/s | 100%/100% | 12.0/26.1MB | 74.5% |
| aes-128-gcm | lz4@fast | 1KB | 576.1K | 562.6MB/s | 100%/100% | 12.2/26.0MB | 55.5% |
| aes-256-gcm | lz4@fast | 1KB | 673.1K | 657.3MB/s | 100%/100% | 12.2/25.2MB | 55.5% |
| chacha20-poly1305-ietf | lz4@fast | 1KB | 567.2K | 553.9MB/s | 100%/100% | 12.0/26.0MB | 55.5% |
| aes-128-gcm | lz4@default | 1KB | 737.2K | 719.9MB/s | 100%/100% | 12.5/25.7MB | 55.5% |
| aes-256-gcm | lz4@default | 1KB | 733.2K | 716.0MB/s | 100%/100% | 12.2/25.5MB | 55.5% |
| chacha20-poly1305-ietf | lz4@default | 1KB | 565.7K | 552.4MB/s | 100%/100% | 12.2/25.7MB | 55.5% |
| aes-128-gcm | zstd@default | 1KB | 169.3K | 165.3MB/s | 100%/100% | 12.5/27.0MB | 35.2% |
| aes-256-gcm | zstd@default | 1KB | 173.1K | 169.1MB/s | 100%/100% | 12.7/26.7MB | 35.2% |
| chacha20-poly1305-ietf | zstd@default | 1KB | 158.5K | 154.8MB/s | 100%/100% | 12.3/26.5MB | 35.2% |
| aes-128-gcm | zstd@high-ratio | 1KB | 162.8K | 159.0MB/s | 100%/100% | 12.7/26.8MB | 33.3% |
| aes-256-gcm | zstd@high-ratio | 1KB | 174.9K | 170.8MB/s | 100%/100% | 12.8/26.5MB | 33.3% |
| chacha20-poly1305-ietf | zstd@high-ratio | 1KB | 158.4K | 154.7MB/s | 100%/100% | 12.5/26.5MB | 33.3% |
| aes-128-gcm | snappy@default | 1KB | 664.7K | 649.1MB/s | 100%/100% | 12.3/26.0MB | 50.8% |
| aes-256-gcm | snappy@default | 1KB | 702.1K | 685.7MB/s | 100%/100% | 12.3/25.8MB | 50.8% |
| chacha20-poly1305-ietf | snappy@default | 1KB | 510.0K | 498.0MB/s | 100%/100% | 12.0/26.1MB | 50.8% |
| aes-128-gcm | lz4@fast | 8KB | 56.6K | 442.5MB/s | 100%/100% | 12.5/25.7MB | 45.9% |
| aes-256-gcm | lz4@fast | 8KB | 135.6K | 1.03GB/s | 100%/100% | 12.3/25.4MB | 45.9% |
| chacha20-poly1305-ietf | lz4@fast | 8KB | 129.3K | 1009.8MB/s | 100%/100% | 12.1/25.2MB | 45.9% |
| aes-128-gcm | lz4@default | 8KB | 157.8K | 1.20GB/s | 100%/100% | 12.5/25.3MB | 45.9% |
| aes-256-gcm | lz4@default | 8KB | 156.0K | 1.19GB/s | 100%/100% | 12.5/25.0MB | 45.9% |
| chacha20-poly1305-ietf | lz4@default | 8KB | 110.9K | 866.7MB/s | 100%/100% | 12.2/25.2MB | 45.9% |
| aes-128-gcm | zstd@default | 8KB | 50.2K | 392.1MB/s | 100%/100% | 12.7/26.6MB | 24.2% |
| aes-256-gcm | zstd@default | 8KB | 46.1K | 360.3MB/s | 100%/100% | 12.7/26.5MB | 24.2% |
| chacha20-poly1305-ietf | zstd@default | 8KB | 15.3K | 119.8MB/s | 100%/100% | 12.5/26.3MB | 24.2% |
| aes-128-gcm | zstd@high-ratio | 8KB | 22.6K | 176.8MB/s | 100%/100% | 12.4/26.2MB | 21.9% |
| aes-256-gcm | zstd@high-ratio | 8KB | 50.9K | 397.5MB/s | 100%/100% | 12.6/26.5MB | 21.9% |
| chacha20-poly1305-ietf | zstd@high-ratio | 8KB | 50.9K | 397.5MB/s | 100%/100% | 12.5/26.1MB | 21.9% |
| aes-128-gcm | snappy@default | 8KB | 140.1K | 1.07GB/s | 100%/100% | 12.1/26.2MB | 38.4% |
| aes-256-gcm | snappy@default | 8KB | 135.5K | 1.03GB/s | 100%/100% | 12.8/26.0MB | 38.4% |
| chacha20-poly1305-ietf | snappy@default | 8KB | 117.6K | 918.9MB/s | 100%/100% | 12.2/25.6MB | 38.4% |
| aes-128-gcm | lz4@fast | 64KB | 24.5K | 1.50GB/s | 100%/100% | 12.6/25.6MB | 43.6% |
| aes-256-gcm | lz4@fast | 64KB | 24.1K | 1.47GB/s | 100%/100% | 12.5/25.6MB | 43.6% |
| chacha20-poly1305-ietf | lz4@fast | 64KB | 21.8K | 1.33GB/s | 100%/100% | 12.2/25.6MB | 43.6% |
| aes-128-gcm | lz4@default | 64KB | 25.0K | 1.53GB/s | 100%/100% | 12.8/25.9MB | 43.6% |
| aes-256-gcm | lz4@default | 64KB | 24.7K | 1.51GB/s | 100%/100% | 12.6/25.7MB | 43.6% |
| chacha20-poly1305-ietf | lz4@default | 64KB | 21.5K | 1.31GB/s | 100%/100% | 12.3/25.7MB | 43.6% |
| aes-128-gcm | zstd@default | 64KB | 10.0K | 622.4MB/s | 100%/100% | 12.6/26.8MB | 23.8% |
| aes-256-gcm | zstd@default | 64KB | 10.0K | 626.0MB/s | 100%/100% | 12.5/26.8MB | 23.8% |
| chacha20-poly1305-ietf | zstd@default | 64KB | 9.8K | 609.9MB/s | 100%/100% | 12.2/26.4MB | 23.8% |
| aes-128-gcm | zstd@high-ratio | 64KB | 10.2K | 638.3MB/s | 100%/100% | 12.8/26.8MB | 21.0% |
| aes-256-gcm | zstd@high-ratio | 64KB | 10.1K | 632.9MB/s | 100%/100% | 12.8/26.9MB | 21.0% |
| chacha20-poly1305-ietf | zstd@high-ratio | 64KB | 8.9K | 554.7MB/s | 100%/100% | 12.6/26.4MB | 21.0% |
| aes-128-gcm | snappy@default | 64KB | 16.2K | 1010.1MB/s | 100%/100% | 12.7/26.5MB | 36.2% |
| aes-256-gcm | snappy@default | 64KB | 15.3K | 957.0MB/s | 100%/100% | 12.5/26.1MB | 36.2% |
| chacha20-poly1305-ietf | snappy@default | 64KB | 12.0K | 747.0MB/s | 100%/100% | 12.3/26.1MB | 36.2% |
| aes-128-gcm | lz4@fast | 300KB | 2.2K | 637.5MB/s | 100%/100% | 13.3/26.4MB | 38.3% |
| aes-256-gcm | lz4@fast | 300KB | 3.5K | 1.00GB/s | 100%/100% | 13.4/26.6MB | 38.3% |
| chacha20-poly1305-ietf | lz4@fast | 300KB | 2.9K | 842.7MB/s | 100%/100% | 13.4/26.6MB | 38.3% |
| aes-128-gcm | lz4@default | 300KB | 3.3K | 956.9MB/s | 100%/100% | 13.6/26.5MB | 38.3% |
| aes-256-gcm | lz4@default | 300KB | 3.4K | 998.0MB/s | 100%/100% | 13.3/26.2MB | 38.3% |
| chacha20-poly1305-ietf | lz4@default | 300KB | 2.0K | 586.5MB/s | 100%/100% | 13.2/26.4MB | 38.3% |
| aes-128-gcm | zstd@default | 300KB | 1.7K | 512.1MB/s | 100%/100% | 13.5/28.2MB | 23.4% |
| aes-256-gcm | zstd@default | 300KB | 1.8K | 515.1MB/s | 100%/100% | 13.4/28.1MB | 23.4% |
| chacha20-poly1305-ietf | zstd@default | 300KB | 1.7K | 494.8MB/s | 100%/100% | 13.1/28.0MB | 23.4% |
| aes-128-gcm | zstd@high-ratio | 300KB | 1.8K | 512.7MB/s | 100%/100% | 13.3/28.3MB | 20.6% |
| aes-256-gcm | zstd@high-ratio | 300KB | 1.7K | 510.7MB/s | 100%/100% | 13.4/27.9MB | 20.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 300KB | 1.7K | 487.5MB/s | 100%/100% | 13.3/28.1MB | 20.6% |
| aes-128-gcm | snappy@default | 300KB | 2.5K | 738.4MB/s | 100%/100% | 13.5/28.0MB | 36.3% |
| aes-256-gcm | snappy@default | 300KB | 2.5K | 738.4MB/s | 100%/100% | 13.7/25.1MB | 36.3% |
| chacha20-poly1305-ietf | snappy@default | 300KB | 2.4K | 689.1MB/s | 100%/100% | 13.0/26.9MB | 36.3% |

</details>

#### 4.3.3 Windows 原生 (MSVC, /O2)

![Windows 吞吐量曲线](benchmark/2026-12/line-throughput-combos-windows.svg)

![Windows QPS 曲线](benchmark/2026-12/line-qps-combos-windows.svg)

Windows 环境下有三点与 Linux 明显不同：
- **裸 `chacha20` 没有带来更高的吞吐**：只有明文的 19%–96%，与 `chacha20-poly1305-ietf` 处于同一量级（为其 0.64–1.31 倍），且没有认证标签。
- **AES-GCM 降幅偏大**：开启 AES-GCM 后吞吐下降到明文的 10%–84%（8KB 及以上为 10%–26%），反而低于 `chacha20-poly1305-ietf`（8KB 及以上为 15%–47%），原因尚未定位。Windows 静态构建链接的是 LibreSSL 4.4.0，与 Linux 的 OpenSSL 实现不同。
- **大包下“先压缩再加密”明显快于“仅加密”**（例如 300KB `chacha20-poly1305-ietf` 仅加密为 127.3 MB/s，叠加 `lz4@default` 后达到 474.9 MB/s），因为压缩减少了进入加密和 Windows TCP 回环的字节量。

<details>
<summary>展开 Windows 原生全部 130 组完整数据表</summary>

##### 仅加密（无压缩）

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| none | none@default | 200B | 1.16M | 220.7MB/s | 100%/100% | 11.2/29.4MB | - |
| aes-128-gcm | none@default | 200B | 427.4K | 81.5MB/s | 98%/100% | 11.4/29.4MB | - |
| aes-192-gcm | none@default | 200B | 395.5K | 75.4MB/s | 99%/99% | 11.4/29.6MB | - |
| aes-256-gcm | none@default | 200B | 367.9K | 70.2MB/s | 100%/100% | 11.3/29.9MB | - |
| chacha20 | none@default | 200B | 515.8K | 98.4MB/s | 99%/98% | 12.1/30.4MB | - |
| chacha20-poly1305-ietf | none@default | 200B | 623.9K | 119.0MB/s | 100%/100% | 11.4/29.4MB | - |
| none | none@default | 1KB | 220.5K | 215.4MB/s | 100%/98% | 11.3/27.6MB | - |
| aes-128-gcm | none@default | 1KB | 185.3K | 180.9MB/s | 100%/100% | 11.5/28.9MB | - |
| aes-192-gcm | none@default | 1KB | 169.0K | 165.0MB/s | 100%/100% | 11.5/28.7MB | - |
| aes-256-gcm | none@default | 1KB | 149.0K | 145.5MB/s | 100%/100% | 11.5/28.6MB | - |
| chacha20 | none@default | 1KB | 212.0K | 207.0MB/s | 99%/99% | 11.4/28.8MB | - |
| chacha20-poly1305-ietf | none@default | 1KB | 162.0K | 158.2MB/s | 100%/100% | 11.4/28.6MB | - |
| none | none@default | 8KB | 129.1K | 1008.9MB/s | 100%/100% | 11.4/20.1MB | - |
| aes-128-gcm | none@default | 8KB | 25.4K | 198.6MB/s | 100%/100% | 11.6/27.8MB | - |
| aes-192-gcm | none@default | 8KB | 22.8K | 178.3MB/s | 100%/100% | 11.6/27.8MB | - |
| aes-256-gcm | none@default | 8KB | 21.4K | 167.4MB/s | 100%/100% | 11.6/27.8MB | - |
| chacha20 | none@default | 8KB | 31.8K | 248.7MB/s | 100%/99% | 11.6/27.0MB | - |
| chacha20-poly1305-ietf | none@default | 8KB | 49.5K | 386.7MB/s | 100%/100% | 11.5/27.1MB | - |
| none | none@default | 64KB | 7.9K | 496.7MB/s | 100%/100% | 11.4/26.4MB | - |
| aes-128-gcm | none@default | 64KB | 2.0K | 126.7MB/s | 100%/100% | 11.6/27.5MB | - |
| aes-192-gcm | none@default | 64KB | 1.8K | 113.6MB/s | 100%/100% | 11.6/27.5MB | - |
| aes-256-gcm | none@default | 64KB | 1.6K | 99.5MB/s | 99%/100% | 11.6/27.6MB | - |
| chacha20 | none@default | 64KB | 3.1K | 194.7MB/s | 100%/100% | 11.6/27.2MB | - |
| chacha20-poly1305-ietf | none@default | 64KB | 3.8K | 235.2MB/s | 100%/100% | 11.6/27.3MB | - |
| none | none@default | 300KB | 2.8K | 825.9MB/s | 100%/100% | 11.9/25.6MB | - |
| aes-128-gcm | none@default | 300KB | 277 | 81.2MB/s | 100%/99% | 12.5/27.3MB | - |
| aes-192-gcm | none@default | 300KB | 277 | 81.2MB/s | 100%/99% | 12.5/27.3MB | - |
| aes-256-gcm | none@default | 300KB | 270 | 79.2MB/s | 100%/99% | 12.5/27.3MB | - |
| chacha20 | none@default | 300KB | 530 | 155.2MB/s | 100%/99% | 12.3/27.2MB | - |
| chacha20-poly1305-ietf | none@default | 300KB | 435 | 127.3MB/s | 98%/97% | 12.5/27.2MB | - |

##### 仅压缩（无加密）

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| none | none@default | 200B | 1.16M | 220.7MB/s | 100%/100% | 11.2/29.4MB | - |
| none | lz4@fast | 200B | 1.15M | 219.6MB/s | 100%/100% | 11.2/29.0MB | 76.6% |
| none | lz4@default | 200B | 1.20M | 229.0MB/s | 100%/100% | 11.2/29.0MB | 76.6% |
| none | zstd@default | 200B | 1.27M | 242.5MB/s | 99%/100% | 11.2/28.3MB | 66.1% |
| none | zstd@high-ratio | 200B | 1.26M | 240.0MB/s | 100%/100% | 11.1/29.0MB | 65.6% |
| none | snappy@default | 200B | 1.14M | 216.7MB/s | 100%/99% | 11.2/30.0MB | 73.4% |
| none | none@default | 1KB | 220.5K | 215.4MB/s | 100%/98% | 11.3/27.6MB | - |
| none | lz4@fast | 1KB | 370.3K | 361.6MB/s | 100%/99% | 11.3/28.3MB | 55.5% |
| none | lz4@default | 1KB | 362.1K | 353.7MB/s | 100%/100% | 11.3/27.9MB | 55.5% |
| none | zstd@default | 1KB | 161.9K | 158.1MB/s | 100%/100% | 11.4/29.2MB | 35.2% |
| none | zstd@high-ratio | 1KB | 156.9K | 153.2MB/s | 100%/99% | 11.4/29.3MB | 33.3% |
| none | snappy@default | 1KB | 434.0K | 423.9MB/s | 100%/100% | 11.2/28.5MB | 50.5% |
| none | none@default | 8KB | 129.1K | 1008.9MB/s | 100%/100% | 11.4/20.1MB | - |
| none | lz4@fast | 8KB | 75.9K | 593.0MB/s | 100%/100% | 11.5/28.1MB | 45.9% |
| none | lz4@default | 8KB | 90.8K | 709.1MB/s | 100%/100% | 11.4/28.1MB | 45.9% |
| none | zstd@default | 8KB | 56.6K | 442.3MB/s | 100%/98% | 11.5/28.9MB | 24.2% |
| none | zstd@high-ratio | 8KB | 56.8K | 443.6MB/s | 100%/98% | 11.5/28.8MB | 21.9% |
| none | snappy@default | 8KB | 75.1K | 586.9MB/s | 99%/99% | 11.3/27.6MB | 38.4% |
| none | none@default | 64KB | 7.9K | 496.7MB/s | 100%/100% | 11.4/26.4MB | - |
| none | lz4@fast | 64KB | 9.4K | 584.9MB/s | 100%/99% | 11.4/27.3MB | 43.6% |
| none | lz4@default | 64KB | 8.6K | 539.8MB/s | 100%/99% | 11.4/27.5MB | 43.6% |
| none | zstd@default | 64KB | 6.0K | 376.6MB/s | 100%/100% | 11.6/28.7MB | 23.8% |
| none | zstd@high-ratio | 64KB | 6.0K | 374.3MB/s | 100%/99% | 11.6/28.5MB | 21.0% |
| none | snappy@default | 64KB | 11.5K | 716.5MB/s | 100%/99% | 11.4/27.3MB | 36.2% |
| none | none@default | 300KB | 2.8K | 825.9MB/s | 100%/100% | 11.9/25.6MB | - |
| none | lz4@fast | 300KB | 1.5K | 437.4MB/s | 99%/99% | 12.0/27.4MB | 38.3% |
| none | lz4@default | 300KB | 1.5K | 444.7MB/s | 98%/99% | 12.0/27.4MB | 38.3% |
| none | zstd@default | 300KB | 998 | 292.4MB/s | 100%/100% | 12.1/29.2MB | 23.4% |
| none | zstd@high-ratio | 300KB | 968 | 283.6MB/s | 100%/100% | 12.0/29.1MB | 20.6% |
| none | snappy@default | 300KB | 2.5K | 724.7MB/s | 100%/100% | 12.0/27.9MB | 36.3% |

##### 压缩 + 加密组合

| 加密 | 压缩 | 包长 | QPS | 吞吐量(payload) | CPU 收/发 | 峰值内存 收/发 | 实测压缩率 |
|---|---|---:|---:|---:|---|---|---:|
| aes-128-gcm | lz4@fast | 200B | 471.6K | 90.0MB/s | 100%/99% | 11.4/29.3MB | 76.6% |
| aes-256-gcm | lz4@fast | 200B | 236.4K | 45.1MB/s | 87%/95% | 11.4/29.7MB | 76.6% |
| chacha20-poly1305-ietf | lz4@fast | 200B | 632.6K | 120.7MB/s | 100%/100% | 11.4/29.6MB | 76.6% |
| aes-128-gcm | lz4@default | 200B | 431.2K | 82.3MB/s | 100%/98% | 11.4/29.4MB | 76.6% |
| aes-256-gcm | lz4@default | 200B | 359.8K | 68.6MB/s | 100%/100% | 11.4/29.4MB | 76.6% |
| chacha20-poly1305-ietf | lz4@default | 200B | 585.9K | 111.7MB/s | 99%/100% | 11.4/29.4MB | 76.6% |
| aes-128-gcm | zstd@default | 200B | 470.4K | 89.7MB/s | 100%/98% | 11.3/29.3MB | 66.1% |
| aes-256-gcm | zstd@default | 200B | 422.1K | 80.5MB/s | 100%/100% | 11.4/29.3MB | 66.1% |
| chacha20-poly1305-ietf | zstd@default | 200B | 603.2K | 115.1MB/s | 100%/100% | 11.4/29.5MB | 66.1% |
| aes-128-gcm | zstd@high-ratio | 200B | 430.9K | 82.2MB/s | 100%/100% | 11.4/29.4MB | 65.6% |
| aes-256-gcm | zstd@high-ratio | 200B | 418.0K | 79.7MB/s | 100%/100% | 11.4/29.7MB | 65.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 200B | 638.1K | 121.7MB/s | 100%/100% | 11.4/29.4MB | 65.6% |
| aes-128-gcm | snappy@default | 200B | 357.2K | 68.1MB/s | 98%/98% | 11.4/29.3MB | 73.4% |
| aes-256-gcm | snappy@default | 200B | 307.2K | 58.6MB/s | 100%/100% | 11.4/29.4MB | 73.4% |
| chacha20-poly1305-ietf | snappy@default | 200B | 477.6K | 91.1MB/s | 98%/99% | 11.4/29.2MB | 73.4% |
| aes-128-gcm | lz4@fast | 1KB | 192.1K | 187.6MB/s | 98%/98% | 11.4/28.8MB | 55.5% |
| aes-256-gcm | lz4@fast | 1KB | 164.8K | 160.9MB/s | 98%/98% | 11.4/28.8MB | 55.5% |
| chacha20-poly1305-ietf | lz4@fast | 1KB | 178.9K | 174.7MB/s | 99%/99% | 11.4/28.3MB | 55.5% |
| aes-128-gcm | lz4@default | 1KB | 208.7K | 203.8MB/s | 100%/100% | 11.4/29.0MB | 55.5% |
| aes-256-gcm | lz4@default | 1KB | 180.2K | 176.0MB/s | 99%/100% | 11.4/28.9MB | 55.5% |
| chacha20-poly1305-ietf | lz4@default | 1KB | 182.8K | 178.5MB/s | 100%/100% | 11.4/28.2MB | 55.5% |
| aes-128-gcm | zstd@default | 1KB | 121.1K | 118.2MB/s | 100%/100% | 11.6/29.6MB | 35.2% |
| aes-256-gcm | zstd@default | 1KB | 113.1K | 110.4MB/s | 100%/100% | 11.5/29.7MB | 35.2% |
| chacha20-poly1305-ietf | zstd@default | 1KB | 135.2K | 132.1MB/s | 100%/100% | 11.6/29.6MB | 35.2% |
| aes-128-gcm | zstd@high-ratio | 1KB | 123.0K | 120.1MB/s | 100%/100% | 11.5/29.5MB | 33.3% |
| aes-256-gcm | zstd@high-ratio | 1KB | 113.6K | 110.9MB/s | 100%/100% | 11.6/29.5MB | 33.3% |
| chacha20-poly1305-ietf | zstd@high-ratio | 1KB | 135.9K | 132.7MB/s | 100%/100% | 11.6/29.6MB | 33.3% |
| aes-128-gcm | snappy@default | 1KB | 172.7K | 168.7MB/s | 99%/99% | 11.5/28.8MB | 50.5% |
| aes-256-gcm | snappy@default | 1KB | 142.9K | 139.6MB/s | 99%/100% | 11.5/28.9MB | 50.5% |
| chacha20-poly1305-ietf | snappy@default | 1KB | 261.8K | 255.7MB/s | 100%/100% | 11.4/29.3MB | 50.5% |
| aes-128-gcm | lz4@fast | 8KB | 44.2K | 345.4MB/s | 96%/95% | 11.6/28.9MB | 45.9% |
| aes-256-gcm | lz4@fast | 8KB | 27.7K | 216.3MB/s | 96%/96% | 11.6/28.9MB | 45.9% |
| chacha20-poly1305-ietf | lz4@fast | 8KB | 53.1K | 414.8MB/s | 96%/96% | 11.6/28.3MB | 45.9% |
| aes-128-gcm | lz4@default | 8KB | 28.2K | 220.4MB/s | 98%/98% | 11.6/28.7MB | 45.9% |
| aes-256-gcm | lz4@default | 8KB | 24.3K | 189.8MB/s | 98%/99% | 11.6/28.9MB | 45.9% |
| chacha20-poly1305-ietf | lz4@default | 8KB | 54.8K | 428.0MB/s | 99%/100% | 11.6/28.9MB | 45.9% |
| aes-128-gcm | zstd@default | 8KB | 25.1K | 195.9MB/s | 100%/100% | 11.7/29.6MB | 24.2% |
| aes-256-gcm | zstd@default | 8KB | 22.9K | 178.8MB/s | 100%/100% | 11.7/29.7MB | 24.2% |
| chacha20-poly1305-ietf | zstd@default | 8KB | 32.0K | 250.3MB/s | 100%/100% | 11.7/29.4MB | 24.2% |
| aes-128-gcm | zstd@high-ratio | 8KB | 24.7K | 192.7MB/s | 100%/100% | 11.7/29.6MB | 21.9% |
| aes-256-gcm | zstd@high-ratio | 8KB | 22.7K | 177.4MB/s | 100%/100% | 11.7/29.6MB | 21.9% |
| chacha20-poly1305-ietf | zstd@high-ratio | 8KB | 32.4K | 253.2MB/s | 100%/100% | 11.6/29.6MB | 21.9% |
| aes-128-gcm | snappy@default | 8KB | 40.2K | 313.7MB/s | 100%/99% | 11.5/28.9MB | 38.4% |
| aes-256-gcm | snappy@default | 8KB | 32.2K | 251.5MB/s | 100%/100% | 11.5/29.0MB | 38.4% |
| chacha20-poly1305-ietf | snappy@default | 8KB | 62.2K | 485.6MB/s | 100%/100% | 11.5/29.0MB | 38.4% |
| aes-128-gcm | lz4@fast | 64KB | 3.9K | 246.3MB/s | 100%/100% | 11.6/27.5MB | 43.6% |
| aes-256-gcm | lz4@fast | 64KB | 3.4K | 212.3MB/s | 100%/100% | 11.6/28.6MB | 43.6% |
| chacha20-poly1305-ietf | lz4@fast | 64KB | 8.2K | 515.1MB/s | 100%/100% | 11.6/27.8MB | 43.6% |
| aes-128-gcm | lz4@default | 64KB | 3.9K | 244.8MB/s | 100%/100% | 11.6/27.5MB | 43.6% |
| aes-256-gcm | lz4@default | 64KB | 3.4K | 212.9MB/s | 100%/99% | 11.6/27.5MB | 43.6% |
| chacha20-poly1305-ietf | lz4@default | 64KB | 8.1K | 506.6MB/s | 100%/100% | 11.6/27.8MB | 43.6% |
| aes-128-gcm | zstd@default | 64KB | 3.9K | 243.1MB/s | 100%/100% | 11.9/28.9MB | 23.8% |
| aes-256-gcm | zstd@default | 64KB | 3.3K | 208.7MB/s | 100%/100% | 12.0/29.0MB | 23.8% |
| chacha20-poly1305-ietf | zstd@default | 64KB | 4.7K | 296.6MB/s | 100%/100% | 11.9/28.7MB | 23.8% |
| aes-128-gcm | zstd@high-ratio | 64KB | 4.0K | 251.6MB/s | 100%/100% | 12.0/29.0MB | 21.0% |
| aes-256-gcm | zstd@high-ratio | 64KB | 3.3K | 208.5MB/s | 100%/100% | 11.9/28.9MB | 21.0% |
| chacha20-poly1305-ietf | zstd@high-ratio | 64KB | 5.2K | 323.0MB/s | 100%/100% | 12.0/28.9MB | 21.0% |
| aes-128-gcm | snappy@default | 64KB | 4.4K | 274.5MB/s | 99%/100% | 11.6/27.8MB | 36.2% |
| aes-256-gcm | snappy@default | 64KB | 4.0K | 250.8MB/s | 100%/100% | 11.6/27.8MB | 36.2% |
| chacha20-poly1305-ietf | snappy@default | 64KB | 8.0K | 497.9MB/s | 100%/100% | 11.5/27.7MB | 36.2% |
| aes-128-gcm | lz4@fast | 300KB | 841 | 246.3MB/s | 100%/100% | 12.3/27.9MB | 38.3% |
| aes-256-gcm | lz4@fast | 300KB | 701 | 205.4MB/s | 100%/100% | 12.2/27.9MB | 38.3% |
| chacha20-poly1305-ietf | lz4@fast | 300KB | 1.6K | 475.5MB/s | 100%/100% | 12.2/28.0MB | 38.3% |
| aes-128-gcm | lz4@default | 300KB | 849 | 248.7MB/s | 100%/100% | 12.2/27.9MB | 38.3% |
| aes-256-gcm | lz4@default | 300KB | 685 | 200.7MB/s | 100%/100% | 12.3/27.9MB | 38.3% |
| chacha20-poly1305-ietf | lz4@default | 300KB | 1.6K | 474.9MB/s | 100%/99% | 12.3/27.9MB | 38.3% |
| aes-128-gcm | zstd@default | 300KB | 665 | 194.7MB/s | 100%/100% | 12.3/29.3MB | 23.4% |
| aes-256-gcm | zstd@default | 300KB | 655 | 191.8MB/s | 100%/100% | 12.3/29.2MB | 23.4% |
| chacha20-poly1305-ietf | zstd@default | 300KB | 933 | 273.3MB/s | 100%/99% | 12.2/29.2MB | 23.4% |
| aes-128-gcm | zstd@high-ratio | 300KB | 750 | 219.7MB/s | 100%/99% | 12.3/29.2MB | 20.6% |
| aes-256-gcm | zstd@high-ratio | 300KB | 610 | 178.7MB/s | 100%/100% | 12.3/29.2MB | 20.6% |
| chacha20-poly1305-ietf | zstd@high-ratio | 300KB | 860 | 252.0MB/s | 99%/100% | 12.3/29.2MB | 20.6% |
| aes-128-gcm | snappy@default | 300KB | 1.0K | 304.3MB/s | 100%/100% | 12.2/28.0MB | 36.3% |
| aes-256-gcm | snappy@default | 300KB | 838 | 245.6MB/s | 100%/100% | 12.3/28.2MB | 36.3% |
| chacha20-poly1305-ietf | snappy@default | 300KB | 1.9K | 557.0MB/s | 100%/100% | 12.2/28.3MB | 36.3% |

</details>

#### 4.3.4 snappy 与 lz4 / zstd 的对比

`snappy@default` 是首轮测试之后补测的：Linux、WSL2（两种分配器）和 Windows 各用 `4c0691c` 加上压测工具改动的构建单独运行了 20 组（`none`、`aes-128-gcm`、`aes-256-gcm`、`chacha20-poly1305-ietf` × 5 档包长），对照用的无压缩、lz4 和 zstd 数据来自首轮。snappy 只有一种配置，各协议等级都按默认级别处理。200B 不触发压缩，下面的表格从 1KB 开始。

测试负载的实测压缩率（表中为 Linux 的结果，WSL2 与之相同，Windows 见表下说明）：

| 压缩 | 1KB | 8KB | 64KB | 300KB |
|---|---:|---:|---:|---:|
| `lz4@default` | 55.5% | 45.9% | 43.6% | 38.3% |
| `snappy@default` | 50.8% | 38.4% | 36.2% | 36.3% |
| `zstd@default` | 35.2% | 24.2% | 23.8% | 23.4% |

Windows 与其余平台使用同一版本的 snappy 源码（1.3.1，cmake-toolset 第三方包），编译器不同（MSVC 对 GCC 14.2），同一负载的压缩结果略有差别：200B 档为 73.4%（其余平台 74.5%），1KB 档为 50.5%（50.8%），8KB 及以上相差不到 0.05 个百分点。

无加密时各平台单对满载的吞吐量（payload）：

| 包长 | 压缩 | Linux (mimalloc) | WSL2 (mimalloc) | WSL2 (glibc) | Windows (MSVC) |
|---|---|---:|---:|---:|---:|
| 1KB | 无 | 2.39 GB/s | 1.93 GB/s | 1.55 GB/s | 215.4 MB/s |
| 1KB | `lz4@default` | 915.0 MB/s | 1.04 GB/s | 975.3 MB/s | 353.7 MB/s |
| 1KB | `snappy@default` | 819.1 MB/s | 908.9 MB/s | 860.9 MB/s | 423.9 MB/s |
| 1KB | `zstd@default` | 180.3 MB/s | 148.8 MB/s | 179.1 MB/s | 158.1 MB/s |
| 8KB | 无 | 3.24 GB/s | 1.36 GB/s | 1.28 GB/s | 1008.9 MB/s |
| 8KB | `lz4@default` | 1.08 GB/s | 1.36 GB/s | 1.01 GB/s | 709.1 MB/s |
| 8KB | `snappy@default` | 1022.8 MB/s | 1.17 GB/s | 1.13 GB/s | 586.9 MB/s |
| 8KB | `zstd@default` | 383.0 MB/s | 460.0 MB/s | 368.1 MB/s | 442.3 MB/s |
| 64KB | 无 | 5.63 GB/s | 3.97 GB/s | 1.41 GB/s | 496.7 MB/s |
| 64KB | `lz4@default` | 1.34 GB/s | 1.58 GB/s | 1.38 GB/s | 539.8 MB/s |
| 64KB | `snappy@default` | 1.11 GB/s | 1.30 GB/s | 998.8 MB/s | 716.5 MB/s |
| 64KB | `zstd@default` | 543.9 MB/s | 635.3 MB/s | 620.9 MB/s | 376.6 MB/s |
| 300KB | 无 | 7.09 GB/s | 4.13 GB/s | 1.41 GB/s | 825.9 MB/s |
| 300KB | `lz4@default` | 975.3 MB/s | 1.07 GB/s | 940.4 MB/s | 444.7 MB/s |
| 300KB | `snappy@default` | 1.11 GB/s | 1.29 GB/s | 315.1 MB/s | 724.7 MB/s |
| 300KB | `zstd@default` | 466.5 MB/s | 492.8 MB/s | 518.5 MB/s | 292.4 MB/s |

Linux（mimalloc）上叠加加密后的吞吐量（payload）：

| 加密 | 压缩 | 1KB | 8KB | 64KB | 300KB |
|---|---|---:|---:|---:|---:|
| `aes-128-gcm` | `lz4@default` | 653.7 MB/s | 1023.2 MB/s | 1.32 GB/s | 976.2 MB/s |
| `aes-128-gcm` | `snappy@default` | 604.5 MB/s | 966.0 MB/s | 1.07 GB/s | 1.10 GB/s |
| `aes-128-gcm` | `zstd@default` | 168.2 MB/s | 374.8 MB/s | 544.8 MB/s | 460.0 MB/s |
| `aes-256-gcm` | `lz4@default` | 647.2 MB/s | 1.01 GB/s | 1.28 GB/s | 949.4 MB/s |
| `aes-256-gcm` | `snappy@default` | 588.3 MB/s | 964.0 MB/s | 1.07 GB/s | 1.09 GB/s |
| `aes-256-gcm` | `zstd@default` | 168.5 MB/s | 384.7 MB/s | 544.0 MB/s | 471.7 MB/s |
| `chacha20-poly1305-ietf` | `lz4@default` | 477.7 MB/s | 868.1 MB/s | 1.12 GB/s | 836.7 MB/s |
| `chacha20-poly1305-ietf` | `snappy@default` | 440.3 MB/s | 808.8 MB/s | 954.0 MB/s | 988.1 MB/s |
| `chacha20-poly1305-ietf` | `zstd@default` | 150.0 MB/s | 358.1 MB/s | 492.4 MB/s | 443.6 MB/s |

- **单对测试中压缩率和速度都介于 `lz4@default` 与 `zstd@default` 之间**：压缩率比 `lz4@default` 低 2.0–7.4 个百分点，比 `zstd@default` 高 12.4–15.5 个百分点。Linux 无加密时，snappy 的吞吐在 1KB、8KB、64KB 下比 `lz4@default` 低 10%、7%、18%，在 300KB 下高 17%（1.11 GB/s 对 975.3 MB/s），是 `zstd@default` 的 2.1–4.5 倍。
- **叠加加密后关系不变**：三种加密下，snappy 在 1KB–64KB 的吞吐比同加密的 `lz4@default` 低 6%–18%，在 300KB 下高 15%–18%。在 snappy 之上再加密的额外开销也很小：`aes-128-gcm` 在 8KB、64KB、300KB 下只比无加密低 5.6%、2.9%、1.6%，`chacha20-poly1305-ietf` 低 20.9%、15.7%、13.4%（64KB 档 lz4 的对应值为 1.9% 和 16.8%）。
- **WSL2（mimalloc）上方向一致**：1KB、8KB、64KB 下比 `lz4@default` 低 14%、14%、17%，300KB 下高 21%。
- **WSL2（glibc）和 Windows 只用于判断量级**：WSL2（glibc）上 1KB–64KB 是 `zstd@default` 的 1.6–4.8 倍，但 300KB 档的 snappy 运行落在低档（315.1 MB/s，单次运行内最高/最低比 3.41），低于同档的 `zstd@default`（518.5 MB/s），不能据此比较。Windows 上 20 组的最高/最低比全部超过 1.10（最大 4.24），snappy 与 `lz4@default` 的先后在各档位不一致（1KB +20%、8KB −17%、64KB +33%、300KB +63%），是 `zstd@default` 的 1.3–2.7 倍。
- **分配器**：WSL2 上 snappy 的 20 组里 mimalloc 对 glibc 首轮有 18/20 组更快，1KB 和 8KB 档的差异在 −8%–6% 之间，64KB 档高 30%–54%。glibc 的 snappy 组没有重复轮，差值里可能混有批次波动（4.2 节中 `lz4@default` 的 64KB 档对 glibc 首轮高 14.3%，对重复轮只有 1.7%）。
- **单对测试中 snappy 的瓶颈在接收端**：发送端增加到 10 个以上以后，接收端的 snappy 聚合 QPS 仍与 2 节点相同（见 4.5.2 节），所以上表 snappy 的吞吐是接收端的解压上限，lz4 和 zstd 的吞吐是发送端的压缩上限，不是同一端的开销。

---

### 4.4 共享内存通道（`shm://` vs TCP）

共享内存段使用默认大小 256 MB，数据通道建立后两端进程的峰值 RSS 均升至约 270 MB（TCP 通道为 11–40 MB），确认数据实际经共享内存传输。

共享内存通道仅用于本机进程间高性能通信，按设计不启用加密与压缩：本机场景下不需要考虑跨网传输安全，也避免多浪费一次压缩和解压开销。本轮沿用统一矩阵脚本跑完了全部 22 种配置（不含后来补测的 snappy），三平台共 315 组带加密或压缩参数的 shm 运行均按预期协商为 `none/none`，实测速率与明文相当（例如 Linux 64KB `zstd@default` 在 TCP 上为 8.7K QPS / 543.9 MB/s，在 shm 上为 155.5K QPS / 9.49 GB/s，与 shm 明文的 158.3K QPS / 9.66 GB/s 处于同一水平）。因此本节只列出无加密无压缩的对比结果，其余 21 组作为同包长明文 shm 的重复测量保留在 CSV 中。

**消息完整性**：Linux 的 110 组 shm 运行接收到的消息条数都与发送端一致；WSL2 有 1 组少 1 条，Windows 有 5 组少 1–5 条，都出现在 64KB 和 300KB 档。原因已经用对照实验确认，是接收端的写入超时保护：发送端先推进写游标、再拷贝数据、最后标记写完；接收端读到“游标已推进但还没写完”的数据块后，超过 `conf_send_timeout_ms`（原默认 4ms）仍未写完，就按发送端已崩溃处理并跳过。发送端只是在写入过程中被调度走超过 4ms 时也会触发，之后发送端照常写完并计入已发送，所以 `errors` 为 0，丢失条数与 `seq_gaps` 相符。用外部进程把发送端每 100ms 挂起 8ms 可以稳定复现：Windows 丢失 64 条，Linux（WSL2）丢失 56 条；挂起接收端或只挂起 2ms 时丢失为 0。该问题在测试之后已修改（默认超时调到 1000ms 并改用单调墙钟计时），修改后的构建在同样的实验中丢失为 0。本报告的 shm 数据来自修改前的构建，每组最多 5 条的丢失对吞吐量和 QPS 的数字没有可见影响。

![各平台 TCP 与共享内存吞吐量对比](benchmark/2026-12/line-throughput-shm-platforms.svg)

![各平台 TCP 与共享内存 QPS 对比](benchmark/2026-12/line-qps-shm-platforms.svg)

#### 4.4.1 `shm://` 吞吐量与 QPS（无加密无压缩，括号内为相对同平台 TCP 的倍数）

| 包长 | Linux (mimalloc) QPS / 吞吐量 | WSL2 (glibc) QPS / 吞吐量 | Windows (MSVC) QPS / 吞吐量 |
|---|---:|---:|---:|
| 200B | 2.90M / 553.9 MB/s (0.73x) | 2.79M / 531.8 MB/s (0.70x) | 1.02M / 193.7 MB/s (0.88x) |
| 1KB | 2.26M / 2.16 GB/s (0.90x) | 2.30M / 2.20 GB/s (1.41x) | 1.07M / 1.02 GB/s (4.87x) |
| 8KB | 913.4K / 6.97 GB/s (2.15x) | 985.3K / 7.52 GB/s (5.88x) | 530.6K / 4.05 GB/s (4.11x) |
| 64KB | 158.3K / 9.66 GB/s (1.72x) | 74.1K / 4.52 GB/s (3.20x) | 61.8K / 3.77 GB/s (7.78x) |
| 300KB | 23.0K / 6.58 GB/s (0.93x) | 5.9K / 1.69 GB/s (1.20x) | 16.4K / 4.69 GB/s (5.82x) |

- **Windows 收益最大**：从 1KB 起达到 TCP 的 4.1–7.8 倍，8KB–300KB 单核输出 3.77–4.69 GB/s；200B 仍比 TCP 慢 12%。
- **WSL2 在 1KB 及以上占优**：按首轮 TCP 数据，8KB 和 64KB 达到 TCP 的 5.88 倍和 3.20 倍（7.52 GB/s 和 4.52 GB/s），1KB 为 1.41 倍，300KB 为 1.20 倍；200B 比 TCP 慢 30%。TCP 重复轮在 1KB 和 300KB 上更高，按重复轮计算这两档只有 1.13 倍和 1.05 倍。
- **Linux 仅在 8KB 和 64KB 占优**：分别达到 TCP 的 2.15 倍和 1.72 倍（6.97 GB/s 和 9.66 GB/s）。200B、1KB 和 300KB 的 shm 反而比 TCP 慢 27%、10% 和 7%：小包下 TCP 通道的合并发送减少了每条消息的处理开销，300KB 下 TCP 本身的吞吐（7.09 GB/s）已高于 shm（6.58 GB/s）。

其余 21 组带加密/压缩参数的配置在 shm 通道上相对无加密无压缩的速率比值范围如下（多数组合落在明文的 ±20% 以内。偏离较大的有 Linux 300KB 档的一组高出 40%、WSL2 200B 档的一组只有 41%、Windows 64KB 档的 71%–189%。这些组合与明文走同一条数据路径，比值偏离 100% 的部分来自运行波动（见 3.3 节），不是算法开销）：

| 包长 | Linux | WSL2 | Windows |
|---|---:|---:|---:|
| 200B | 99%–108% | 41%–100% | 104%–118% |
| 1KB | 99%–112% | 96%–101% | 90%–112% |
| 8KB | 96%–100% | 85%–103% | 95%–117% |
| 64KB | 98%–103% | 89%–104% | 71%–189% |
| 300KB | 99%–140% | 94%–104% | 95%–131% |

---

### 4.5 多节点互联（2 / 10 / 100 / 1000 节点，Linux TCP）

在独立 Linux 测试机（mimalloc）上，让 `N-1` 个发送进程同时向 1 个单线程 `atbus::node` 接收节点全速发送，测量接收端聚合 QPS 与聚合吞吐量随节点数（2 / 10 / 100 / 1000）的变化。

#### 4.5.1 节点数扩展性（无加密无压缩）

![多节点无加密无压缩聚合吞吐量](benchmark/2026-12/multinode-throughput-baseline.svg)

![多节点无加密无压缩聚合 QPS](benchmark/2026-12/multinode-qps-baseline.svg)

无加密无压缩时接收端的聚合 QPS（msg/s）：

| 互联节点数 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---:|---:|---:|---:|---:|---:|
| 2 | 3.95M | 3.79M | 2.58M | 356.1K | 175.8K | 25.7K |
| 10 | 4.11M | 3.92M | 2.17M | 470.7K | 174.4K | 22.4K |
| 100 | 3.97M | 3.83M | 2.08M | 434.0K | 145.9K | 16.8K |
| 1000 | 4.09M | 3.74M | 1.97M | 411.2K | 150.2K | 18.5K |

同一组合的聚合吞吐量（payload）：

| 互联节点数 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---:|---:|---:|---:|---:|---:|
| 2 | 753 MB/s | 924 MB/s | 2.46 GB/s | 2.72 GB/s | 5.37 GB/s | 7.34 GB/s |
| 10 | 785 MB/s | 957 MB/s | 2.07 GB/s | 3.59 GB/s | 5.32 GB/s | 6.42 GB/s |
| 100 | 758 MB/s | 934 MB/s | 1.98 GB/s | 3.31 GB/s | 4.45 GB/s | 4.82 GB/s |
| 1000 | 780 MB/s | 914 MB/s | 1.88 GB/s | 3.14 GB/s | 4.58 GB/s | 5.29 GB/s |

- 200B 与 256B 从 2 节点扩展到 1000 节点几乎无衰减（200B 为 3.95M–4.11M，256B 为 3.74M–3.92M）；1KB、32KB 和 300KB 随连接数增加逐步下降，1000 节点时比 2 节点分别低 24%、15% 和 28%，说明连接数大幅增加后接收端每条消息的处理耗时上升（原因尚未定位）。
- 8KB 档 2 节点（356.1K）低于 10 节点（470.7K）：单对基线与 2 节点这两次运行都落在低档（单对基线那次中途从高档切到低档，见 3.3 节），10–1000 节点则稳定在 411.2K–470.7K。

#### 4.5.2 1000 节点满载全组合表现与随节点数变化趋势

以下两张图展示 1000 节点（999 发 1 收）下全部 24 种加密 × 压缩组合的绝对聚合吞吐量与聚合 QPS（图例颜色与线型规则同 4.3 节），第三张图展示全部 24 组合 × 6 包长在 2 -> 10 -> 100 -> 1000 节点间相对各自 2 节点基线的变化倍率（QPS 与吞吐量的相对比值相同）。

![1000 节点全部组合聚合吞吐量](benchmark/2026-12/multinode-throughput-combos-n1000.svg)

![1000 节点全部组合聚合 QPS](benchmark/2026-12/multinode-qps-combos-n1000.svg)

![各组合、各包长的聚合速率相对 2 节点的比值 vs 互联节点数](benchmark/2026-12/node-count-effect.svg)

- **lz4 和 zstd 组合在多发送端下大幅抬升**：2 节点单发单收时，lz4 和 zstd 的发送端压缩先打满单核；节点数增至 10 及以上后，发送端算力不再受限，聚合吞吐明显跳升并在 10–1000 节点保持平稳。例如 300KB `lz4@fast` 从 2 节点的 3.4K 升至 10 节点的 13.3K，1KB `zstd@default` 从 186.7K 升至 321.7K。
- **压缩组合仍低于无压缩**：接收端解压与明文处理一样只占用单核。1000 节点 300KB 档 `lz4@fast` / `lz4@default` 为 11.9K / 11.7K QPS（约 3.4 GB/s），无压缩为 18.5K QPS（5.29 GB/s）；1KB 档 `zstd@default` 为 307.9K，无压缩为 1.97M。
- **snappy 不随发送端增加而抬升**：`snappy@default` 在 2 -> 1000 节点间基本持平（1KB 档 778.5K–828.8K，300KB 档 3.8K–3.9K），接收端解压 snappy 的单核上限与 2 节点时单个发送端的压缩上限（1KB 档 828.8K）相当，多出来的发送端算力用不上。1000 节点下 snappy 在 8KB、32KB、300KB 档为 127.4K、33.4K、3.8K，`lz4@default` 为 312.0K、89.8K、11.7K；32KB 和 300KB 档也低于 `zstd@default`（40.4K、4.8K）。
- **低于 100% 的曲线主要是非压缩组合的 1KB、32KB 和 300KB 档，以及 1KB 及以上的 snappy 组合**：前者在 2 节点时接收端即已满载，随连接数增多出现下降，1000 节点时为各自 2 节点的 72%–96%；后者为 93.9%–98.7%。其余曲线最低为 97.8%。

#### 4.5.3 1000 节点资源消耗与事件循环观察

- **建连与注册**：最后一个发送进程启动后，999 个发送端多数在 4 秒内全部完成注册（144 组中 124 组）；但有 12 组超过 14 秒，最长 56 秒。另有 1 组等待 40 秒后仍有 88 个发送端未建连，该组已重跑（见 3.2 节）。
- **内存占用**：1000 节点的 144 组中，系统可用内存最低为 3350 MB，接收端进程峰值 RSS 最大为 348.2 MB（`aes-128-gcm`，300KB 档）。
- **事件循环阻塞**：144 组里有 129 组出现过超过 1.5 秒的单次采样间隔，最长 15.6 秒（`zstd@high-ratio`，1KB 档；接收端单次 `poll()` 持续处理完当前已到达数据才返回事件循环）。

无加密无压缩、1000 节点时各包长的资源数据：

| 包长 | 接收端 QPS | 接收端 CPU | 接收端峰值 RSS | 发送端峰值 RSS（最小–最大） | 提交量 / 接收量 | 系统可用内存下限 | 最长采样间隔 |
|---|---:|---:|---:|---:|---:|---:|---:|
| 200B | 4.09M | 99.7% | 35.6 MB | 15.2–15.7 MB | 1.23 | 8935 MB | 1.6s |
| 256B | 3.74M | 100.0% | 35.2 MB | 15.2–15.7 MB | 1.06 | 10918 MB | 1.7s |
| 1KB | 1.97M | 100.0% | 35.4 MB | 15.2–15.7 MB | 1.03 | 8804 MB | 1.2s |
| 8KB | 411.2K | 100.0% | 45.6 MB | 15.2–15.7 MB | 1.00 | 9015 MB | 1.0s |
| 32KB | 150.2K | 99.8% | 75.3 MB | 15.2–15.7 MB | 1.00 | 10723 MB | 2.0s |
| 300KB | 18.5K | 100.0% | 346.5 MB | 15.2–15.7 MB | 1.00 | 5611 MB | 5.7s |

> 注：“提交量 / 接收量”中的提交量指发送端在计时窗口内写入发送缓冲的消息数，超出 1.00 的部分为发送端退出时尚留在各级缓冲区内、未送达接收端的消息。

<details>
<summary>展开 2 / 10 / 100 / 1000 节点全部 576 组完整数据表</summary>

##### 2 节点互联 - 聚合 QPS（接收端，msg/s）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 3.95M | 3.79M | 2.58M | 356.1K | 175.8K | 25.7K |
| none | lz4@fast | 3.93M | 3.79M | 933.6K | 144.5K | 35.7K | 3.4K |
| none | lz4@default | 3.93M | 3.81M | 924.0K | 145.7K | 35.7K | 3.3K |
| none | zstd@default | 3.97M | 3.79M | 186.7K | 50.1K | 15.9K | 1.6K |
| none | zstd@high-ratio | 3.99M | 3.85M | 182.3K | 49.9K | 16.2K | 1.6K |
| none | snappy@default | 3.97M | 3.78M | 828.8K | 133.0K | 35.1K | 3.9K |
| aes-128-gcm | 无 | 1.70M | 1.64M | 1.25M | 282.9K | 138.4K | 19.2K |
| aes-256-gcm | 无 | 1.66M | 1.59M | 1.20M | 273.2K | 138.8K | 18.4K |
| chacha20-poly1305-ietf | 无 | 930.5K | 901.6K | 715.5K | 165.2K | 58.4K | 6.8K |
| aes-128-gcm | lz4@fast | 1.71M | 1.61M | 671.8K | 136.0K | 34.5K | 3.4K |
| aes-256-gcm | lz4@fast | 1.67M | 1.60M | 662.5K | 134.7K | 34.5K | 3.3K |
| chacha20-poly1305-ietf | lz4@fast | 933.8K | 907.1K | 484.3K | 113.3K | 29.5K | 2.9K |
| aes-128-gcm | lz4@default | 1.70M | 1.59M | 668.8K | 135.4K | 34.7K | 3.3K |
| aes-256-gcm | lz4@default | 1.67M | 1.60M | 672.0K | 133.8K | 34.5K | 3.3K |
| chacha20-poly1305-ietf | lz4@default | 935.4K | 912.7K | 492.1K | 112.8K | 29.6K | 2.9K |
| aes-128-gcm | zstd@default | 1.71M | 1.63M | 175.6K | 48.8K | 16.1K | 1.6K |
| aes-256-gcm | zstd@default | 1.67M | 1.60M | 174.2K | 49.1K | 15.9K | 1.6K |
| chacha20-poly1305-ietf | zstd@default | 933.3K | 907.4K | 158.8K | 46.8K | 15.3K | 1.5K |
| aes-128-gcm | zstd@high-ratio | 1.69M | 1.63M | 175.9K | 49.7K | 15.9K | 1.6K |
| aes-256-gcm | zstd@high-ratio | 1.69M | 1.61M | 178.3K | 49.5K | 15.9K | 1.6K |
| chacha20-poly1305-ietf | zstd@high-ratio | 931.6K | 916.3K | 158.3K | 46.5K | 15.1K | 1.5K |
| aes-128-gcm | snappy@default | 1.65M | 1.56M | 616.7K | 123.9K | 33.9K | 3.8K |
| aes-256-gcm | snappy@default | 1.59M | 1.56M | 616.5K | 121.2K | 33.6K | 3.8K |
| chacha20-poly1305-ietf | snappy@default | 925.0K | 906.2K | 452.9K | 104.0K | 29.8K | 3.3K |

##### 2 节点互联 - 聚合吞吐量（接收端，payload）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 753MB/s | 924MB/s | 2.46GB/s | 2.72GB/s | 5.37GB/s | 7.34GB/s |
| none | lz4@fast | 750MB/s | 924MB/s | 912MB/s | 1.10GB/s | 1.09GB/s | 996MB/s |
| none | lz4@default | 750MB/s | 930MB/s | 902MB/s | 1.11GB/s | 1.09GB/s | 976MB/s |
| none | zstd@default | 757MB/s | 927MB/s | 182MB/s | 392MB/s | 498MB/s | 478MB/s |
| none | zstd@high-ratio | 761MB/s | 941MB/s | 178MB/s | 390MB/s | 508MB/s | 472MB/s |
| none | snappy@default | 757MB/s | 924MB/s | 809MB/s | 1.01GB/s | 1.07GB/s | 1.11GB/s |
| aes-128-gcm | 无 | 324MB/s | 400MB/s | 1.19GB/s | 2.16GB/s | 4.22GB/s | 5.48GB/s |
| aes-256-gcm | 无 | 316MB/s | 389MB/s | 1.14GB/s | 2.08GB/s | 4.24GB/s | 5.27GB/s |
| chacha20-poly1305-ietf | 无 | 178MB/s | 220MB/s | 699MB/s | 1.26GB/s | 1.78GB/s | 1.95GB/s |
| aes-128-gcm | lz4@fast | 326MB/s | 394MB/s | 656MB/s | 1.04GB/s | 1.05GB/s | 996MB/s |
| aes-256-gcm | lz4@fast | 319MB/s | 391MB/s | 647MB/s | 1.03GB/s | 1.05GB/s | 956MB/s |
| chacha20-poly1305-ietf | lz4@fast | 178MB/s | 222MB/s | 473MB/s | 885MB/s | 920MB/s | 857MB/s |
| aes-128-gcm | lz4@default | 324MB/s | 388MB/s | 653MB/s | 1.03GB/s | 1.06GB/s | 958MB/s |
| aes-256-gcm | lz4@default | 318MB/s | 390MB/s | 656MB/s | 1.02GB/s | 1.05GB/s | 956MB/s |
| chacha20-poly1305-ietf | lz4@default | 178MB/s | 223MB/s | 481MB/s | 882MB/s | 924MB/s | 857MB/s |
| aes-128-gcm | zstd@default | 326MB/s | 397MB/s | 172MB/s | 381MB/s | 504MB/s | 472MB/s |
| aes-256-gcm | zstd@default | 318MB/s | 390MB/s | 170MB/s | 384MB/s | 497MB/s | 472MB/s |
| chacha20-poly1305-ietf | zstd@default | 178MB/s | 222MB/s | 155MB/s | 366MB/s | 480MB/s | 449MB/s |
| aes-128-gcm | zstd@high-ratio | 323MB/s | 399MB/s | 172MB/s | 389MB/s | 498MB/s | 467MB/s |
| aes-256-gcm | zstd@high-ratio | 322MB/s | 393MB/s | 174MB/s | 387MB/s | 498MB/s | 456MB/s |
| chacha20-poly1305-ietf | zstd@high-ratio | 178MB/s | 224MB/s | 155MB/s | 364MB/s | 471MB/s | 451MB/s |
| aes-128-gcm | snappy@default | 314MB/s | 382MB/s | 602MB/s | 968MB/s | 1.03GB/s | 1.08GB/s |
| aes-256-gcm | snappy@default | 304MB/s | 380MB/s | 602MB/s | 947MB/s | 1.03GB/s | 1.07GB/s |
| chacha20-poly1305-ietf | snappy@default | 176MB/s | 221MB/s | 442MB/s | 812MB/s | 931MB/s | 962MB/s |

##### 10 节点互联 - 聚合 QPS（接收端，msg/s）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 4.11M | 3.92M | 2.17M | 470.7K | 174.4K | 22.4K |
| none | lz4@fast | 4.14M | 3.92M | 1.69M | 334.2K | 93.8K | 13.3K |
| none | lz4@default | 4.13M | 3.90M | 1.68M | 334.5K | 94.3K | 13.1K |
| none | zstd@default | 4.11M | 3.88M | 321.7K | 129.7K | 41.9K | 4.9K |
| none | zstd@high-ratio | 4.15M | 3.95M | 319.9K | 128.8K | 41.6K | 4.9K |
| none | snappy@default | 4.20M | 3.95M | 805.2K | 130.5K | 34.7K | 3.9K |
| aes-128-gcm | 无 | 1.83M | 1.70M | 1.16M | 356.0K | 140.0K | 17.1K |
| aes-256-gcm | 无 | 1.80M | 1.71M | 1.10M | 352.8K | 137.9K | 16.9K |
| chacha20-poly1305-ietf | 无 | 952.7K | 923.3K | 676.9K | 182.4K | 59.9K | 6.8K |
| aes-128-gcm | lz4@fast | 1.83M | 1.72M | 978.6K | 279.2K | 86.3K | 12.1K |
| aes-256-gcm | lz4@fast | 1.80M | 1.70M | 985.6K | 278.0K | 85.8K | 12.0K |
| chacha20-poly1305-ietf | lz4@fast | 954.2K | 923.1K | 628.4K | 197.7K | 60.8K | 8.3K |
| aes-128-gcm | lz4@default | 1.84M | 1.72M | 986.0K | 279.4K | 86.0K | 12.1K |
| aes-256-gcm | lz4@default | 1.78M | 1.72M | 986.7K | 278.0K | 85.6K | 12.0K |
| chacha20-poly1305-ietf | lz4@default | 949.2K | 914.4K | 637.6K | 198.5K | 60.6K | 8.2K |
| aes-128-gcm | zstd@default | 1.84M | 1.73M | 287.5K | 121.0K | 40.9K | 4.8K |
| aes-256-gcm | zstd@default | 1.80M | 1.73M | 287.1K | 121.7K | 40.7K | 4.8K |
| chacha20-poly1305-ietf | zstd@default | 951.4K | 916.7K | 244.5K | 107.9K | 36.1K | 4.2K |
| aes-128-gcm | zstd@high-ratio | 1.82M | 1.71M | 282.5K | 121.9K | 40.9K | 4.8K |
| aes-256-gcm | zstd@high-ratio | 1.80M | 1.71M | 285.5K | 120.0K | 40.6K | 4.8K |
| chacha20-poly1305-ietf | zstd@high-ratio | 955.3K | 921.4K | 243.4K | 108.0K | 35.9K | 4.2K |
| aes-128-gcm | snappy@default | 1.84M | 1.74M | 612.8K | 122.2K | 33.5K | 3.7K |
| aes-256-gcm | snappy@default | 1.79M | 1.69M | 608.3K | 121.3K | 33.2K | 3.7K |
| chacha20-poly1305-ietf | snappy@default | 938.6K | 909.8K | 444.9K | 102.3K | 29.5K | 3.3K |

##### 10 节点互联 - 聚合吞吐量（接收端，payload）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 785MB/s | 957MB/s | 2.07GB/s | 3.59GB/s | 5.32GB/s | 6.42GB/s |
| none | lz4@fast | 789MB/s | 957MB/s | 1.61GB/s | 2.55GB/s | 2.86GB/s | 3.81GB/s |
| none | lz4@default | 788MB/s | 953MB/s | 1.60GB/s | 2.55GB/s | 2.88GB/s | 3.76GB/s |
| none | zstd@default | 784MB/s | 947MB/s | 314MB/s | 1013MB/s | 1.28GB/s | 1.41GB/s |
| none | zstd@high-ratio | 792MB/s | 964MB/s | 313MB/s | 1006MB/s | 1.27GB/s | 1.41GB/s |
| none | snappy@default | 801MB/s | 964MB/s | 786MB/s | 1020MB/s | 1.06GB/s | 1.11GB/s |
| aes-128-gcm | 无 | 349MB/s | 416MB/s | 1.11GB/s | 2.72GB/s | 4.27GB/s | 4.90GB/s |
| aes-256-gcm | 无 | 344MB/s | 418MB/s | 1.05GB/s | 2.69GB/s | 4.21GB/s | 4.85GB/s |
| chacha20-poly1305-ietf | 无 | 182MB/s | 225MB/s | 661MB/s | 1.39GB/s | 1.83GB/s | 1.95GB/s |
| aes-128-gcm | lz4@fast | 350MB/s | 419MB/s | 956MB/s | 2.13GB/s | 2.63GB/s | 3.46GB/s |
| aes-256-gcm | lz4@fast | 344MB/s | 415MB/s | 963MB/s | 2.12GB/s | 2.62GB/s | 3.42GB/s |
| chacha20-poly1305-ietf | lz4@fast | 182MB/s | 225MB/s | 614MB/s | 1.51GB/s | 1.86GB/s | 2.37GB/s |
| aes-128-gcm | lz4@default | 350MB/s | 419MB/s | 963MB/s | 2.13GB/s | 2.62GB/s | 3.47GB/s |
| aes-256-gcm | lz4@default | 340MB/s | 419MB/s | 964MB/s | 2.12GB/s | 2.61GB/s | 3.44GB/s |
| chacha20-poly1305-ietf | lz4@default | 181MB/s | 223MB/s | 623MB/s | 1.51GB/s | 1.85GB/s | 2.35GB/s |
| aes-128-gcm | zstd@default | 351MB/s | 422MB/s | 281MB/s | 945MB/s | 1.25GB/s | 1.39GB/s |
| aes-256-gcm | zstd@default | 343MB/s | 421MB/s | 280MB/s | 950MB/s | 1.24GB/s | 1.36GB/s |
| chacha20-poly1305-ietf | zstd@default | 182MB/s | 224MB/s | 239MB/s | 843MB/s | 1.10GB/s | 1.21GB/s |
| aes-128-gcm | zstd@high-ratio | 347MB/s | 418MB/s | 276MB/s | 953MB/s | 1.25GB/s | 1.38GB/s |
| aes-256-gcm | zstd@high-ratio | 342MB/s | 419MB/s | 279MB/s | 938MB/s | 1.24GB/s | 1.38GB/s |
| chacha20-poly1305-ietf | zstd@high-ratio | 182MB/s | 225MB/s | 238MB/s | 844MB/s | 1.10GB/s | 1.21GB/s |
| aes-128-gcm | snappy@default | 351MB/s | 424MB/s | 599MB/s | 955MB/s | 1.02GB/s | 1.07GB/s |
| aes-256-gcm | snappy@default | 341MB/s | 413MB/s | 594MB/s | 948MB/s | 1.01GB/s | 1.07GB/s |
| chacha20-poly1305-ietf | snappy@default | 179MB/s | 222MB/s | 435MB/s | 799MB/s | 922MB/s | 970MB/s |

##### 100 节点互联 - 聚合 QPS（接收端，msg/s）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 3.97M | 3.83M | 2.08M | 434.0K | 145.9K | 16.8K |
| none | lz4@fast | 4.00M | 3.82M | 1.65M | 326.3K | 91.3K | 12.5K |
| none | lz4@default | 4.05M | 3.74M | 1.65M | 323.6K | 91.0K | 12.5K |
| none | zstd@default | 4.05M | 3.78M | 317.6K | 125.3K | 41.3K | 4.7K |
| none | zstd@high-ratio | 4.06M | 3.82M | 315.9K | 126.3K | 41.4K | 4.7K |
| none | snappy@default | 4.09M | 3.86M | 800.6K | 129.6K | 34.5K | 3.8K |
| aes-128-gcm | 无 | 1.80M | 1.70M | 1.13M | 331.8K | 117.8K | 13.1K |
| aes-256-gcm | 无 | 1.77M | 1.71M | 1.10M | 330.0K | 117.0K | 12.8K |
| chacha20-poly1305-ietf | 无 | 942.0K | 916.7K | 680.9K | 177.8K | 56.2K | 6.3K |
| aes-128-gcm | lz4@fast | 1.81M | 1.71M | 980.1K | 274.8K | 83.3K | 11.4K |
| aes-256-gcm | lz4@fast | 1.78M | 1.68M | 982.5K | 271.8K | 83.5K | 11.4K |
| chacha20-poly1305-ietf | lz4@fast | 947.8K | 913.6K | 628.1K | 195.8K | 59.8K | 7.9K |
| aes-128-gcm | lz4@default | 1.82M | 1.70M | 978.0K | 274.4K | 83.7K | 11.3K |
| aes-256-gcm | lz4@default | 1.78M | 1.67M | 982.0K | 271.7K | 84.2K | 11.2K |
| chacha20-poly1305-ietf | lz4@default | 937.1K | 920.5K | 630.2K | 195.7K | 60.4K | 7.9K |
| aes-128-gcm | zstd@default | 1.82M | 1.70M | 285.0K | 118.1K | 39.2K | 4.6K |
| aes-256-gcm | zstd@default | 1.78M | 1.70M | 284.5K | 118.6K | 39.2K | 4.6K |
| chacha20-poly1305-ietf | zstd@default | 941.6K | 922.3K | 241.2K | 105.6K | 34.8K | 4.1K |
| aes-128-gcm | zstd@high-ratio | 1.82M | 1.71M | 287.8K | 117.5K | 38.9K | 4.6K |
| aes-256-gcm | zstd@high-ratio | 1.77M | 1.68M | 286.8K | 117.9K | 39.2K | 4.6K |
| chacha20-poly1305-ietf | zstd@high-ratio | 942.2K | 914.7K | 244.8K | 106.4K | 34.9K | 4.1K |
| aes-128-gcm | snappy@default | 1.82M | 1.71M | 607.4K | 119.7K | 32.6K | 3.7K |
| aes-256-gcm | snappy@default | 1.77M | 1.65M | 604.0K | 119.3K | 32.1K | 3.7K |
| chacha20-poly1305-ietf | snappy@default | 929.0K | 911.0K | 442.9K | 101.9K | 29.2K | 3.3K |

##### 100 节点互联 - 聚合吞吐量（接收端，payload）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 758MB/s | 934MB/s | 1.98GB/s | 3.31GB/s | 4.45GB/s | 4.82GB/s |
| none | lz4@fast | 763MB/s | 933MB/s | 1.58GB/s | 2.49GB/s | 2.79GB/s | 3.57GB/s |
| none | lz4@default | 772MB/s | 914MB/s | 1.57GB/s | 2.47GB/s | 2.78GB/s | 3.57GB/s |
| none | zstd@default | 772MB/s | 924MB/s | 310MB/s | 979MB/s | 1.26GB/s | 1.34GB/s |
| none | zstd@high-ratio | 774MB/s | 933MB/s | 309MB/s | 987MB/s | 1.26GB/s | 1.35GB/s |
| none | snappy@default | 780MB/s | 941MB/s | 782MB/s | 1013MB/s | 1.05GB/s | 1.08GB/s |
| aes-128-gcm | 无 | 343MB/s | 414MB/s | 1.08GB/s | 2.53GB/s | 3.60GB/s | 3.75GB/s |
| aes-256-gcm | 无 | 337MB/s | 416MB/s | 1.05GB/s | 2.52GB/s | 3.57GB/s | 3.66GB/s |
| chacha20-poly1305-ietf | 无 | 180MB/s | 224MB/s | 665MB/s | 1.36GB/s | 1.72GB/s | 1.81GB/s |
| aes-128-gcm | lz4@fast | 345MB/s | 416MB/s | 957MB/s | 2.10GB/s | 2.54GB/s | 3.25GB/s |
| aes-256-gcm | lz4@fast | 339MB/s | 411MB/s | 960MB/s | 2.07GB/s | 2.55GB/s | 3.26GB/s |
| chacha20-poly1305-ietf | lz4@fast | 181MB/s | 223MB/s | 613MB/s | 1.49GB/s | 1.83GB/s | 2.26GB/s |
| aes-128-gcm | lz4@default | 347MB/s | 414MB/s | 955MB/s | 2.09GB/s | 2.55GB/s | 3.23GB/s |
| aes-256-gcm | lz4@default | 340MB/s | 409MB/s | 959MB/s | 2.07GB/s | 2.57GB/s | 3.22GB/s |
| chacha20-poly1305-ietf | lz4@default | 179MB/s | 225MB/s | 615MB/s | 1.49GB/s | 1.84GB/s | 2.26GB/s |
| aes-128-gcm | zstd@default | 348MB/s | 416MB/s | 278MB/s | 923MB/s | 1.20GB/s | 1.31GB/s |
| aes-256-gcm | zstd@default | 339MB/s | 415MB/s | 278MB/s | 927MB/s | 1.20GB/s | 1.30GB/s |
| chacha20-poly1305-ietf | zstd@default | 180MB/s | 225MB/s | 236MB/s | 825MB/s | 1.06GB/s | 1.17GB/s |
| aes-128-gcm | zstd@high-ratio | 347MB/s | 417MB/s | 281MB/s | 918MB/s | 1.19GB/s | 1.31GB/s |
| aes-256-gcm | zstd@high-ratio | 338MB/s | 410MB/s | 280MB/s | 921MB/s | 1.20GB/s | 1.31GB/s |
| chacha20-poly1305-ietf | zstd@high-ratio | 180MB/s | 223MB/s | 239MB/s | 831MB/s | 1.06GB/s | 1.17GB/s |
| aes-128-gcm | snappy@default | 347MB/s | 417MB/s | 593MB/s | 935MB/s | 1019MB/s | 1.05GB/s |
| aes-256-gcm | snappy@default | 338MB/s | 402MB/s | 590MB/s | 932MB/s | 1005MB/s | 1.05GB/s |
| chacha20-poly1305-ietf | snappy@default | 177MB/s | 222MB/s | 433MB/s | 796MB/s | 914MB/s | 955MB/s |

##### 1000 节点互联 - 聚合 QPS（接收端，msg/s）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 4.09M | 3.74M | 1.97M | 411.2K | 150.2K | 18.5K |
| none | lz4@fast | 4.08M | 3.72M | 1.62M | 306.9K | 89.6K | 11.9K |
| none | lz4@default | 4.06M | 3.76M | 1.61M | 312.0K | 89.8K | 11.7K |
| none | zstd@default | 4.05M | 3.75M | 307.9K | 125.5K | 40.4K | 4.8K |
| none | zstd@high-ratio | 4.06M | 3.77M | 303.9K | 122.4K | 40.5K | 4.7K |
| none | snappy@default | 4.05M | 3.83M | 778.5K | 127.4K | 33.4K | 3.8K |
| aes-128-gcm | 无 | 1.75M | 1.67M | 1.04M | 316.4K | 117.0K | 14.2K |
| aes-256-gcm | 无 | 1.70M | 1.66M | 1.04M | 311.3K | 113.3K | 14.0K |
| chacha20-poly1305-ietf | 无 | 927.5K | 889.0K | 659.0K | 170.9K | 55.7K | 6.4K |
| aes-128-gcm | lz4@fast | 1.75M | 1.66M | 941.0K | 260.0K | 81.3K | 11.0K |
| aes-256-gcm | lz4@fast | 1.72M | 1.67M | 960.4K | 257.9K | 81.3K | 10.9K |
| chacha20-poly1305-ietf | lz4@fast | 928.4K | 897.9K | 624.7K | 189.1K | 58.4K | 7.9K |
| aes-128-gcm | lz4@default | 1.74M | 1.68M | 959.0K | 259.8K | 81.9K | 11.2K |
| aes-256-gcm | lz4@default | 1.71M | 1.67M | 957.7K | 258.6K | 81.4K | 11.0K |
| chacha20-poly1305-ietf | lz4@default | 928.5K | 902.9K | 620.5K | 189.3K | 58.2K | 7.9K |
| aes-128-gcm | zstd@default | 1.73M | 1.67M | 279.4K | 118.2K | 38.6K | 4.6K |
| aes-256-gcm | zstd@default | 1.71M | 1.66M | 279.0K | 118.3K | 38.4K | 4.6K |
| chacha20-poly1305-ietf | zstd@default | 923.7K | 900.6K | 239.7K | 104.8K | 34.4K | 4.1K |
| aes-128-gcm | zstd@high-ratio | 1.74M | 1.66M | 280.9K | 107.0K | 38.4K | 4.6K |
| aes-256-gcm | zstd@high-ratio | 1.71M | 1.65M | 279.9K | 115.7K | 38.0K | 4.6K |
| chacha20-poly1305-ietf | zstd@high-ratio | 927.7K | 901.4K | 240.5K | 104.2K | 34.2K | 4.1K |
| aes-128-gcm | snappy@default | 1.76M | 1.66M | 599.0K | 117.4K | 31.8K | 3.6K |
| aes-256-gcm | snappy@default | 1.67M | 1.61M | 594.9K | 117.1K | 32.1K | 3.6K |
| chacha20-poly1305-ietf | snappy@default | 915.7K | 886.6K | 437.0K | 99.9K | 28.5K | 3.2K |

##### 1000 节点互联 - 聚合吞吐量（接收端，payload）

| 加密 | 压缩 | 200B | 256B | 1KB | 8KB | 32KB | 300KB |
|---|---|---:|---:|---:|---:|---:|---:|
| none | 无 | 780MB/s | 914MB/s | 1.88GB/s | 3.14GB/s | 4.58GB/s | 5.29GB/s |
| none | lz4@fast | 778MB/s | 909MB/s | 1.54GB/s | 2.34GB/s | 2.73GB/s | 3.40GB/s |
| none | lz4@default | 774MB/s | 918MB/s | 1.54GB/s | 2.38GB/s | 2.74GB/s | 3.36GB/s |
| none | zstd@default | 773MB/s | 916MB/s | 301MB/s | 981MB/s | 1.23GB/s | 1.38GB/s |
| none | zstd@high-ratio | 775MB/s | 921MB/s | 297MB/s | 957MB/s | 1.24GB/s | 1.34GB/s |
| none | snappy@default | 772MB/s | 935MB/s | 760MB/s | 995MB/s | 1.02GB/s | 1.08GB/s |
| aes-128-gcm | 无 | 335MB/s | 407MB/s | 1013MB/s | 2.41GB/s | 3.57GB/s | 4.05GB/s |
| aes-256-gcm | 无 | 325MB/s | 406MB/s | 1019MB/s | 2.37GB/s | 3.46GB/s | 4.01GB/s |
| chacha20-poly1305-ietf | 无 | 177MB/s | 217MB/s | 644MB/s | 1.30GB/s | 1.70GB/s | 1.84GB/s |
| aes-128-gcm | lz4@fast | 334MB/s | 406MB/s | 919MB/s | 1.98GB/s | 2.48GB/s | 3.14GB/s |
| aes-256-gcm | lz4@fast | 328MB/s | 408MB/s | 938MB/s | 1.97GB/s | 2.48GB/s | 3.11GB/s |
| chacha20-poly1305-ietf | lz4@fast | 177MB/s | 219MB/s | 610MB/s | 1.44GB/s | 1.78GB/s | 2.26GB/s |
| aes-128-gcm | lz4@default | 331MB/s | 409MB/s | 937MB/s | 1.98GB/s | 2.50GB/s | 3.21GB/s |
| aes-256-gcm | lz4@default | 326MB/s | 409MB/s | 935MB/s | 1.97GB/s | 2.48GB/s | 3.14GB/s |
| chacha20-poly1305-ietf | lz4@default | 177MB/s | 220MB/s | 606MB/s | 1.44GB/s | 1.78GB/s | 2.26GB/s |
| aes-128-gcm | zstd@default | 330MB/s | 408MB/s | 273MB/s | 924MB/s | 1.18GB/s | 1.32GB/s |
| aes-256-gcm | zstd@default | 327MB/s | 404MB/s | 272MB/s | 924MB/s | 1.17GB/s | 1.32GB/s |
| chacha20-poly1305-ietf | zstd@default | 176MB/s | 220MB/s | 234MB/s | 819MB/s | 1.05GB/s | 1.17GB/s |
| aes-128-gcm | zstd@high-ratio | 332MB/s | 406MB/s | 274MB/s | 836MB/s | 1.17GB/s | 1.33GB/s |
| aes-256-gcm | zstd@high-ratio | 325MB/s | 403MB/s | 273MB/s | 904MB/s | 1.16GB/s | 1.32GB/s |
| chacha20-poly1305-ietf | zstd@high-ratio | 177MB/s | 220MB/s | 235MB/s | 814MB/s | 1.04GB/s | 1.18GB/s |
| aes-128-gcm | snappy@default | 337MB/s | 405MB/s | 585MB/s | 917MB/s | 994MB/s | 1.03GB/s |
| aes-256-gcm | snappy@default | 318MB/s | 392MB/s | 581MB/s | 915MB/s | 1002MB/s | 1.03GB/s |
| chacha20-poly1305-ietf | snappy@default | 175MB/s | 217MB/s | 427MB/s | 780MB/s | 891MB/s | 949MB/s |

</details>

---

## 5. 测试边界与待排查项

### 5.1 本次测试未覆盖的场景

使用本报告做容量估算或选型时，需注意以下边界：

- **未测量延迟分布（P50 / P99 / P99.9）**：本次全部采用背压满载发送，发送缓冲长期处于写满状态，反映的是单核最大可持续吞吐量，不能用于评估常规负载下的消息延迟。延迟分布需要以固定发包速率的开环压测单独测量。
- **未测试跨物理机真实网络**：本机回环绕过了网卡、交换机和真实网络丢包，结果代表协议栈与本机内核协议处理的 CPU 上限，不代表跨机真实带宽表现。
- **未测试多跳路由转发、双向并发及进程内 `mem://` 通道**：当前测试均为单向直连（1 对 1 或多对 1）。
- **测试负载为单一可压缩文本**：实测压缩率及压缩吞吐与业务数据熵值直接相关，高熵二进制数据或已压缩负载的压缩收益会更低。
- **snappy 组合为后补数据，覆盖范围小于首轮**：只有单对 TCP（4 种加密 × 5 档包长）和多节点互联（4 种组合 × 6 档包长），没有补测 `shm://` 与重复轮；对照用的无压缩、lz4 和 zstd 数据来自首轮，不是同一批次。
- **未测试 zlib 压缩**：协议栈支持 zlib，但压测工具与矩阵脚本目前只覆盖 lz4、zstd 和 snappy。

### 5.2 本轮观察到但尚未定位原因的现象

1. **WSL2 8KB TCP 回环吞吐偏低**：无论 glibc 还是 mimalloc，无加密无压缩都停留在约 1.3–1.4 GB/s，只有 Linux 独立测试机的 42%。
2. **Windows TCP 下 AES-GCM 降幅偏大**：开启 AES-GCM 后在 8KB 及以上只有明文的 10%–26%，慢于 `chacha20-poly1305-ietf`。
3. **多节点汇聚时非压缩组合的 1KB、32KB 和 300KB 档吞吐下降**：1000 节点下接收端单消息平均开销高于 2 节点，具体热点尚未采样确认。
4. **1000 节点的建连注册偶发变慢**：多数运行在 1–2 秒内完成全部 1998 个连接；少数运行在最初 1–2 秒建完约 800–1300 个连接后，其余连接以每秒约 15–30 个的速度到达，全部完成最长耗时 56 秒。
5. **单次运行内出现高低档切换**：Linux 无加密无压缩 8KB 在一次运行中途从约 530K–610K msg/s 降到约 340K–385K msg/s；WSL2 和 Windows 上这类中途切换更多、幅度更大（见 3.3 节）。
6. **Linux 64KB 档 `aes-192-gcm` 比 `aes-128-gcm` 高 14%**：同一轮的其余档位和 WSL2 上都没有复现，原因尚未定位。
7. **Windows 上一组测试的发送进程未退出**：首批 TCP 矩阵的 `aes-256-gcm` + `lz4@fast`（8KB）运行到第 13 秒时发送进程停止输出且没有退出，约两分钟后测试宿主机异常关机。重启后重跑的 345 组 Windows 测试中没有再出现，两者的因果关系和原因均未定位。
8. **多节点下 snappy 的聚合吞吐不随发送端增加而抬升**：lz4 和 zstd 组合在 10 个发送端以上明显上升，`snappy@default` 在 2 -> 1000 节点间基本持平（1KB 档 778.5K–828.8K）。接收端解压 snappy 的单核上限与单个发送端的压缩速度相当；接收端处理 snappy 压缩消息为什么比 lz4 慢这么多尚未定位（单对测试中发送端先成为瓶颈，看不出这个差别）。

---

## 6. 原始数据与复现步骤

### 6.1 原始数据索引

| 数据集 | 文件 | 说明 |
|---|---|---|
| 单对基线 TCP | [summary.linux.csv](benchmark/2026-12/summary.linux.csv) / [summary.wsl.csv](benchmark/2026-12/summary.wsl.csv) / [summary.windows.csv](benchmark/2026-12/summary.windows.csv) | 各平台 130 组（含后补的 snappy 20 组）QPS、吞吐量、CPU、峰值 RSS、压缩率、协商结果与稳定时长 `steady_sec` |
| 分配器对照 | [summary.wsl_mimalloc.csv](benchmark/2026-12/summary.wsl_mimalloc.csv) | WSL2 使用 mimalloc 运行的 130 组完整结果（含后补的 snappy 20 组） |
| 重复运行对照 | [summary.wsl_repeat.csv](benchmark/2026-12/summary.wsl_repeat.csv) / [summary.windows_repeat.csv](benchmark/2026-12/summary.windows_repeat.csv) | WSL2（glibc）与 Windows 的 TCP 矩阵第二次完整运行，各 110 组；用于 3.3 节的波动统计和 4.2 节的分配器对照 |
| 共享内存通道 | [summary.linux_shm.csv](benchmark/2026-12/summary.linux_shm.csv) / [summary.wsl_shm.csv](benchmark/2026-12/summary.wsl_shm.csv) / [summary.windows_shm.csv](benchmark/2026-12/summary.windows_shm.csv) | 三平台 `shm://` 通道各 110 组结果（按设计均协商为 `none/none`） |
| 交互式图表 | [benchmark_charts.html](benchmark/2026-12/benchmark_charts.html) | 自包含单对基线交互图表（含逐秒 QPS 序列） |
| 多节点互联 | [multi_summary.csv](benchmark/2026-12/multi_summary.csv) / [node-count-effect.echarts.json](benchmark/2026-12/node-count-effect.echarts.json) | 2 / 10 / 100 / 1000 节点共 576 组完整指标及变化倍率图配置 |

### 6.2 单对基线复现步骤

测试工具源码：[benchmark_node_stream_send.cpp](../tools/benchmark_node_stream_send.cpp)、[benchmark_node_stream_recv.cpp](../tools/benchmark_node_stream_recv.cpp)。

```bash
# 1. 配置与构建（Linux/WSL 示例；Windows 使用对应生成器并加 --config Release）
cd atframework/libatbus
./cmake_dev.sh -l -r build_jobs_linux -- -DCMAKE_BUILD_TYPE=Release -DPROJECT_ENABLE_SAMPLE=OFF -DPROJECT_ENABLE_UNITTEST=OFF
cmake --build build_jobs_linux --target benchmark_node_stream_recv benchmark_node_stream_send -j 8

# 2. 运行 TCP 完整矩阵（26 组合 × 5 包长，每组 15 秒；sender 自动监听 port+1）
#    端口需避开系统临时端口范围（ip_local_port_range），避免端口冲突
bash tools/script/benchmark_node_stream_matrix.sh \
  build_jobs_linux/tools build_jobs_linux/_agent_tmp/bench_results/<平台名> 15 ipv4://127.0.0.1:15000
# Windows:
# pwsh tools/script/benchmark_node_stream_matrix.ps1 -BinDir <...> -ResultDir <...> -DurationSec 15 -Address ipv4://127.0.0.1:15000

# 3. 共享内存通道版本（receiver 额外监听 shm://key，数据通道自动切为 shm）
bash tools/script/benchmark_node_stream_matrix.sh \
  build_jobs_linux/tools build_jobs_linux/_agent_tmp/bench_results/<平台名>_shm 15 ipv4://127.0.0.1:15000 shm://0x5A5A1001
# Windows: 追加 -ShmAddress 'shm://0x5A5A5002'

# 4. mimalloc 对照（Linux/WSL，通过 LD_PRELOAD 注入收发进程）
PRELOAD_LIB=<mimalloc-build>/libmimalloc.so.2.1 bash tools/script/benchmark_node_stream_matrix.sh ...

# 5. 生成汇总表格、SVG 曲线图与交互 HTML（需安装 node 与 echarts）
node tools/script/benchmark_node_stream_report.mjs <结果目录1> <结果目录2> ... --out <报告输出目录> --html
# 也可直接基于 6.1 节归档的 7 个单对基线 CSV 重渲染全部 SVG 曲线图（输出到 <输出目录>/charts/，与归档的图表逐字节一致；
# --label 保持图例文字，两个重复运行的 CSV 不参与出图）：
# node tools/script/benchmark_node_stream_report.mjs \
#   docs/benchmark/2026-12/summary.linux.csv docs/benchmark/2026-12/summary.linux_shm.csv \
#   docs/benchmark/2026-12/summary.wsl_mimalloc.csv docs/benchmark/2026-12/summary.wsl.csv \
#   docs/benchmark/2026-12/summary.wsl_shm.csv docs/benchmark/2026-12/summary.windows.csv \
#   docs/benchmark/2026-12/summary.windows_shm.csv \
#   --out <输出目录> --charts-only \
#   --label 'linux=Linux (mimalloc)' --label 'wsl_mimalloc=WSL2 (mimalloc)' \
#   --label 'wsl=WSL2 (glibc)' --label 'windows=Windows (MSVC)'
```

构建与运行提示：

- 裸 `chacha20` 只由 libsodium 提供。Windows 上 libsodium 的 MSBuild 工程如果位于较深的目录下，路径最长的两个源文件会超过 260 字符而编译失败（`C1083`），cmake-toolset 对此只告警，产物因此不含 libsodium，表现为裸 `chacha20` 建连失败。配置日志出现 `libsodium ... MSBuild failed` 时，应把第三方包目录（`PROJECT_THIRD_PARTY_PACKAGE_DIR`）改到较短的路径后重新配置。本报告 Windows 的裸 `chacha20` 数据来自修正后的构建。
- 接收端的 `--per-conn`、`--verbose` 只有写成 `--per-conn=<值>`、`--verbose=<值>` 才生效，不带 `=` 的写法会被忽略。

### 6.3 多节点互联复现步骤

批量运行脚本：[benchmark_multinode_matrix.sh](../tools/script/benchmark_multinode_matrix.sh)；汇总出图脚本：[benchmark_multinode_report.mjs](../tools/script/benchmark_multinode_report.mjs)。

```bash
# 1. 独立静态构建（与单对基线一致）
cmake -S atframework/libatbus -B <BUILD_DIR>/libatbus -G Ninja -DCMAKE_BUILD_TYPE=Release \
      -DBUILD_SHARED_LIBS=OFF -DATFRAMEWORK_USE_DYNAMIC_LIBRARY=OFF -DPROJECT_ENABLE_TOOLS=ON
cmake --build <BUILD_DIR>/libatbus --target benchmark_node_stream_recv benchmark_node_stream_send

# 2. 在测试机上运行多节点矩阵（节点数超过 256 时自动将发送缓冲限为 1 MB）
export PRELOAD_LIB=<libmimalloc.so 路径>
bash benchmark_multinode_matrix.sh <bin_dir> results 10 15000 > matrix.log 2>&1

# 3. 汇总 CSV、表格与全部 SVG 图表（ECHARTS_NODE_MODULES 指向包含 echarts 的 node_modules）
node tools/script/benchmark_multinode_report.mjs results matrix.log --out report
# 也可直接基于归档 multi_summary.csv 重渲染全部 SVG 图表（CSV 中的数值经过取整，个别坐标与归档图表相差约 0.1 像素）：
# node tools/script/benchmark_multinode_report.mjs --from-csv docs/benchmark/2026-12/multi_summary.csv --out <输出目录> --charts-only
```
