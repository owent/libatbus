# AUDP v1 连接层设计

AUDP 是 `channel_io_stream` 模块中通过 `audp://host:port` 传输 libatbus 消息的连接层，默认可靠、有序，发送端默认开启小包合并，发送冗余系数默认为 0.125（每 8 个首发业务 DATA 生成一个 XOR 修复包）。模块复用现有 libuv、atframe_utils 和 protobuf，通过专用接口管理 UDP socket 和其上的多条逻辑连接。cookie 和注册参数直接放进现有注册请求/响应。建连后的 DATA、ACK、FEC 和 PROBE 均使用 `message_body.audp_packet_data`，由 UDP 通道消费。

使用 `node::listen` 和 `node::connect` 接入节点。双方都要配置至少 32 B 的共享凭据，在 `node::conf_t::audp_permissions` 按凭据、方向和对端 bus ID 授权。临时命令客户端可使用显式授权的零 ID；命令权限单独配置。向同一地址建立多条独立连接时使用 `node::connect_audp`。底层用户可在同一个 `io_stream_channel` 上绑定 IPv4 或 IPv6 socket，通过会话句柄投递和断开。[节点接口](../include/atbus_node.h) · [通道接口](../include/detail/libatbus_channel_io_stream_udp.h) · [节点命令用例](../test/case/atbus_node_msg_test.cpp)

## 复用边界

**完整逻辑消息复用 `vint(head_size) | message_head | encoded_body`。长头使用同一消息帧的 protobuf 头、正文和长度编码；短头只保留路由和解密必需的 21 B，其加密明文就是一个序列化的 `message_body`。** 每个数据报独立认证，一条消息可分片，多条小消息可合包。所有结构化字段以 [libatbus_protocol.proto](../include/libatbus_protocol.proto) 为准。

| 边界 | 发送 | 接收 |
| --- | --- | --- |
| 一条 libatbus 消息 | `message_handler::pack_message` 委托 `connection_context` 序列化 head/body，并按协商策略压缩正文一次。缓存 `static_buffer_block::used()` 个字节供切片、重传 | 完整块才交给 `connection::unpack` / `message_handler::unpack_message` 做解压、解析和分发。大小上限同时约束编码块与解压输出 |
| 一次 UDP 发送 | 长头复用 `message_head.audp` 和现有帧序列化；短头直接序列化 `message_body.audp_packet_data`。用收到时可原样定位的外头作 AAD | 先核对路径、尺寸、截断和认证，再用生成的 PB 解析器和当前阶段的允许列表验证正文，最后一次性更新状态 |

当前 TCP/pipe 用 `head.crypto.aad` 的内容作为 AEAD 的附加数据，且算法协商允许非 AEAD，注册、ping/pong 和 confirm 也会跳过消息层加密。直接对 UDP 调用现有两函数不能认证传输头或残片。

实现时保留现有消息入口和 TCP/pipe 编码策略，由 AUDP 的消息上下文显式关闭内层 cipher，注册阶段同时关闭压缩。接收端在通用解包前检查内层未声明加密、压缩符合阶段及协商，通用解包后按实际 body oneof 和连接阶段分发。当前 `head.body_size` 是压缩前的 protobuf 正文长度，`compression.original_size` 在这条路径上记录压缩后的字节数。两者均不能用作分片 total。total 取完整编码块的 used 长度。

将 `connection_context` 中的帧头读写、PB 正文序列化、AEAD 调用分别抽成可复用的内部步骤。长头走现有 `pack_message_origin` 的帧形状，用传输策略密封其中的正文；短头只调用同一个 PB 正文步骤。AUDP 的 AEAD 接收原始头、显式 nonce 和 cipher，不再把 AAD 拷进 `head.crypto.aad`。注册禁用压缩，短头传输记录也不压缩，业务编码块只压缩一次。现有 `unpack_message` 会接受由 `body_size` 截出的前缀并允许填充，AUDP 策略须先严格核对实际长度和允许的填充再调用共用步骤。[帧编解码](../src/atbus_connection_context.cpp) · [消息入口](../src/atbus_message_handler.cpp)

### message_head 字段复用

接收端先独立验证一个 UDP 包，再解析其中的 record 和 ACK；一个非首片可能完全不含 `message_head`。因此，消息字段随原编码块发送一次，分片、合包、重传以及无业务正文的控制包都能在读取消息头前完成处理。[message_head 定义](../include/libatbus_protocol.proto) · [编码与解码](../src/atbus_connection_context.cpp)

| 已有字段 | AUDP 如何使用 |
| --- | --- |
| `sequence` | 继续关联逻辑消息的请求和响应。调用者可指定序号，响应可回显请求的序号；同一条大消息可跨多个源符号，同一符号也可含不同序号的消息。因此 PN、MID、SID 各自分配。缺失首片时仍可按 MID 重组或按 SID 修复。[消息发送](../src/atbus_node.cpp) · [响应构造](../src/atbus_message_handler.cpp) |
| `version`、`type`、`result_code` | 完整消息继续使用 libatbus 版本、业务类型和结果码。长头前缀中的传输版本决定 UDP 解析格式，加密正文的 PB oneof 决定如何读 DATA、ACK、FEC 或 PROBE；后几类可以没有任何逻辑消息。 |
| `source_bus_id` | 沿用节点与消息路由语义。同一节点可通过一个 socket 建多条连接，临时节点的 ID 还可以为零。接收端按 DCID 找到具体连接和密钥，然后才能读取消息来源。 |
| `body_size`、`compression` | 由通用编解码器使用，压缩一次、完整重组后解压一次。`body_size` 是压缩前正文大小；`record.total` 是含 vint 和消息头的完整编码块长度。`offset` 属于切片，片长取 PB `payload.size()`，符号长度取实际序列化字节数。 |
| `crypto`（`algorithm`、`iv`、`aad`） | 沿用已有 AEAD 后端。AUDP 按方向和阶段选密钥，按实际 PN 构造 nonce，用收到的原始传输头作 AAD。消息内的 crypto 字段不能提供副本和独立控制包所需的逐包认证材料。 |

ACK 位图、信用、FEC 组成员和探测尺寸也没有对应的消息头字段。接收限额和模式沿用 `register_data.audp` 在建连时交换；发送方的合包与冗余系数属于本地策略。

## channel_io_stream 的 UDP 扩展

`node::get_iostream_channel()` 已负责创建 `io_stream_channel` 并接入节点的事件循环。AUDP 归入同一模块和 `atbus` 库，由同一个 `io_stream_run` 驱动。现有 `io_stream_connection` 持有 `adapter::stream_t`，其连接池按 fd 索引。同一 UDP fd 可以对应多个 CID，因此 UDP 使用两种独立的类型化句柄：`io_stream_udp_socket` 表示本地绑定，`io_stream_udp_connection` 表示该绑定上的一次 AUDP 会话。[通道类型](../include/detail/libatbus_channel_types.h) · [现有通道接口](../include/detail/libatbus_channel_export.h) · [节点入口](../src/atbus_node.cpp)

### 实现文件

| 文件（相对 libatbus 根目录） | 职责 |
| --- | --- |
| `include/detail/libatbus_channel_io_stream_udp.h` | 在现有 `channel` 命名空间声明 UDP socket、逻辑连接、128 位 CID、选项、事件及下表的导出函数。由现有 `libatbus_channel_export.h` 引入。 |
| `src/channel_io_stream_udp.cpp` | 长头编解码，认证收到的原始帧头，保留注册正文原始字节。 |
| `src/channel_io_stream_udp_socket.cpp` | 管理 UDP 绑定、按完整 CID 分发、收发回调和父通道关闭。每个绑定使用一个定时器，多个会话共享路径。 |
| `src/channel_io_stream_udp_handshake.cpp` | 地址质询、严格或合并注册、控制分片、身份校验及会话密钥派生。 |
| `src/channel_io_stream_udp_delivery.cpp` | 会话确认、双向探测、数据分片与合包、ACK、重传、拥塞控制、FEC 和统计快照。 |
| `test/case/channel_io_stream_udp*_test.cpp` | 字节向量、握手边界、真实 UDP 收发、确定性丢包与生命周期。 |

UDP 绑定跟随父通道的事件循环和关闭流程。创建首个 libuv 句柄时登记归属，最后一个句柄关闭后释放父通道引用。同步收发回调借用绑定视图；异步发送持有自己的地址和数据直到完成。[源文件与安装规则](../src/CMakeLists.txt) · [事件循环和关闭流程](../src/channel_io_stream.cpp)

### UDP 与连接管理 API

`out_*` 是输出参数，`channel` 是已初始化的 `io_stream_channel`。接口在该 channel 的 loop 所在线程上调用，沿用通道的整数错误码约定。

| 调用 | 成功后的行为 |
| --- | --- |
| `io_stream_udp_bind(channel, local_addr, options, events, out_socket)` | 在父通道上创建并绑定 UDP socket。允许端口 0；`io_stream_udp_get_local_address(socket, out_addr)` 返回实际绑定地址。bind 后即可从该 socket 拨号。 |
| `io_stream_udp_get_native_handle(const io_stream_connection *connection) → adapter::udp_t *` | 在所属 loop 上，从UDP 收发回调传入的连接视图借用本次收发的 `uv_udp_t`。普通 TCP/pipe 连接或绑定已关闭时返回空指针。 |
| `io_stream_udp_listen(socket)` | 允许此 socket 接受新入站握手；重复调用幂等。入站和主动拨号可以共用同一绑定。 |
| `io_stream_udp_connect(socket, peer_addr, options, out_conn)` | 创建独立 CID 并返回 pending 句柄，可用于取消拨号。对同一地址再次显式调用会得到另一条连接。认证、注册和双向基线探测完成后通知就绪。 |
| `io_stream_udp_find_connection(socket, local_cid, out_conn)` | 在该绑定上查找已有连接；未命中返回错误。`io_stream_udp_get_connection_info(conn, out_info)` 返回状态、本地 CID、已知的对端 CID 和路径快照。 |
| `io_stream_udp_get_loss_stats(conn, out_stats)` | 复制该连接本地发送方向的丢包估计、样本覆盖率及接收方向的观测计数。支持就绪前查询和关闭后的最终快照，详见[丢包率统计](#丢包率统计)。 |
| `io_stream_udp_get_socket_stats(socket, out_stats)` | 按方向分别读取初始长头与后续注册长头的数据报数和 AUDP 字节数。入站只统计通过认证的包，出站在本地发送成功后统计。 |
| `io_stream_udp_send(conn, buf, len)` | 在已就绪连接上接纳一个完整编码块；返回成功表示已将借用的字节复制入有界队列，调用方可释放原缓冲。队列已满时同步返回错误，整块均未入队。 |
| `io_stream_udp_disconnect(conn)` | 取消 pending 拨号或断开指定会话；会话终止通知至多一次，同一 socket 上其他 CID 可继续收发。 |
| `io_stream_udp_close(socket)` | 停止该绑定接受新操作，结束所属会话，待在途发送与 libuv 关闭回调完成后通知 socket 已关闭。父通道上的其他绑定继续运行。 |

`bind` 的 options 提供该绑定的握手适配器，用于选择凭据、创建每连接的注册上下文及校验和提交对端身份。节点入口安装 libatbus 的默认适配器。低层调用者须提供等价能力，缺少适配器时 bind 返回配置错误。`connect` 的 options 可指定期望的对端身份；调用方已知目标 bus ID 时必须传入并核对。主动拨号的并发数和频率由调用方管理。底层使用地址和 CID 路由已认证报文，节点适配器负责 endpoint 绑定和上线通知。`bind` 的 `options.packet_callbacks` 接受下节的 UDP 收发回调。由 node 创建绑定时，从 `node::conf_t::audp_packet_callbacks` 复制同一份设置，覆盖监听和主动拨号。

注册请求和 confirm 的消息头各取一个非零序号，重发沿用原值。节点通过 `options.allocate_message_sequence` 复用自己的消息序号分配器。独立使用通道时可省略该回调，由 socket 递增分配并在回环时跳过 0。confirm 正文仍回显协商的握手序号。

`events` 区分主动连接就绪、入站连接就绪、收到完整业务块、连接结束和 socket 关闭。拨号的同步失败不产生句柄或后续事件；已返回的 pending 句柄若握手失败，直接收到一次带原因的连接结束事件。接收回调中的字节在回调期间有效。句柄可由调用方持有至关闭之后，此时查询能辨认终态，发送返回已关闭错误。接收和定时回调持有有效引用并核对 generation。[libuv UDP 请求与回调](https://docs.libuv.org/en/v1.x/udp.html)

`atbus_connection.cpp` 为 `audp://` 选择这些接口，把逻辑连接接入现有的 push、unpack 和断开路径。注册阶段通过私有适配接口调用 `message_handler` 和 `connection_context` 校验、派生密钥及提交注册，业务回调只接收完整且已认证的消息。socket 实现负责 `uv_udp_try_send`、需要排队时的 `uv_udp_send`、数据报接收和按 DCID 分发。TCP/pipe 继续走现有 `io_stream_send` 和 `io_stream_disconnect_fd`。[连接适配](../src/atbus_connection.cpp) · [消息处理](../src/atbus_message_handler.cpp)

父通道的 `io_stream_close(channel)` 沿用现有的回调外调用约定。进入 closing 后先阻止新 bind 和拨号，再发起所有 UDP socket 的关闭，与流连接一起排空。本通道的 UDP 请求、句柄关闭回调和终止事件全部完成后才能释放父通道；通过外部 loop 初始化时，loop 的所有权仍在调用方。

### UDP 收发边界的可选回调

`options.packet_callbacks` 提供两个本地回调。发送时，AUDP 先生成完整数据报，socket 在调用 `uv_udp_try_send` 前执行一次 `pack`。接收时，socket 对 libuv 交付的一个完整数据报执行一次 `unpack`，再把结果交给 AUDP 识别 CID、认证和分发。握手首包和独立控制包也经过这两个入口。两个方向可独立设置，空回调原样传递。例如，发送端可添加云厂商要求的水印；若清洗节点已将其移除，接收端可直接使用默认入口。

两个回调签名相同，均为 `ATBUS_ERROR_TYPE(input, output, scratch, user_data)`。输入、输出均用 `io_stream_udp_datagram` 表示，包含 `io_stream_channel *channel`、`io_stream_connection *connection`、`gsl::span<const io_stream_udp_buffer> bufs` 和 `const sockaddr *addr`。一个 span 的各段依次组成一个数据报。每段由 `base` 和 `len` 描述，socket 在提交时转成原生 `uv_buf_t`。每个绑定提供一个稳定的 `connection` 视图，可通过 `io_stream_udp_get_native_handle` 取得本次收发的 `uv_udp_t`。同一绑定上的所有 CID 及尚未关联 CID 的首包共用该视图。发送给出目的地址，接收给出内核报告的源地址。[回调与缓冲区类型](../include/detail/libatbus_channel_types.h)

调用前 `output = input`。回调在所属 loop 上同步执行，保留 channel、connection 和对端地址，可从 `scratch` 取得段描述符及可写空间，让输出引用输入或 scratch。成功时，通道消费整个输出数据报；失败时，入站包丢弃，出站按本地发送失败处理。socket 在收包时先排除错误和截断；发送遇到 `UV_EAGAIN` 时，将同一份输出交给 `uv_udp_send`，保活缓冲和地址至发送完成。`user_data` 由调用方持有至 socket 关闭通知。[libuv UDP 收发接口](https://docs.libuv.org/en/v1.x/udp.html#c.uv_udp_try_send)

接入方负责让接收端还原发送端交给 `pack` 的完整字节，并为外层加工安排实际链路和收包缓冲所需的空间。AUDP 始终以这份数据报为单位编码、验包和统计。例如 1200 B 的 PROBE 在进入 `pack` 时已是 1200 B，恢复后仍以 `udp_size=1200` 校验。

## 一个 UDP socket，多条连接

每个 `io_stream_udp_socket` 拥有一个绑定好的 `uv_udp_t` 和一张 `local_cid → io_stream_udp_connection` 表，收包、拨号都复用这个 socket。同一对本地和远端 IP、端口也可以同时建立多条连接。每条连接的客户端、服务端分别选择一个在本地绑定内唯一的非零 128 位 CID，以下简称 C、S。发包填写对端分配的 **目的 CID（DCID）**。查表范围是收到该报文的 socket，源地址用于核对路径。v1 固定路径，地址变化时重新注册。

CID 在线上固定为 16 字节，原样收发和比较。默认从已初始化的 `atfw::util::crypto::dh::shared_context::random(output, size)` 取得随机字节；节点通过 `node::get_crypto_key_exchange_context()` 取得上下文。客户端的尝试随机值 A、服务端首次应答的 S 和监听器的 cookie 轮换密钥都用此密码学随机源，生成失败时结束对应操作。S 在本地绑定内还须通过 CID 碰撞检查。客户端的路由 CID 也可用 UUID 或其他算法生成的非零 16 字节值；服务端重新密封首次应答时必须独立随机生成 S，包括重发无状态质询、多 worker 和重启后的首答。全零 DCID 仅用于客户端首包。通道表可用 `std::array<uint8_t, 16>` 作键，哈希覆盖全部字节，命中后按完整键判等。[节点密钥上下文](../include/atbus_node.h)

随机源应传递后端错误。当前工作区的 atframe_utils 已按 OpenSSL 契约检查 `RAND_bytes` 只有返回 1 才成功。`crypto_dh.random_propagates_backend_failure` 注入 0 和 −1，核对两者均返回错误。独立集成应使用包含此修复的 atframe_utils。[OpenSSL 返回值](https://docs.openssl.org/3.5/man3/RAND_bytes/#return-values)

使用 UUID 时按 RFC 9562 的网络字节序编码。例如 `00112233-4455-4677-8899-aabbccddeeff` 对应 `00 11 22 33 44 55 46 77 88 99 aa bb cc dd ee ff`。从 Windows GUID 转换时，前三个整数字段按大端写入，其余 8 字节按原序复制。[RFC 9562 §4](https://www.rfc-editor.org/rfc/rfc9562.html#section-4)

| 同一对 UDP 地址上的连接 | 客户端 → 服务端 | 服务端 → 客户端 |
| --- | --- | --- |
| 连接 A，各端的本地编号为 C1、S1 | DCID=S1 | DCID=C1 |
| 连接 B，各端的本地编号为 C2、S2 | DCID=S2 | DCID=C2 |

CID 标识一条传输连接，bus ID 标识 endpoint，PN 标识该连接一个方向上的一次发送。同一 bus ID 可以绑定多条 connection。每条连接独立持有密钥、PN/ACK、业务窗口、重组及 FEC 状态。路径的拥塞预算和 pacer 在相同本地/远端路径上共享，避免并开连接成倍放大发送速率。ACK 和丢失判断仍按所属连接记账。[现有 endpoint 连接集合](../src/atbus_endpoint.cpp)

分配 CID 时检查活动、半连接和短期保留表。碰撞就重新选择，不能覆盖已有项。相反方向同时拨号也分别建表。关闭单条连接只删除其映射、撤销其定时任务并回收其预算，其他连接及 socket 继续工作。通道关闭时才整体释放。过期 CID、未知 DCID、来源路径不符的常态包静默丢弃，不能据此创建会话。重连使用新 CID 和临时密钥。异步回调持有连接引用或 generation，防止串到后来的连接。

## 复用 ATCP 注册握手

cookie 请求、质询、回送和完整注册使用现有的 `message_body.node_register_req` / `node_register_rsp`（字段 5/6）。`register_data.audp_handshake` 承载 cookie、时间戳、可选分片和反馈，完整注册另有 `register_data.audp` 接收参数。注册签名、ECDH 公钥、能力协商、bus ID、消息 sequence 和结果码继续由现有注册设施负责。cookie 和时间戳在加密正文中。线上既不传凭据编号，也不传操作阶段；接收方按下表在认证后判定操作。[协议定义](../include/libatbus_protocol.proto) · [注册处理器](../src/atbus_message_handler.cpp)

### 长头与解密入口

```text
长头 = "ATBUSUDP"[8] | 版本:u8=1 | 现有 vint(head_size) | PB(message_head)
     | AEAD密文 | GCM标签[16] | HMAC截断值[16]
密文的明文 = PB(message_body) | 仅在允许的阶段使用的零填充
```

`message_head.audp` 承载目的和源 CID、客户端随机值 A、显式存在的 PN。两个 CID 和 A 均为 16 B，源 CID 非零，只有客户端首包的目的 CID 为全零。A 每次新凭据尝试用密码学随机源刷新，已选定的 C/S 和路径与该尝试绑定。这些用于查连接或派生密钥的字段必须在解密前可读，cookie 无此要求。头中使用原有 version、sequence、result_code、body_size；外部 head 不宣告消息层 crypto/compression，不在明文头暴露节点身份。包括前缀、vint、完整 PB 头在内的收到字节是 AAD。重序列化的头不能代替它。

长头总长不超过 1200 B。先用现有 vint 工具切出有界的头（v1 最多 256 B），校验长度和最小路由信息。每包最后 16 B 取 `HMAC-SHA256(token, ASCII("atbus/audp/1/long-mac") | 该 AUDP 长头从魔数到 GCM 标签的原始字节)` 的前 16 B。先限速，在 `access_token_max_number` 个本地候选中用常量时间比较标签（现有默认 5），仅唯一匹配才解密一次；已有连接只用绑定的凭据。不同节点的列表顺序可以不同。候选须为获准的至少 32 B 高熵 token，重复凭据去重，授权冲突拒绝。首次尝试未收到有效应答可在总期限内换候选、刷新 A。验真失败静默丢弃，无 cookie 或无授权不能通过常规路径创建半连接。[凭据配置与匹配](../src/atbus_node.cpp)

**解密前只确定方向和 CID。** 投给全零 DCID 的长头只可能是客户端首包；投给已有本地 CID 时，按该拨号或连接的本地角色确定方向。监听器收到投给未知非零 DCID 的长头，仅可作为客户端回送 cookie 的注册尝试处理。无论 CID 是否命中，都先限速并核验外层 MAC。使用匹配的 token 为输入、A 为 salt，HKDF-SHA256 的 info 为 ASCII `atbus/audp/1/long/`、一个方向字节（0=c2s，1=s2c）和固定 16 B 的 C、S；首包的 S 为 16 个零。每个方向只派生一把候选 AES-256-GCM 密钥，不靠轮试握手阶段选钥。后续会话短头继续使用 ECDH 派生的独立密钥。

**PN=0 专用于每个方向的首次交换。** 客户端用 S=0、PN=0 密封一次首包；同一尝试只重发缓存的完整数据报。服务端首次应答总是取新的随机非零 S 和 PN=0。无状态质询若需重新密封，必须另取新 S；有状态的合并响应重发原数据报，保留原 S 和密文。客户端固定 S 后，双方后续长头的发送计数都从 1 开始，每次新密封先消耗新 PN（包括本地发送失败）。因此，即使签发质询的监听器没有留下 PN 账本，处理随后注册请求的服务端也不会重复使用首次应答的 PN=0。nonce 仍为八个零字节加大端 PN。同一凭据、A、C、S、方向共用一份递增账本，分片、ACK、重传或状态转换均不重置；旧 cookie 有效期间不得销毁已用标记再以同一组参数建账。在 PN、GCM 密钥使用预算或握手期限耗尽前结束尝试。首包重发命中相同 PN 只可触发限速重报，不能二次提交。[AEAD nonce 唯一性](https://www.rfc-editor.org/rfc/rfc5116.html#section-3.1)

`head.body_size` 给出认证明文中的 PB 正文字节数。仅客户端首包允许在该范围后附全零以满足地址验证的发包预算；其他阶段要求恰好耗尽。填充不进入 PB 解码器，不定义额外 block_len、手写子包头或第二个注册编码块。PB 使用生成的 oneof、presence、bytes 和 repeated 接口，按解析结果做语义检查。认证和握手摘要使用下文指定的原始 AUDP 字节。protobuf 序列化顺序并非跨语言规范。[Protobuf 编码](https://protobuf.dev/programming-guides/encoding/) · [序列化与规范字节](https://protobuf.dev/programming-guides/serialization-not-canonical/)

### 注册状态与 cookie

AUDP 长头的 req/rsp 必须显式带 `audp_handshake`，即使普通完整响应没有 cookie、分片或 ACK，也要设置这个空子消息，使传输外壳与待交给节点的普通注册对象可区分。先确认 `message_body` 的 req/rsp oneof 与解密时已确定的收发方向一致，再看两处 PB presence：有 `register_data.audp` 是完整注册；有 `audp_handshake.fragment` 是分片外壳；两者都没有是控制消息。两者同时出现即拒绝。完整注册按请求、成功响应或下文的模式错误响应校验参数、签名和身份；空的参数子消息应报错，不能降格成控制消息。控制和分片外壳只允许握手字段，不得携带节点身份或 ECDH 数据。源于已认证消息的这些条件和本地状态共同决定下表中的动作。

| 方向和时机 | 正文 | cookie | 接收方动作 |
| --- | --- | --- | --- |
| req，DCID=0、PN=0 | 控制 | 空 | 请求地址质询；整包填充至 160 B。 |
| req，DCID=0、PN=0 | 完整注册 | 空 | 尝试合并注册；整包填充至 1200 B。严格策略可直接回质询。 |
| rsp，拨号端等待首个应答、PN=0 | 控制 | 16 B | 接受地址质询，固定 S 与 cookie；只推进地址验证流程。 |
| rsp，拨号端已发完整首包、等待首个应答、PN=0 | 完整注册 | 16 B | 验证签名、身份和关联后接受合并响应，固定 S 与 cookie。 |
| req，DCID 非零、PN≥1 | 完整注册或分片 | 16 B | 对实际来源验证 cookie；再处理直接注册或接收该片，允许非首片先到。仅这两种组合可在未知非零 DCID 上建半连接。 |
| rsp，已选质询分支、PN≥1 | 完整注册或分片 | 空 | 单包直接验签，分片完整后验签。成功时计算会话密钥；已认证的模式不兼容响应按下文结束本次拨号。 |
| req，有合并待确认上下文、PN≥1 | 控制 | 16 B | 仅验证回送的 cookie，可同时确认合并响应的真实 PN；未知连接不能据此建连。 |

非零 `unix_seconds` 只允许且必须出现在客户端首包，建议接受 ±30 s；其他行必须为 0。cookie 为空表示没有回执，有值时严格检查 16 B。首个请求及两种首次应答都禁止携带 ACK。其余行可附已接收的同一 (A,C,S) 反向长头 PN 的 ACK；纯 `audp_packet_data.ack_only` 只允许在已有上下文且 PN≥1 时到达，不能确认 S=0 的首包、无状态质询或任何短头 PN。合并响应的 PN=0 在其有状态账本中可确认。长头 ACK 的 `data_retired` 和 `recovered_sid` 必须为 0。会话 DATA/FEC/PROBE 不出现在长头。表外组合、与本地分支冲突的报文、错误路径或未通过认证的报文都不推进状态；已接纳的重复包按原账本处理。临时节点允许经该凭据授权的零 bus ID，因此不能用 bus ID 是否为零区分控制和完整注册。

服务端用监听器轮换密钥和匹配 token 预派生 `cookie_key = HMAC-SHA256(listener_epoch_secret, ASCII("atbus/audp/1/cookie-key") | token)`，用其对固定编码的版本、监听器标识、实际来源地址/端口、C、S、A 和短时桶取 HMAC-SHA256 前 16 B。验证当前/上一桶和允许的密钥代次。先验证外层 HMAC、解密一次并读取 PB，再验证 cookie；在默认路径中，此前不建半连接、不做 ECDH、不分配重组缓冲。异址、过期或换凭据均不能使用该回执。纯 ACK 不创建会话。

严格监听器在回送 cookie 前仅使用有界的入口限流预算。收到有效 cookie 后，按监听器、凭据、C、A 原子绑定首次接纳的 S 和来源路径，再创建半连接。监听器分别限制每轮入口处理字节、候选 MAC 次数、每来源及每凭据的半连接数，以及全监听器的 ECDH 并发、重组字节和已用记录数。半连接到达固定截止时间即释放；仍有效的已用记录不得为新连接提前腾位。入站 `unpack` 早于凭据识别，按 socket 先限制原始长度、scratch 空间及每轮回调工作量。地址验证前一份输入最多触发一份响应，比较内核交付的输入 UDP 负载和 `pack` 后实际提交的输出长度，超预算就不发送。这些额度约束被连接方的 CPU、内存和回包流量，入口链路带宽的防护由部署侧负责。

大注册先对正常注册消息（含参数与身份，内层无传输头、无 `audp_handshake`）走一次 `pack_message`，保留实际 used 字节，再按原 MID/offset/total 切片；各方向最多 64 KiB，超限直接报错。分片外壳的 payload 只容纳该块的连续字节，不含手工 record 或分片长度。完整重组后走一次 `unpack_message`，校验内外方向、消息类型、sequence、结果码和预算，禁止嵌套分片外壳。单包完整请求或响应本身就是注册对象，直接交给校验与准备步骤，避免为普通情况再套一层 bytes。每个使用过的 cookie/CID 在有效期内只初始化一次注册 PN 账本；关闭后保留已用记录至过期。表满拒绝新建，重启刷新监听器密钥。

### 单包注册与地址验证合并

| 路径 | 第一次往返 | 第二次往返 | 第三次往返 |
| --- | --- | --- | --- |
| 默认先验地址 | 地址请求 → cookie 质询 | 回送 cookie 的注册请求 → 注册响应 | 会话 confirm → 会话 ACK |
| 允许合并且两端注册均装得下 | 单包注册请求 → 含 cookie 的完整响应 | 回送 cookie 与会话 confirm 同轮发出 → 会话 ACK | 已完成注册 |
| 单包请求收到质询 | 单包注册请求 → cookie 质询 | 直接或分片注册 → 注册响应 | 会话 confirm → 会话 ACK |

以上为无丢包、单片且首选凭据匹配的时序。是否装得下由生成消息的实际编码长度决定。监听器显式允许在地址验证前准备注册时才回合并响应。匹配 token、验证首包的注册签名、身份和模式后，在来源、凭据及监听器配额内暂存 ECDH 和响应。每份有效首包最多触发一份等长或更小的应答，地址验证前不主动重传、不单发 ACK/PROBE、不发布拓扑或执行命令。严格策略、合并 ECDH 额度不足、模式不支持或响应太大时回地址质询；请求太大则先发地址请求。客户端收到已验真的质询后可直接回送 cookie 并分片，无额外往返。监听策略与尺寸回退不豁免身份授权。[UDP 地址验证与应答预算](https://www.rfc-editor.org/rfc/rfc9000.html#section-8.1)

启用合并的监听器在处理完整首包前，先从有界表中预留一条分支记录，以监听器、凭据、C、A 去重，绑定首次来源路径、原始请求摘要和选定分支。回退到质询时也保留这条决定；连分支记录都无法预留时丢弃新首包。始终先验证地址的严格监听器可直接签发无状态质询。客户端固定首次接纳的 S，随后拒绝其他 S 的迟到应答。

有状态的合并首答重发时使用缓存的完整密文；PN≥1 的注册响应重传取新 PN，PB 正文字节保持一致。冲突内容、旧尝试、异址包或其他分支的反馈不得覆盖已提交状态。重试不延长截止时间，已用标记保留至首包与 cookie 均过期。撤销凭据时终止使用它的未完成握手。服务端收到有效的纯 cookie 回送只验证地址；先收到有效会话 confirm 也证明对端收到了绑定进会话密钥的 cookie 和临时公钥，可直接提交。confirm 不构成对注册 PN 的物理 ACK。服务端提交后才确认该 confirm，重复 confirm 至多触发重报。

### 注册确认与会话密钥

客户端在完整 `node_register_req` 中带上临时 X25519 公钥、握手 sequence、算法提议和 `register_data.audp`。注册签名沿用 `send_register` 的编码和现有 token 列表遍历，每个配置的 token 各生成一项 `access_data.signature`，接收方必须以本连接外层 MAC 匹配的 token 验证至少一个非空签名，按该凭据授权的 bus ID、角色和命令权限校验身份。共享一个 token 的节点共享该凭据授予的身份范围。长头 MAC 可用于离线核验候选 token，配置应使用密码学随机生成的至少 32 B 凭据。CID 和 PN 都是公开字段，包的真实性由 MAC 或 AEAD 标签验证。

**连接模式。** 请求用 `register_data.audp.flags` 指定整条连接两个方向的业务投递模式。bit 0 表示可靠，bit 1 表示允许乱序，其余位必须为 0。四个合法值依次为 0（非可靠、有序）、1（可靠、有序，默认）、2（非可靠、允许乱序）、3（可靠、允许乱序）。必须有 `audp` 子消息；其中 `flags` 按 proto3 默认值解读，0 也是明确的模式。服务端支持该组合时，成功响应原样回显 flags。客户端逐位核对，任何差异都以协商失败结束。两端分别通告自己的接收额度：`max_udp` 在 1200..8972 B，`0 < max_block <= rx_bytes`，`rx_mids` 在 1..65535，`idle_s` 非零。发送使用对端额度，idle 取双方较短值。

**模式不支持。** 合法的注册身份请求了不支持的组合或保留位时，服务端先验证地址，再以 `node_register_rsp` 回显请求的消息 sequence，`head.result_code = EN_ATBUS_ERR_CHANNEL_NOT_SUPPORT` 表示本次 AUDP 模式不受支持。沿用完整响应或注册分片的格式，携带服务端身份、按现有规则生成的签名及本端有效接收参数；flags 原样回显供诊断，省略 ECDH 数据，沿用无公钥的注册签名格式。接收端先核对来源、CID、A、关联 sequence、认证和预期身份，再按错误码结束拨号；只有成功响应进入算法校验和密钥派生。直送或分片重传沿用同一长头账本。重复请求可在握手期限内取得相同的错误结果。错误分支不分配会话密钥、不发布 endpoint，也不自动降级重试。[通道错误码](../include/detail/libatbus_error.h)

**被连接方的计算时机。** 服务端按监听策略完成前述地址或合并额度检查，验签并校验身份、模式、握手 sequence 和算法提议后，即可生成自己的临时密钥对、选择算法并计算 ECDH 共享秘密。v1 要求 X25519、HKDF-SHA256、AES-256-GCM、12 B nonce 和 16 B tag，拒绝全零共享秘密。请求必须提议 v1 套件；首次提议中的 IV/tag 长度允许为 0。成功响应须明确选中 X25519、HKDF-SHA256 和 AES-256-GCM 并给出 12/16 B 长度；KDF 枚举值 0 本身就表示 HKDF-SHA256。服务端序列化成功响应并固定原始字节后即可派生双向密钥并回包。客户端收到匹配且验真的成功响应后才计算同一共享秘密并派生密钥。服务端不用等待客户端先算好密钥，也不为密钥派生增加往返。

实现时从 `handshake_read_peer_key` 提取校验对端公钥、计算共享秘密的内部步骤，ATCP 继续安装既有 KEY/IV，AUDP 使用下文的 transcript。每端先在临时对象中准备本端收发密钥，全部成功后再发布给短头收发路径；任一方向失败即释放临时状态。常规 ping/pong 可继续保活，AUDP 会话的密钥寿命由传输层负责，跳过 ATCP 的定时换钥分支。[连接上下文](../src/atbus_connection_context.cpp) · [注册和 ping 处理](../src/atbus_message_handler.cpp)

双方保存实际完整 req/rsp 的 PB 正文字节 Breq、Brsp：直送时取认证后 body_size 对应的切片，分片时取重组出的原始帧正文。保留首次接受的原始字节用于复发；不由 PB 对象重建签名输入。会话 salt 为 `SHA256("atbus/audp/1/transcript" | 握手分支:u8 | C[16] | S[16] | A[16] | cookie[16] | 注册请求的head.sequence:u64be | SHA256(Breq) | SHA256(Brsp))`，握手分支 0 是质询路径、1 是合并成功；由第一份已接纳的服务端应答（控制或完整注册）在本地锁定，不在线上传输。仅对成功且关联匹配的 req/rsp 派生；以该 salt 和 ECDH 共享秘密，分别用 `atbus/audp/1/data/c2s` 与 `atbus/audp/1/data/s2c` 导出 32 B 会话密钥。ECDH、凭据、密钥空间和 PN 均按连接隔离，排空后换新 CID/密钥，ATCP 保留原 KEY/IV 派生方式。

服务端用新会话的接收密钥验证客户端 confirm，并核对正文的握手 sequence 后提交注册；客户端收到确认这个控制 DATA 的真实会话 ACK 后提交。普通节点在提交时绑定 endpoint 并发布拓扑；临时节点只提交身份和命令权限。本端提交注册、获得自己发出的 1200 B 基线 PROBE 的真实 ACK，并接纳对端基线 PROBE、提交相应 ACK 后才开放业务。探测可与密钥确认并行，合并路径的服务端先验证地址。两端的就绪事件可先后发生。注册后继续施行节点授权。TCP/pipe 普通注册字段和回调语义照旧；通用节点分派拒绝带传输头或 `audp_handshake` 的外层消息，AUDP 适配器消费外壳后才使用共用注册业务逻辑。[注册与确认代码](../src/atbus_message_handler.cpp)

### 自定义命令鉴权

`custom_command_req` 和 `custom_command_rsp` 共用 `custom_command_data.access_key`，可以复用注册使用的 access token 和 HMAC-SHA256。命令签名输入包含时间戳、两个 nonce、`from` 和按顺序拼接的参数字节摘要。它没有注册公钥，也没有覆盖请求/响应类型、参数边界、`head.sequence` 或结果码。AUDP 仍对整个数据报做 AEAD；重组出完整命令后再做消息级鉴权。命令签名本身不能完成地址验证、密钥协商或新建 CID。[签名定义](../include/libatbus_protocol.proto) · [签名构造](../src/atbus_message_handler.cpp)

| 路径 | 目前的 libatbus 行为 | AUDP v1 的接入要求 |
| --- | --- | --- |
| 命令请求 | `node::send_custom_command` 在配置 token 时生成签名。接收端在调用命令处理器前执行 `check_access_hash`。 | 普通和临时会话都只在就绪后受理。用该会话选定的凭据核验命令签名，检查 `from` 是否获准使用该身份；临时调用方可按策略获准使用 0。 |
| 命令响应 | `send_custom_command_response` 用响应参数生成签名并回填请求 sequence。当前 `on_recv_custom_command_rsp` 直接向上层转交参数和 sequence，没有对称验签。正常网络请求的自动回包条件还依赖 `kRegFd`。 | 支持在已认证的双向逻辑连接上直接回包。AUDP 适配层在响应回调前验证签名（含错误响应），并核对本连接上待处理请求的 sequence、期望响应方。匹配成功只消费一次；重复或不匹配的响应不能触发业务回调。 |

现有 `check_access_hash` 接受配置中的任一匹配 token，并允许本地无 token 且签名为空；函数自身也未执行协议注释中的时间窗口或 nonce 去重。AUDP 使用同一份签名编码，按已选凭据校验非空签名。同一会话内，PN 和 MID 去重防止传输重试重复执行命令；跨连接重试需要由命令方定义幂等语义。临时节点仍走注册、密钥确认和基线探测，再在原连接上收发命令。若需要在注册前直接执行带签名的命令，那是另一种握手入口，超出本文 v1 状态机。[token 校验](../src/atbus_node.cpp) · [请求和响应处理](../src/atbus_message_handler.cpp)

### libatapp 命令客户端与大消息

**所有尺寸的命令都在注册、密钥确认和双向基线探测成功后走普通 DATA。** 一次调用对应一个 `custom_command_req`，服务端生成一个 `custom_command_rsp`。二者各用发送方向的业务 MID，并沿用同一条请求 sequence。小命令通常放进一个数据报，大命令使用普通消息的压缩、分片、合包、逐包认证、重组和可靠重传。这样服务端分配大块内存前已确认调用方身份和接收额度；握手重试也不会再次执行命令。注册期的 64 KiB 控制块专用于握手。

`app::send_last_command` 从本机应用配置的 `bus.listen` 中选一个地址，清除上游配置，以 `bus_id=0` 启动临时节点。SHM 路径预建目标 endpoint，发送后跳过响应等待。AUDP 路径显式拨号，在已验证的目标连接上发起命令，将 `last_command_` 的各项作为独立字节参数发送，并按该连接和 sequence 等待签名响应。

**AUDP 接入时序**

1. 命令地址选择保留既有候选间的优先级，仅配置 AUDP 时选它。同步标志取自最终选中的地址。AUDP 的拨号、超时和响应等待均驱动绑定 UDP socket 的同一个 loop。
2. 临时客户端拨目标 `conf_.id` 时请求可靠、有序模式。认证后的服务端身份须匹配目标，且选中 CID 已可发送业务。等待这条连接就绪或失败，不能只根据 endpoint 出现或全节点连接定时器数量判定。服务端允许命令授权中的零 ID，保留该连接作为回包路径。若监听端只允许不可靠模式，命令客户端在发送前报告模式不兼容。
3. 发送前在选定连接上登记待处理请求的 sequence 和目标身份，并安装回调。复用 `send_custom_command` 构造参数、签名与带 sequence 的消息；发送和登记须使用同一实际连接。现有带 `send_data_options_t` 的重载可传入 sequence，适配时须将选路结果固定到这次拨号的句柄。入队失败即撤销登记。服务端完整重组并验签后调用现有命令处理器一次，将完整响应经原连接送回，保留请求 sequence。[命令构造与发送](../src/atbus_node.cpp) · [命令执行与回包](../src/atbus_message_handler.cpp)
4. 客户端仅由匹配连接、响应方和 sequence 的完整已验签响应结束等待，空响应也可完成。消息层读取 `head.result_code`，将协议错误传回命令调用方，成功响应再按现有方式输出。包 ACK 或本地写完成只推进传输。共用一个由 `initialize_timeout` 限定的截止时间；若响应先于关闭到达，保留响应结果，若先超时或断连则明确返回错误。此时命令可能已经执行，客户端不能在新连接上自动重发。收到完整响应后立即调度最后的 ACK，在有界收尾时间内处理待发反馈和本地发送回调，再 reset。对 `stop` 等会关闭服务的命令，服务端也要给已生成的响应保留有界的发送和重传时间。

**大小边界。** 请求参数总字节数遵守现有 `message_size`。服务端构造响应时已有按 `message_size` 裁剪输出并追加说明的逻辑。两个方向都要在签名、编码及可选压缩后，以实际块长检查对端 `max_block`，按整条消息占用 `rx_bytes` 和一个 MID，并限制解压输出。MTU 只决定每片容量。例如 96 KiB 的请求在 1200 B 预算下必然跨包；每片以当时的 MID、offset、ACK 和 FEC 实际 PB 长度选取载荷，完整重组后只执行一次。若最终响应连裁剪说明在内仍超过上限，返回能装入单个业务消息的小型已签名长度错误响应；不分多条命令回调拼接输出。[服务端输出裁剪与客户端输出](https://github.com/atframework/libatapp/blob/df6b7f6d0f94de34d87dfd11a4ef9decde8b1dff/src/atframe/atapp.cpp#L5253-L5397)

## 数据报与消息分片

会话短头保留 `0x40 | DCID[16] | PN:u32be`，用于查连接和构造 nonce。其后是 `AEAD(PB(message_body)) | tag[16]`。整个短头原始 21 B 为 AAD，12 B nonce 为 8 个零字节和网络序 PN。每个新会话的短头 PN 在每个方向独立从 0 递增；重传、副本、纯 ACK、探测和本地提交失败均消耗新 PN。同一方向密钥下严格禁止 PN 回环。每次新密封均计入每方向最多 2²³ 次的预算，包括密封后本地提交失败；同时执行密钥期限、累计 GCM 数据块和失败验证次数的限制。

认证后只接受 `message_body.audp_packet_data`；其 `record` oneof 有以下四个分支。直接用生成的 `SerializeToArray` / `ParseFromArray` 等正文接口；UDP 边界已经给出密文长度，无额外的记录类型字节、片长或正文帧头。节点普通消息的完整编码块仍通过分片传输，只有重组后才交给 `message_handler::unpack_message`。禁止把传输 oneof 包装成普通业务块递归投递。

| PB 分支 | 字段与规则 |
| --- | --- |
| `data` | `sid` 为显式存在的 optional fixed32，发送端始终 set，包括 0，接收端要求 has_sid。0 表示不参加 XOR；非零 SID 标识不可变源符号。相同业务在 FEC 开/关时使用同一 PB 类型、字段和宽度。PB 不承诺字段物理偏移。可选子消息 `ack` 即捎带反馈。 |
| `data.symbol` | 内容为**一次**序列化的 `audp_symbol` 原始字节，包含 1..32 个 `audp_fragment`。每片的 mid、total、offset 和 payload 都由生成代码处理，长度取 payload.size()。用 bytes 保留精确编码，使接收端无需从 PB 对象重编码就能参与 XOR。副本复用同一份 symbol，可更换 PN 和所带 ACK。 |
| `ack_only` | 复用与捎带 ACK、注册 ACK 相同的 `audp_ack`。它本身不引发确认。 |
| `fec` | `first_sid`、`count`、`length_xor` 和 `parity` 标明单丢恢复所需的全部信息。 |
| `probe` | `udp_size` 等于含短头和 tag 的实收 UDP 负载长度；`padding` 为零字节串。仅该分支可用作尺寸探测。 |

MID 标识一个完整编码块。每方向的业务和控制分别分配低 31 位序号，从 1 递增；最高位分别为 0 和 1。注册期、会话期的控制序列独立，控制 MID 不占业务退休前缀。SID 在同方向、同阶段从 1 连续分配；ACK、FEC、PROBE、注册片和重新切分的重传不分配 SID。DATA、FEC、PROBE 引发真实 PN 确认；一次业务 DATA 可携带多个 MID 的分片。会话控制 DATA 每包只装一个控制 MID 的一片。

**解析顺序。** 先校验完整 AEAD，再限长解析外层 PB 和一次 symbol。校验实际 oneof、必需 presence、phase、枚举、fragment 数、长度与信用、同 MID 的 total 及重叠字节、捎带 ACK。所有检查通过后再一次性保留片段、释放反向在途字节或调用业务；资源不足不确认。未知 oneof/缺失 record 拒绝，已知消息的普通未知字段按 PB 兼容规则处理，不能赋予权限。PB 解析到边界并限制总字节和递归深度；单包大小已经限定，额外限制语义项数。对可重复出现的标量及 oneof 按生成解析器的统一语义解释，各校验和状态处理就同一解析对象进行，不额外手写 tag 扫描器。

### 编号耗尽与新会话

发送端用加宽整数检查下一次分配。长头在 PN 或密钥预算耗尽前终止本次尝试，再拨号须取新 A；已缓存的首包只允许原字节重发。短头 PN、业务和控制 MID、非零 SID 在各自空间内都不回环。FEC 组跨过 `UINT32_MAX` 前结束；SID=0 始终保留原义。ACK 的 `base_pn`、`data_retired`、`recovered_sid` 只引用被反馈方向的对应账本，不独立分配。

每个发送方向设软阈值，在包数、密钥寿命或编号的硬上限前为已接纳的可靠范围、必要的 ACK 和 PTO 留出排空预算。达到软阈值就停止接纳新业务和安排主动冗余；在余量和固定截止时间内完成旧连接上的交付。到达任一硬上限立即停用相应密钥，仍无结果的操作随连接结束报告失败或结果未知。主动方按正常拨号流程建立新 CID、新临时密钥和独立账本；旧 MID、信用、FEC 组及未确认命令不跨连接搬运或自动重发。`io_stream_udp_send` 的成功仅表示本地入队，终止原因经原连接结束事件通知。以每方向每秒密封 10 万个包计算，2²³ 次约为 84 秒，持续负载也须走通这条路径。

消息层沿用自己的编号分配器。`node::allocate_message_sequence()` 在 64 位回环时跳过 0，本地握手分配器跳过 0 和 1；`handshake_confirm_data.sequence` 回显握手序号，confirm 的消息头另取消息序号。显式或自动分配的请求 sequence 若与同连接待处理请求冲突，不能覆盖原登记。请求超时且结果未知时，须在新连接上才能安全地复用同一 sequence；用于拦截迟到响应的登记也受连接预算约束，满额时结束连接。旧会话回调只访问持有的原连接或匹配的 generation。本地连接或路径 generation 即将回环时，须等引用旧值的回调和发送账本排空才可复用该值，或为新对象分配独立身份。[业务序号](../src/atbus_node.cpp) · [握手序号](../src/atbus_connection_context.cpp) · [confirm 构造](../src/atbus_message_handler.cpp)

### ACK、信用与重传

- `received` 的位 i 表示真实收到 `base_pn - i`，仅记录通过认证且已接纳的引发确认的 PN。位 0 为 1，越过零的位必须为 0。间隔大于 63 的待确认 PN 另选 base 发 ACK；ACK 位图宽度、在途上限和防重放窗口分别管理。校验 ACK 所属阶段、方向及其置位的 PN 是否实际发出；重复确认或已退出保留范围的旧反馈忽略，未发 PN 不可释放账本。已判丢 PN 的第一次迟到确认在保留期内可纠正丢包统计，不能再次结算在途字节或增加拥塞窗口。确认某 PN 后将它包含的全部 `(MID, offset, len)` 并入已收范围；每个实际发出的 PN 独立结算一次在途字节。
- 优先附带在**当前可发**的反向 DATA 中，额外开销取带/不带该 `audp_ack` 的完整 `message_body.ByteSizeLong()` 之差。以首个尚待确认的接收时刻固定截止时间，后续收包不延后。原型起点为每收 2 个引发确认的包，或最多等待 10 ms；新缺口或补洞、注册控制、PROBE、接收额度刚释放且此前已用尽时立即反馈。累计未反馈的业务字节或 MID 达到对应授信的一半时也提前反馈（阈值最少 1）。接收方看不到对方的实时拥塞窗口，不能依赖猜测窗口何时占满。[QUIC 确认策略](https://www.rfc-editor.org/rfc/rfc9000.html#section-13.2)
- 到阈值或截止点时，若反向数据受 pacer、拥塞窗口、信用阻塞或空间不足，立即调度限速的 ACK_ONLY，给反馈保留发送队列容量。刷新 ACK 成功交给本地发送队列后再清本次待发标记，提交失败或异步报错则保留或重建反馈；同一 PN 的已认证重复包可触发限速重报，不能重复交付、续期或计入新收包数。`ack_delay_ms` 是此 base 从接纳到生成 ACK 的单调毫秒差（饱和于 65535）。仅对新确认且有发送时间的 base 采样，握手不扣延迟，会话中扣除值限于 10 ms 且不能使调整后的 RTT 低于已测 min_rtt。PTO 计入对端允许的 ACK 等待。[RTT 与 PTO](https://www.rfc-editor.org/rfc/rfc9002.html#section-5)
- **接收信用**直接搭载在 ACK 中。`data_retired` 是已连续交付并释放的业务 MID 前缀，初始为 0。发送方按 MID 顺序接纳整块，为每个 MID 首次发送前预留一次该块的完整 total，可靠模式只允许此前缀之后至多 `rx_mids` 条未退休消息，其 total 合计不超过 `rx_bytes`。例如 64 条小消息可共享一个字节预算，无须为每条预留最大消息。收到更新后释放相应信用，并停止这些 MID 的逻辑补发。这个反馈不能代替物理 PN 的 ACK 或 RTT 样本。旧值忽略，越过已发送范围的值拒绝。乱序交付的消息在此前缀追上时返还信用。信用更新丢失时，发送方可发小 PROBE 取得当前 ACK。非可靠业务使用本地有界队列和 TTL，整条丢失也不会卡住发包信用。
- 控制序列逐条发送，每方向独立预留一个最多 64 KiB 的控制块。注册期与会话期分开记可靠状态，confirm 使用会话期的首个控制 MID。发送端等当前块全部字节确认后才送下一条。接收端在最后一片触发控制状态处理成功后再确认，按消息类型、角色与当前注册阶段校验。注册期间禁用压缩，先校验有界消息头再进入通用解包。若对端业务早于本地就绪，已经安装会话密钥并校验对端身份的一方可按接收配额暂存已认证的完整块，待本地就绪后分发；无法暂存时不确认该 DATA。注册后的包通过 AEAD 仅证明它属于该会话，节点授权和消息校验继续执行。主动关闭走本地断开及对端 idle 超时，v1 不承诺对端立即获知关闭。

## 投递与丢包恢复

| 模式 | 完整消息的交付条件 | 缺片处理 |
| --- | --- | --- |
| 可靠、有序（默认） | 所有前置 MID 已交付 | FEC 优先修复，仍未确认的范围选择重传 |
| 可靠、允许乱序 | 一旦完整立即交付一次 | 早先缺失的消息独立修复 |
| 非可靠、有序 | 前置 MID 已交付或已到期 | 保留主动冗余，超时跳过整段缺口，不补发 DATA |
| 非可靠、允许乱序 | 一旦完整立即交付一次 | 保留主动冗余，超时丢弃未完成消息，不补发 DATA |

非可靠重组时间建议从 250 ms 起配。首次见到残片或更高 MID 暴露一个缺口时，以本地单调时钟起算。重复包不续期。对可接纳的前向 MID 距离、活跃 MID 和缺口区间数设上限；以区间或环形位图表示缺口，不按对端报出的跨度分配数组。这样前一条消息连首片都没到也能释放后继。窗口内保留已交付及已过期位图，连续退休的前缀压成一个下界。迟到的原件、副本和修复包都不能触发二次分发。

可靠和非可靠共用按实际 UDP 负载字节计的 NewReno 窗口、在途账本和 pacer。DATA（含附带 ACK）、FEC、主动副本、重传和 PROBE 都占预算。初始 RTT 可取 333 ms，初始窗口 `min(10D, max(2D, 14720))`。同阶段同方向有更晚的真实 PN 被确认后，按 3 个后续在途包被确认或 `9/8 × max(latest_rtt, srtt)` 判丢。每个 PN 的在途字节只结算一次。独立的大尺寸 MTU 探测失败释放其在途字节，不单凭这次失败收缩拥塞窗口。没有新 ACK 时按 PTO 指数退避，允许有界探测打破满窗停顿。可靠模式重排仍缺的字节范围，无须等 FEC 组超时；非可靠模式仅回收在途记账。保活响应不能延长可靠数据的进展期限。[RFC 9002](https://www.rfc-editor.org/rfc/rfc9002.html)

### 丢包率统计

**对外的主指标是本连接发送方向的首发业务 DATA 估计丢包率。** 它回答“有了判定结果的首发数据报中，多少已判丢且仍未收到真实 ACK”。正向报文丢失、对端未接纳、反向 ACK 丢失都可能造成相同现象。读取另一端的发送快照可分析反方向。统计复用已认证的 `received` 和本地发送账本，无需增加探测流量或修改 ACK、protobuf。现有 `connection::stat_t` 的消息收发计数继续按原语义使用。[连接统计](../include/atbus_connection.h)

**采样单位。** 每个实际发出的 UDP 数据报按连接、方向和密钥阶段内的 PN 计一次，字节取完整 AUDP 数据报的长度（含头、密文和标签）。本地发送成功后才计入 `sent`，时间归属用提交时的单调时钟。同步提交失败或异步发送失败另计 `local_send_errors`，预留而未发的 PN 不入样本。实现要容许 ACK 与发送完成回调先后到达；有合法的物理 ACK 就能证明该 PN 已发，两条回调合计只记一个样本。

| 包类别 | 统计口径 |
| --- | --- |
| 首发业务 DATA | 所有 record 都是首次发送的业务范围。无论SID 是否为 0、是否捎带 ACK、合了几条 MID，都只计一个 PN。一条大消息跨几个数据报就采几个样本。 |
| 副本、重传、混合 DATA、FEC | 按发送时的用途分列。全新与重发范围同包归入混合 DATA；主动副本（受 XOR 保护时沿用原 SID）与按缺失范围安排的重传用各自的新 PN。四类各自可计算丢包率，与首发业务 DATA 相加可得业务及其冗余的全部物理发送。 |
| 注册及会话控制、PROBE、ACK_ONLY | 引发确认的控制 DATA 和 PROBE 各自统计，PROBE 再区分普通探活与候选 MTU 探测，以便发现仅大包失败。ACK_ONLY 只统计发包数和字节数。无状态地址请求、质询和 单包注册首包 在 socket 上按握手包计数，和长头注册分片分别列出。以上均不进入首发业务样本。 |

**判定与分母。** 下列计数在同一发送时段、同一包类内计算。每项同时保留包数和字节数，使用 64 位无符号整数。字节丢失率用各 PN 实际长度加权。

| 计数 | 一次 PN 的记账条件 |
| --- | --- |
| `acked` | 首次从有效 ACK 位图确认这个 PN，包含判丢后在保留期内确认的 PN。重复 ACK 不增加。 |
| `declared_lost` | 首次触发上文的包数或时间判丢阈值。位图中的零、PTO 到期、连接关闭和本地发送错误都不能单独触发此计数。 |
| `late_acked` | 已记 `declared_lost` 的 PN 首次被真实 ACK 确认。同时增加 `acked`，这个 PN 在两种事件计数中各出现一次。拥塞窗口和在途字节不因统计纠正而重复结算。 |
| `pending`、`unknown` | 已发而既未确认也未判丢时为 `pending`。关闭或废弃该阶段账本时，仍无结论的转入 `unknown`。两者均保留在 `sent` 中。 |

令 `L = declared_lost − late_acked`，`N = acked + L`。估计丢包率为 `L / N`，判丢率为 `declared_lost / N`，样本覆盖率为 `N / sent`。同一统计范围满足 `sent = N + pending + unknown`。有发送但全无反馈或判丢证据时覆盖率为 0，丢包率显示“无样本”；空闲窗口连覆盖率也无样本。有结论但样本稀少时直接展示分子、分母，避免把 `0/2` 解读成链路稳定。

例如首发 100 个数据报，90 个已确认、6 个判丢、4 个待定，估计丢包率为 `6/96 = 6.25%`，覆盖率为 `96/100`。随后其中两个判丢 PN 收到迟到 ACK，估计值降为 `4/96 ≈ 4.17%`，判丢率仍为 `6/96`。即使 FEC 此前已恢复这两个 PN 所携带的全部字节，也要等真实 ACK 才能纠正物理统计。

**查询与保留。** `out_stats` 返回本地 CID、共享路径标识和代次、采样的单调时间，以及各包类的连接累计值。另给出当前路径代次最近 10 个完整秒桶的合计和实际起止时间，并返回首发业务 DATA 每秒的 `L`、`N`、`sent`。连续读取即可区分丢失集中在一秒还是分散在多秒，也能看出哪些秒缺少反馈。新建连接或路径只有几个已结束的桶时，返回实际桶数；尚未结束的一秒计入连接累计值。

以同一 loop 的单调时钟整秒对齐，对每个 PN 按其原发送时间和路径代次归桶。ACK 到达时修正原桶，原桶滚出窗口后只修正连接累计值。路由或出口变化导致共享路径重置时开始新代次，旧代次的反馈只更新连接累计值。汇总共享路径时，在相同代次、发送时段和包类内把各连接的 `L`、`N` 分别相加再相除，汇总方须包含该时段已关闭连接的样本。终态快照在本地发送回调排空后冻结，持有连接句柄期间可读。

判丢后只需为统计保留 PN、阶段、原路径代次、原桶、包类、字节数与是否已纠正。在现有发送历史中保留有限时间和条目数，原型取判丢时 `3 × PTO`（下限 1 秒、上限 30 秒）及每连接最多 4096 条判丢记录，先达者生效。尚未纠正的记录退出时记 `correction_expired`，其判丢结果冻结；可据此看出仍有多少判定失去了纠正机会。历史裁剪不得回收活跃的在途或可靠重传状态。发送、反馈、现有调度和查询时按需推动秒桶，无需为统计逐包设 timer 或发 ACK。

**交付与修复。** 快照另列本地接收的已认证且已接纳的唯一 DATA/FEC/PROBE 数、其中首次到达但 PN 小于此前同阶段最高已接纳 PN 的乱序数，以及重复包数。接收端按首次成功恢复的 SID 计 FEC 修复数；按 MID 计已交付消息和非可靠模式下实际观察到的过期未完成消息。接收端无法观测完全未出现的尾部消息。发送端可同时查看重传、副本及 parity 字节。将这些数与首发丢包率和 RTT 对照，可判断冗余开销及修复效果；`recovered_sid`、`data_retired` 和重传 PN 的 ACK 均不改变原 PN 的物理判定。

### XOR 和冗余比例

当前实现每个源包最多附加 8 份主动副本。有限负值停用主动冗余，非有限值或大于等于 9 的配置会在绑定时返回参数错误。

拟在 `node::conf_t` 提供本地 `double audp_redundancy_ratio`，`node::default_conf` 设为 `0.125`。监听端和拨号端各自配置自己的发送方向，显式 0 在配置复制时保留。读取配置时一次性换算成以下两个整数，发包热路径只使用这两个整数。

1. 只接受有限值。`r <= 0` 时关闭主动副本和 FEC。对 `r > 0`，取 `N = floor(r)`、`f = r − N`。每个首发业务 DATA 调度原件 1 份、额外副本 N 份，共 `1 + N` 次发送。N 超出本地可表示或允许的副本数时返回配置错误，转换前检查，不能截断或回绕。
2. `f < 1/256` 时关闭 XOR，整数部分照常生效；`f >= 1/256` 时取 `K = floor(1/f + 0.5)`，即正数四舍五入，恰在半整数时向上取整。每 K 个不同的首发业务 DATA 组成一组，生成 **1 个 FEC 包**。`1 <= K <= 256`，K=1 时 parity 就是一份单源修复。接收端直接读修复包的组描述，不需要知道发送方的浮点配置。
3. 计数发生在切片和合包之后。同一个 DATA 不论合了几条消息或是否捎带 ACK，都贡献一个源包。整数副本重新取 PN、独立密封，保留原 symbol；只发副本时原件与副本均写 `sid=0`，仍按 MID 和字节范围去重。副本、FEC 和重传不递归生成冗余；握手、会话控制、独立 ACK 和 PROBE 按各自的发送或重试规则运行。所有冗余占实际发送、拥塞和 pacing 预算。

| 配置 r | 每个首发 DATA 的额外副本数 N | XOR 发送间隔 |
| --- | ---: | --- |
| `-1`、`0` | 0 | 关闭 |
| `0.125`（默认） | 0 | 每 8 个源包 1 份 |
| `1`、`1.003` | 1 | 关闭 |
| `1.11` | 1 | 每 9 个源包 1 份；满组为 9 原件 + 9 副本 + 1 FEC，共 19 个 UDP 数据报 |
| `2.25` | 2 | 每 4 个源包 1 份 |
| `1/256`、`1 + 1/256` | 分别为 0、1 | 每 256 个源包 1 份 |

**组描述。** `audp_fec.count` 是 PB uint32，直接写实际源符号数 1..256。256 由 protobuf varint 编码。用加宽整数验证非零 first_sid 及 `first_sid + count − 1` 不回绕；所有成员属于同一连接、方向和密钥阶段。重复收到同一 SID 只贡献一次。

**变长 XOR。** 令每个源符号为 `data.symbol` 内的原始 bytes，长度为 lᵢ。发送端缓存这份字节或增量累加，写 `length_xor = l₁ XOR … XOR lₖ`，`parity` 是右补零到 `L = max(lᵢ)` 后的逐字节 XOR。不包含 SID、PN、ACK、PB 外壳、密文或标签。接收端对已认证的同组源字节作同一运算。恰缺一项时，用 length_xor 与各已知长度异或取回缺项长度，要求在 1..L、补零区全零、完整组最长恰为 L；只解析恢复出的该长度字节，并走普通 symbol 的整批语义和信用检查。即使两种 PB 编码解析成相同对象，也不能用重新序列化的内容参加同组 XOR。[Protobuf 序列化顺序](https://protobuf.dev/programming-guides/serialization-not-canonical/)

例如 SID 41 中合了两条完整消息，42 中是一条大消息的前 320 B，43 中是其尾片及另一条小消息。FEC 发 `first_sid=41, count=3`，覆盖 41..43。42 丢失时，可恢复该字节范围并在 ACK 的 `recovered_sid` 中报告 42（0 表示无报告）。恢复了合包符号则报告一次 SID，覆盖其中全部范围。收到报告只取消这些范围的逻辑补发；不能推断丢失报文的 PN、RTT、附带 ACK 或探测结果。两个符号同时丢失时由可靠重传补齐。报告丢失或晚到时，正常重传及按 MID 范围去重仍保证正确。

**组的生命周期。** 首发 DATA 可立即发送；发送端跨 flush 增量 XOR，只保留当前组的首 SID、成员数和最多 L 字节的累加器。收满 K 个不同源包才生成 parity，发包间隔和普通调度唤醒不清零组进度。切换配置或密钥、关闭时结束未满组，不为尾组额外补发 FEC，也不把旧成员算进新组。SID 在同阶段持续递增。已分配 SID 的源包遇本地发送失败时，可用新 PN 再送同一 symbol；每个 SID 只累入 XOR 一次。若未满组内放弃该源包，则结束该组，从新 SID 开组，保证修复包声明的区间内没有跳号。接收端限制缓存组数、符号数、字节数及寿命；parity 可先到，所需成员已过期时按普通丢包处理。非可靠消息到期时撤销尚未发送的副本。

**MTU 变化。** 每个受保护的源包在发送前同时满足自身长度和 `37 + fec_body.ByteSizeLong() <= D`，D 是该方向已验证的 UDP 负载上限。MTU 上调可继续当前组；新加入的大符号让累加器右补零扩展。MTU 下调时以新 D 重查当前组及待发 parity；仍装得下可继续，超限则结束该组并丢弃无法发送的 parity 或副本。不得截短 XOR 或把重切的字节继续标为旧 SID。仍未确认的可靠范围按新 D 重切，以新 PN、`sid=0` 发送；已发源符号的映射按原寿命保留。接收端依据该修复包的 L 解码，已认证、缓存仍在的旧组不受后来 D 的影响。

首版按配置的固定 N、K 发送。将来若显式启用自适应，只在允许 FEC 的配置下调整后续满组的 K，整数副本数仍由配置决定。在相同路径代次上，从互不重叠且已覆盖多个 RTT 的首发业务 DATA 时段取样，用相同衰减系数分别平滑统计章节定义的丢包数和已判定包数，再取比值。原型只在一个时段有至少 32 个已判定样本且覆盖率达到 90% 时更新；其余时段维持原档。结合 FEC 修复数、残余重传、RTT 膨胀和冗余字节，每次最多调一档。出现拥塞先降速，持续随机丢包才增加冗余。实际默认档位以尾延迟和每个有效字节的传输成本决定。

## 发送端小包合并与 libuv 调度

**发送端默认开启小包合并，额外等待为 0 ms。** 拟在 `node::conf_t` 增加本地布尔项 `audp_send_coalesce`，由 `node::default_conf` 置为 `true`，配置复制时保留显式值。主动拨号和监听端接受的连接均沿用本节点的设置。两端独立选择发送策略，所有 v1 接收端均须解析多条 record，因此注册时无需协商此开关。[节点配置](../include/atbus_node.h) · [默认值和复制入口](../src/atbus_node.cpp)

1. 每次 `push` 把编码块交给所属连接的有界发送队列。首条消息入空队列时，将连接加入通道就绪队列并唤醒 loop 一次。在首次可发送的 flush 中取出此时已排队的数据。只有一条也在当次发送，后续入队不会推迟它。
2. 开启合并时，按队列顺序将同一连接、同一密钥阶段的业务 record 装入一个 DATA，共用一次 AEAD 和一个 PN。容量按本次路径 D、FEC 和附带 ACK 的实际开销计算，每包至多 32 条。下一条小消息若能独占一包但放不进当前包，就发当前包，从新包继续。大消息按分片规则切分，尾片后的空间可以装后续小消息。注册控制和到期 ACK 按各自的发送时限处理。 私有发送入口可接管已编码块的所有权。每个源 symbol 只序列化一次，首发、副本与 XOR 共用不可变字节。试装时缓存不变字段的尺寸，只更新受本次 record、ACK 及嵌套 varint 长度影响的部分，密封前复核最终实际长度。
3. 显式设为 `false` 时，每个业务 DATA 只装一条 record。大消息仍按 MTU 分片，ACK 仍可随 DATA 发出。两种设置都服从信用、拥塞窗口和 pacing；等待这些条件恢复期间积累的消息，在开启合并时可于下一次 flush 一起发送。

每个 `io_stream_udp_socket` 复用一个就绪队列、一个 loop 唤醒（例如长寿命 `uv_async_t`）和一个单次 `uv_timer_t`。UDP 接口在所属 loop 上串行更新队列和就绪标志。flush 按连接轮转，每轮设包数或字节上限，有余量才继续发送，有剩余就绪项则再次唤醒。被窗口阻塞的连接等 ACK/信用或 PTO，被 pacer 阻塞的连接等待发送时刻；两者都不在就绪队列空转。

每条连接只登记一个单调时钟截止点，取 ACK、pacing、丢失/PTO、FEC 接收缓存过期、握手、idle 等任务的最早时间。socket 用 `std::multimap` 按截止时间排序，连接保留指向自身表项的迭代器，更新和关闭时可直接移除。只有最早截止时间提前时才重新设置 timer，延后时可沿用已安排的唤醒，表空时停止。触发时批量处理到期连接，再安排下一次唤醒。libuv 1.x 对活动 timer 再次 start 会先 stop 再插入定时器堆，逐包更新会增加堆操作。实际吞吐影响取决于连接数、包率和回调负载，应以每秒重设次数、CPU 和入队到发送的 p99 实测。[socket 调度实现](../src/channel_io_stream_udp_socket.cpp) · [libuv timer API](https://docs.libuv.org/en/v1.x/timer.html) · [libuv 定时器实现](https://github.com/libuv/libuv/blob/v1.x/src/timer.c)

定时回调持有所取连接的引用。如果同批稍早的回调关闭了连接，调度器检查终态并跳过它。迟到的发送反馈按原连接和路径 generation 记账。

## 路径 MTU 和报文预算

**AUDP 从 1200 B UDP 负载起步，公网默认按 1500 B IP MTU 封顶，两端按方向探测。** RFC 8200 要求每条 IPv6 链路向 IP 层提供至少 1280 B，底层单帧放不下时由链路层适配。2026 年的 RIPE Atlas 研究覆盖约 76,700 条 IPv4/IPv6 路径。在其 IPv6 样本中，1.5% 的 PMTU 恰为 1280 B，低于 1280 B 的三个结果均为 1232 B，来自同一个探针。对正常工作的 IPv6 路径，1280 B 是有规范和实测依据的基线。具体地址、UDP 端口和方向仍须用 AUDP 实包确认。若应用发送 1280 B UDP 负载，无扩展头的 IPv6 路径也至少需要 1328 B IP MTU。IPv4 也可能遇到小于该基线的路径，两方向不能确认 1200 B 时，v1 在期限内报告路径不可用。[RFC 8200 §5](https://www.rfc-editor.org/rfc/rfc8200.html#section-5) · [IMC 2026 测量论文 §5.2](https://repositum.tuwien.at/handle/20.500.12708/232108)

### 哪些头部占用 MTU

取 M 为承载 AUDP 的**内层 IP 包**可用的 MTU。若操作系统给出 PPP 或隧道接口的有效 IP MTU，直接用它。只有从物理链路或 underlay 反推 M 时，才减去相应的接入或外层隧道开销。令 E 为该内层 IP 包的 IPv4 options 或 IPv6 扩展头字节数，则 UDP 负载上限在 IPv4 为 `M − 20 − E − 8`，在 IPv6 为 `M − 40 − E − 8`。UDP 负载包含 AUDP 头和 tag。探测的尺寸已经是 UDP 负载，不能再扣一次 IP 或 UDP 头。[IPv4 首部](https://www.rfc-editor.org/rfc/rfc791.html#section-3.1) · [IPv6 扩展头](https://www.rfc-editor.org/rfc/rfc8200.html#section-4) · [UDP 首部](https://www.rfc-editor.org/rfc/rfc768.html)

| 场景 | 应计入的字节与位置 |
| --- | --- |
| 以太网、VLAN 与 QinQ | IP MTU 1500 通常已经排除了 Ethernet 头和 FCS。一个 802.1Q 标签在线上占 4 B，两个占 8 B。能承载 1522/1526 B 帧（含 FCS）的链路仍能给 IP 留满 1500 B。若某段帧长硬限 1518 B，单标签/双标签才会把可用 IP MTU 降到 1496/1492 B。按实际帧长与接口 MTU 计算。 |
| PPPoE | 标准以太网负载 1500 B 中，PPPoE 头 6 B、PPP 协议字段 2 B，常规 IP MTU 为 1492 B。叠加一个 VLAN 且全程支持标签帧长时，仍为 1492 B。若协商 RFC 4638 且二层能承载额外 8 B，可保留 1500 B IP MTU。 |
| IP 选项与扩展头 | IPv4 基本头 20 B，选项及填充最多再占 40 B。IPv6 基本头 40 B，Hop-by-Hop 或 Destination Options 头各自至少 8 B，按实际链长度扣减。在 IPv6 最小 MTU 上，`1280 − 40 − 8 − 1200 = 32 B`，即基线已经留出 32 B 扩展空间。更长的扩展链需更大 M。 |
| VXLAN、VPN 和云网络 | 无内层 VLAN 的 VXLAN 在外层 IPv4/IPv6 上分别占用 underlay IP MTU 的 50/70 B，即外 IP 20/40、外 UDP 8、VXLAN 8、内 Ethernet 14。underlay 1500 时内 IP MTU 为 1450/1430 B。若 VXLAN 实际携带内 VLAN，再计其标签。IPsec 等 VPN 的变长开销采用隧道接口 MTU 或实际配置。Google Cloud VPC 的常规默认 IP MTU 为 1460 B。 |

上述算例以协议定义和设备可承载的帧长为依据。[VLAN 帧长](https://www.cisco.com/c/en/us/support/docs/lan-switching/8021q/17056-741-4.html) · [双标签帧长](https://www.cisco.com/c/en/us/support/docs/switches/catalyst-4000-series-switches/29805-175.html) · [PPPoE 与 RFC 4638](https://www.rfc-editor.org/rfc/rfc4638.html#section-3) · [VXLAN 帧格式](https://www.rfc-editor.org/rfc/rfc7348.html#section-5) · [Google Cloud VPC MTU](https://docs.cloud.google.com/vpc/docs/mtu)

作为接入方式未知时的探测参考，先给标准以太网预留 PPPoE 的 8 B，再按 IPv4 满选项 40 B 或 IPv6 扩展 32 B 估算，得到 `1500 − 8 − 20 − 40 − 8 = 1424 B` 或 `1500 − 8 − 40 − 32 − 8 = 1412 B`。**1400 B** 可作为两种地址族共同的向上探测档，按下节格式，启用 FEC 时可装下 **1312 B** 的非尾片。它仍须探测成功才能用于业务。若实际 PPP/隧道 MTU 或扩展头长度已知，直接使用实际值。探测与 DATA 应使用相同路径、封装和 IP 选项；若 DATA 可能比探测多带扩展头，按最大额外差值给 DATA 留余量，或用同样的最长头重新探测。[QUIC 对 IPv6 基线余量的核算](https://www.rfc-editor.org/rfc/rfc9000.html#section-14)

### atbus 消息实际能装多少

令 `M` 为实际填完字段的 `message_body`。短头数据报的精确长度是 **`21 + M.ByteSizeLong() + 16`**。对 DATA 先序列化 symbol，再设置 bytes、显式 SID 和可选 ACK；FEC 还要试装能覆盖它的修复包。待组尚未封闭时，按最大可能的 count、长度异或字段开销和截至当前最长 parity 预留，不能指望 PB 省略默认值。片从 32 B 的整数倍候选中选择，尾片可不对齐。字段号、varint 边界、嵌套长度及默认值都影响容量，禁止将算例常数写进调度器。[PB 长度编码](https://protobuf.dev/programming-guides/encoding/)

下表保留常见网络环境的 UDP 预算。最后一列是**具体样例**：业务 mid=1、total=98304、offset=0、一个 fragment、sid=1、无 ACK、FEC count=8、为 length_xor 预留两字节 varint；取同时容纳 DATA 与 FEC 的最大 32 B 对齐载荷。不同 offset 或更大的组可能改变边界。

| 路径或策略 | 内层 IP MTU（B） | UDP 负载 D（v4 / v6，B） | 启用 FEC 的非尾片（v4 / v6，B） |
| --- | ---: | ---: | ---: |
| AUDP 建连基线 | IPv6 1280，余 32 B | 1200 / 1200 | 1120 / 1120 |
| 内层 IP MTU 1280 | 1280 | 1252 / 1232 | 1184 / 1152 |
| VXLAN，外层 IPv6、underlay 1500 | 1430 | 1402 / 1382 | 1312 / 1312 |
| VXLAN，外层 IPv4、underlay 1500 | 1450 | 1422 / 1402 | 1344 / 1312 |
| 默认 1460 的云 VPC | 1460 | 1432 / 1412 | 1344 / 1344 |
| 传统 PPPoE | 1492 | 1464 / 1444 | 1376 / 1376 |
| 以太网，含支持标签帧长的 VLAN | 1500 | 1472 / 1452 | 1376 / 1376 |
| 显式启用 Jumbo 的内网 | 9000 | 8972 / 8952 | 8896 / 8864 |

长头的开销按实际消息计算：9 B 魔数及版本、现有 head 长度 vint、序列化的 `message_head`、`head.body_size` 指定的 PB 正文、允许的填充、16 B GCM tag 和 16 B MAC。用真实签名、公钥、参数、分片和 cookie 构造消息后做整包计量；超过 1200 B 时按注册状态表改走注册分片。以 libatbus 版本 5、sequence=1、外头只带必需路由字段、PN=0 为例，带时间戳 1800000000 的最小地址请求填充前为 120 B，只含 16 B cookie 的地址质询为 132 B，160 B 的请求足以覆盖应答。单包注册首包只在未填充尺寸不超过 1200 B 时才补齐到 1200 B。

短头实算例：两条完整消息 mid=1/2，payload 分别为 100/120 B，total 取各自长度，offset=0；PB symbol 为 236 B，显式 sid=0 的 DATA 共 287 B。附带 base_pn=100、received=3、其他字段为 0 的 ACK 后为 300 B。1200 B PROBE 的 udp_size=1200、padding 为 1151 个零字节，生成的正文 1163 B，加短头和标签恰为 1200 B。发包统一用 ByteSizeLong 试装、序列化后再核对实际长度；若候选尺寸无法精确填充，改选可表示的探测尺寸，以该探测 PN 的真实 ACK 确认所发尺寸。

### 按方向探测与回退

- **范围。** 公网默认按 IP MTU 1500 的本地策略限制，IPv4/IPv6 通常通告 1472/1452 B UDP 接收上限。受管内网可显式用现有 `max_udp` 允许按 IP MTU 9000 探测，v1 线字段接受 1200..8972 B。IPv6 在该策略下最多发送 8952 B。对端通告仅表示能接收的完整 UDP 负载，发送端取本地策略、对端上限和已知出口有效 MTU 换算值的最小值作为搜索上界。收到正向确认前只用已验证的尺寸。例如 AWS 部分路径支持 9001 B，而经 Internet Gateway 的上限为 1500 B。本设计将 Jumbo 作为显式策略，默认沿用公网范围。[AWS EC2 路径 MTU](https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/network_mtu.html)
- **候选。** 先双向确认 1200。之后从小到大试公共档 `1232、1400`，IPv4 再试 `1464、1472`，IPv6 再试 `1432、1444、1452`。插入按当前出口 MTU 和真实 IP 头换算的上界，去重并滤掉越界值。相邻候选档也可能容纳同样大小的非尾片，较大的已验证 D 仍可容纳更大的尾片或合包。Jumbo 仅在双方允许时追加 `2048、4096、8192、有效上界`，接收缓冲按通告值配置。若一档持续失败，在最后成功与失败尺寸之间收窄，优先验证用 PB 实际试装能再容纳一个 32 B 分片单元的尺寸，可在窄区间停止搜索。
- **确认与黑洞。** 一个发送方向同时只测一个尺寸，PROBE 独立填充到目标 UDP 负载，不参与 FEC，IPv4 设置 DF，IPv6 禁止源端分片。仅在未截断、认证成功、零填充合法且 `probe.udp_size` 等于协议层实收数据报的长度时 ACK 此 PN。小 PROBE 的回包不能证明大包可达。探测失败不影响已验证 DATA，探测截止时间的初始间隔为 `max(16 s, PTO)`，同一候选最多 3 次并退避。稳定连接约每 600 秒加抖动复探。本地消息过大错误或经验证的 ICMP Packet Too Big 先收紧搜索上界。若其低于在用尺寸，或在用大包持续失败而 1200 B 成功，则立即降低数据预算、复核旧组及待发 parity 的尺寸，按新预算重切超限的未确认可靠范围。基线也失败则按连接期限报错。无法保证禁止源端分片时保持保守基线，并报告探测能力受限。探测验证可交付的 UDP 大小，隧道外层有无分片须结合隧道配置或外层抓包判断。[RFC 8899](https://www.rfc-editor.org/rfc/rfc8899.html) · [IPv6 PMTUD](https://www.rfc-editor.org/rfc/rfc8201.html)
- **共享 socket。** 与现有路径拥塞状态一起按本地出口、对端地址/端口、地址族和影响路由的封装参数缓存探测状态。同路径多条 CID 可共用探测证据，发送仍受各自的 `max_udp` 和预算约束。路由、接口或隧道变化时回到基线。收发方向分别验证。

## Linux 默认值与缓存

绑定时可显式指定 socket 收发缓冲；未指定时保留内核默认值。连接信息提供内核读回的实际字节数。内核将 Linux 默认值和上限应用到 socket，应用无需为双倍记账再放大一次。用户态接收信用和内核缓冲分别计量。

| Linux 参数 | 默认用途 |
| --- | --- |
| `/proc/sys/net/ipv4/udp_mem`、`udp_rmem_min`、`udp_wmem_min` | 第一项为所有 UDP socket 的页数预算，按运行时页大小换算。第二项为每 socket 在压力下的接收保障，单位字节。当前内核文档注明第三项对 UDP 发送记账无效。 |
| `/proc/sys/net/core/{rmem,wmem}_{default,max}` | 配置 socket 队列，显式值优先。一个监听 socket 的所有会话共享内核缓冲。用 `getsockopt` 读回实际值，考虑 Linux 双倍记账。 |
| `/proc/sys/net/netfilter/nf_conntrack_udp_timeout`、`nf_conntrack_udp_timeout_stream` | 单位秒。前者作握手期限参考并受现有确认超时限制，后者初始化会话 idle。可选保活间隔取 `min(udp_timeout, negotiated_idle)/3`。本地 conntrack 值无法保证远端 NAT 的存活时间。 |

配置取 socket 所在网络命名空间的值，文件缺失或无效时 socket 使用系统默认，两个超时回退到 30/120 s，可显式覆盖。用户态从监听器总额度中为会话授信，并为半连接、控制、FEC、重放位图及解压临时内存分别设上限。取 M 为本地最大编码块，B 为监听器可授予的额度，接收数据预算默认 `min(B, max(2×M, udp_rmem_min))`，再把通告的 max_block 限制到预算内。建议初始 rx_mids 为 64。node 的发送缓存上限沿用已有配置。M 还受 `message_size + ATBUS_MACRO_MAX_FRAME_HEADER` 限制。[内核 UDP 参数](https://docs.kernel.org/networking/ip-sysctl.html#udp-variables) · [socket 缓冲](https://docs.kernel.org/admin-guide/sysctl/net.html) · [conntrack 超时](https://docs.kernel.org/networking/nf_conntrack-sysctl.html)

**接收热路径。** 协议接收缓冲按本地通告上限从池中分配，截断或超限的数据报直接丢弃。逐包验证标签，整批接纳后再提交 PN。重放位图按方向、密钥阶段有界保存，窗口外迟到包静默丢弃，可靠范围由新 PN 重传。合包内完整的 MID 可在有序条件满足时从已认证、且在回调期间仍持有的 PB bytes 同步解包。PB 解析可能复制 bytes，重组时将有效片段复制到最终缓冲的 `buffer + offset`，用 32 B 粒度位图记录覆盖。先检查 `offset < total`，再计算 `total - offset` 并检查 `0 < len <= total - offset`。各片起点和非尾片长度均须 32 B 对齐，同一 MID 的 total 和重叠字节须一致。通过预算检查后才能分配。发送 PN 环只放编号、时间、长度及所含逻辑字节范围的有界列表，消息缓冲单独持有。环槽带完整编号以区分覆盖。现有 `push(used_span())` 为借用接口，异步发送须复制到有界队列或在私有入口移动块所有权，libuv 发送完成前保证底层缓冲存活。

## 接入与验收

普通 `node::connect` 合并同地址的在途拨号；`node::connect_audp` 每次返回独立连接。带预期身份的连接经注册确认后才加入 endpoint。使用返回的连接句柄断开指定会话。[节点拨号](../src/atbus_node.cpp) · [节点接入](../src/atbus_connection.cpp)

`atbus_unit_test -f 'audp*'` 覆盖长头向量、注册、IPv4/IPv6 绑定和会话投递；`atbus_unit_test -f 'atbus_node_msg.audp*'` 通过节点入口检验按连接鉴权、分片命令及重拨。修改共享消息帧或密钥派生时，也要运行对照已有文件的 `atbus_connection_context_crosslang.verify*`。[通道测试](../test/case/channel_io_stream_udp_socket_test.cpp) · [注册测试](../test/case/channel_io_stream_udp_handshake_test.cpp) · [投递与向量](../test/case/channel_io_stream_udp_test.cpp)

`benchmark_audp <消息数> <同址会话数> <每会话突发数> <合包 0/1> <冗余系数> [每 32 条消息的回调忙时微秒数]` 在真实回环 socket 上传输 64 B 消息，逐条核对首次发送与投递的消息 ID，报告 DATA、FEC、ACK_ONLY 包数、入队到首次 UDP 提交及业务投递的 p50/p99、CPU 和峰值内存。最后一项默认 0，可设为 0..100000，使接收回调每交付 32 条消息就在 loop 线程上忙等指定时间。突发数 1 模拟低频流，每次收完当前消息后休眠 1 ms。超过单个密钥包数预算时，工具在新 CID 上继续提交新消息，并报告重拨数。[回环负载工具](../tools/benchmark_audp.cpp)

首次提交从 `io_stream_udp_send` 成功入队返回计时，到包含该 MID 首片的首发 DATA 成功交给 libuv 为止。同一数据报携带的首片共享提交时刻。两个 socket 均在业务阶段记录单次 timer 回调的 libuv 单调毫秒数，减去预约截止时刻，准时或提前记 0。

以下数据来自 WSL2 Debian Release，进程固定在 Ryzen 7 9700X 的同一逻辑 CPU。每组运行三次，表内 p50、p99 取三次分位数的中位数。超期次数和回调总数为三次合计，最大超期取三次最大值。

| 消息数 | 会话数 × 每会话突发 | 合包 | 冗余系数 | 每 32 条忙时（µs） | 入队至首次提交 p50 / p99（µs） | 超期次数 / timer 回调总数 | 超期 p99 / 最大值（ms） |
| ---: | ---: | :---: | ---: | ---: | ---: | ---: | ---: |
| 1,024 | 1 × 1 | 开 | 0.125 | 0 | 22.6 / 56.8 | 3,087 / 4,681 | 2 / 2 |
| 32,768 | 1 × 32 | 关 | 0 | 0 | 58.2 / 124.2 | 761 / 12,308 | 1 / 1 |
| 32,768 | 1 × 32 | 开 | 0 | 0 | 14.7 / 45.4 | 69 / 6,173 | 1 / 1 |
| 32,768 | 4 × 64 | 开 | 0.125 | 0 | 124.3 / 430.5 | 73 / 856 | 1 / 1 |
| 32,768 | 4 × 64 | 开 | 0.125 | 2,000 | 216.5 / 12,587.9 | 781 / 1,269 | 17 / 31 |

4 会话忙时负载的三次首次提交 p99 分别为 12.59、12.60、2.24 ms。同一轮可以连续执行多个应用回调，timer 的超期量包含这一轮累积的等待时间。

可靠乱序回环用例将接收信用设为两条消息。丢弃第一个 MID 的尾片后，第二条只交付一次，第三条等到第一条补齐、退休前缀推进至 2 后才发送。一次 Debian C++17 测量中，从观察到第二条交付至第三条开始发送为 20.1 ms，三条消息共 1,596 B，从入队至全部确认的有效吞吐为 78,693 B/s。用例按投递顺序和信用状态断言，每次运行单独记录耗时。[投递测试](../test/case/channel_io_stream_udp_socket_test.cpp)

Debian Release 回环实测中，1,024 条 64 B 消息按每轮 32 条发送，关闭合包时发出 1,024 个业务 DATA，开启后为 65 个。冗余系数设为 0.125 时额外发出 8 个 FEC。用 `benchmark_audp 8400000 1 128 0 0` 连续提交 840 万条消息，经历一次密钥预算换代，所有消息均通过 ID 核对。Windows 和 Linux 上分别以独立 libatapp 进程运行仅配置 AUDP 的 `echo` 和 `stop`，均收到命令响应并正常退出。

Linux 独立进程故障验收中，只放行请求的传输 ACK、丢弃命令响应时，配置 2 秒期限的客户端以超时退出。放行一次已签名的 `stop` 响应后丢弃最终 ACK，客户端只报告一次成功，服务端完成有界排空后退出。Linux 的 IPv6 回环也通过了 `echo` 和 `stop`。本轮 Windows 测试机的原生 UDP6 回环未能收包。独立 Windows Sandbox 中 ping ::1 成功，但 Device Guard 阻止了测试程序启动。IPv6 取消和 pending 拨号两项仍待在允许执行该构建且 UDP6 回环可用的 Windows 主机复验。

加入首次提交和 timer 超期采样前，对同一组 1,024 条消息分别用 Valgrind DHAT 和 Callgrind 采样全进程（含握手与关闭）。关闭和开启合包时，分配次数分别为 49,870 和 33,610，`uv_timer_start` 调用分别为 297 和 248。DHAT 观测到的拷贝量分别为 843,171 B 和 919,465 B。表中的时延在独立进程中测量，未附加 Valgrind。

下表列出协议验收目标。确定性用例可控制 PN、时间、ACK 和丢包位置；实际链路的封装与拥塞表现需要在对应部署环境测量。

| 场景 | 必须观察到的结果 |
| --- | --- |
| 临时命令连接与双向鉴权 | 允许零 ID 的凭据完成注册和确认后可发送签名命令。服务端不创建零 ID endpoint，响应经原 CID 返回。无效请求签名不执行命令；无效响应签名、错误连接或未匹配的 sequence 不触发响应回调。注册未完成时不执行命令，传输重试不重复调用。 |
| 命令客户端与分片 | 从仅配置 AUDP 的命令客户端发起调用。分别覆盖单包请求/多包响应、多包请求/空响应及双向大于注册控制块上限的消息。丢失并乱序交付请求中间片、响应尾片，观察补发后参数边界和内容一致，命令执行与完整响应回调各一次。混合 SHM/AUDP 监听时按最终选中地址决定是否等待回包。 |
| 命令结束与退出 | 只收到包 ACK、收到其他 sequence、目标提前关闭或截止时间用尽，均不能报告命令成功；已校验的错误响应返回协议错误。覆盖超限响应的长度错误、最后 ACK 丢失及 stop 回复期间关闭；检查有界排空和跨连接不自动重发。 |
| 通道接口与生命周期 | 父通道同时运行 TCP/pipe 和两个 UDP 绑定。同一绑定向同一地址两次 connect，两个 CID 均可单独查找和断开；取消 pending 只产生一次终止事件。关闭一个绑定后另一个和流连接继续收发。存在未完成发送时关闭父通道，返回后无回调访问它，外部 loop 仍可使用。 |
| UDP 收发回调 | 对同一批已编码数据报，分别走默认透传、发送和接收双向加工、仅在发送端加工并由中间层还原三条路径。逐包比对进入 AUDP 接收入口的字节、原始来源和投递结果。覆盖尚无 CID 的首包和两个 CID 共用同一 socket；1200 B PROBE 在三条路径上均以 1200 B 通过同一校验。 |
| 回调失败与异步发送 | 截断包不调用 unpack，unpack 失败不进入 AUDP。使 try_send 返回 EAGAIN，并在下一包到来后完成异步发送，核对首包只调用一次 pack，提交的各段、地址和内容仍有效。 |
| 身份、状态与 PB 分派 | 无效 MAC 不解密，错误标签与截断不解析正文。已验真的地址请求重放不建连接。拒绝表外的方向、PN 和正文字段组合、缺失 SID、未知传输 oneof、嵌套分片、超出预算及不合法的最后一片；窗口和回调均无部分推进。普通 TCP/pipe 的历史消息仍可解码；将 AUDP 传输 oneof、路由头或 cookie-only req/rsp 交给节点分派须拒绝。 |
| 凭据、方向与降级 | 先以获准的身份完成一次注册。分别保持 token 有效但换成未获准的 bus ID、请求角色或非预期服务端身份，交换 c2s/s2c 的包或密钥，改变一端用于派生的 transcript 字节，注入全零 X25519 共享秘密，以及缺少 v1 套件、选择 NONE/非 AEAD、篡改响应 IV/tag 长度。逐例检查失败发生在对应的身份、算法或密钥确认步骤，均无 endpoint/拓扑发布、业务投递和命令执行。 |
| 握手时序与密钥向量 | 固定测试凭据、临时密钥和实际 req/rsp 字节，以独立实现的向量比对 transcript、两个方向的密钥和首包标签。暂停响应交付，服务端已完成一次 ECDH 并已回包，客户端尚无会话密钥；放行响应后两端对应方向的密钥相等、反向密钥不同。分别使服务端或客户端的第二把密钥安装失败，短头路径都不可用。正常连接跨过现有 ping 刷新周期后继续收发，ATCP 旧向量仍通过。 |
| 四种连接模式 | 对 flags=0、1、2、3 逐一发起正常与分片注册。监听器允许时成功响应逐位回显，两端双向按该模式交付；不支持或含保留位时，经地址验证收到带原 sequence 的已认证模式错误，服务端计算 ECDH 共享秘密的次数为 0。另测仅当 flags=0 时省略该标量、缺整个 audp 子消息、成功响应改一个模式位、错误响应丢失或来自旧连接。省略值为 0 的标量仍可成功；缺参数、回显冲突及旧连接响应均不能推进握手。 |
| 多 token 与凭据轮换 | 客户端候选 [T1,T2] 与监听器 [T2,T1] 或 [T3,T2] 可选中相同凭据；无交集不回包，跨地址、跨凭据、过期 cookie 不创建状态。检查未知来源每包 HMAC 的上限、唯一命中后至多一次 AEAD 和地址验证前的字节预算。 |
| 监听器资源与恢复 | 为严格和合并监听器分别设置可观测额度，在同一监听器交错合法拨号、无效 MAC、重复首包和未完成注册。严格模式在 cookie 前的半连接、重组及 ECDH 次数均为 0；合并模式受分支记录、凭据、ECDH 和内存额度约束。记录每轮入口回调工作量、实际收发的 UDP 字节和正常拨号结果；加入改变包长的收发回调后仍满足每份首包的 1:1 字节上限。填满配额只影响新准入，已建立会话可继续服务；到期后重新接纳正常拨号，无半连接或过期记录泄漏。 |
| 随机源与首答 | 覆盖未初始化上下文、后端错误及活动 CID 碰撞。注入 OpenSSL 的 0、−1 时均观察到失败，禁止使用输出或回退。让多个 worker 及重启后的监听器处理同一有效首包，检查每次新密封首答的 S 和方向密钥独立；重发缓存密文不会再次调用密封。 |
| 合并注册与 RTT | 用生成的对象给单包注册请求和响应增加真实字段，分别构造整包恰好 1200 B 和超限的边界。测到注册响应、confirm ACK 和首条业务的三个时刻。合并成功前两项各省 1 RTT；响应超限直接回地址质询，大请求/响应由有界分片重组，仅分派一次。 |
| 合并注册的丢包与重放 | 依次丢失、重复、乱序投递 单包请求、合并响应、纯 cookie 回送和 confirm。比较两端从实际 PB 字节计算的 transcript，错误分支或旧 A 不可提交。纯 cookie 回送先到只验证地址，confirm 先到可提交但不能伪造注册 PN 的物理确认。 |
| 长头 PN 与注册识别 | 在同一 (token,A,C,S) 下记录每次新密封的方向密钥与 nonce。无状态质询用 PN=0，丢弃服务端临时调用栈后，正常响应须从 PN=1 开始；重复首包须得到原密文或用新 S 的质询。合并应答的重发、乱序、延迟的另一分支及伪装为完整消息的空参数子消息均不能重置账本或二次提交。逐行验证注册表，并覆盖参数和分片同时存在、未知 CID 上纯 cookie 回送、首包上 ACK、已选分支后切换应答形态。 |
| 长短头 PN 耗尽与排空 | 用可注入的初值分别驱动长头末值、短头软阈值和硬上限，在两个方向交错 ACK_ONLY、DATA、FEC、PROBE、本地提交失败和 PTO。每次新密封的 (key, nonce) 唯一，失败发送仍占预算；软阈值停止接纳，硬上限之后密封次数为 0。另以实际 2²³ 预算做持续收发切换，新 CID 的短头 PN 从 0 起；让本地 generation 接近回环，并交错旧包、旧 timer、发送完成回调与新路径统计，均只结算各自的连接和代次。断言旧连接上已确认的可靠消息只交付一次，未确认命令不自动重发。 |
| MID、SID 与反馈边界 | 注入业务 MID 0x7fffffff、控制 MID 0xffffffff 附近的状态，两者独立用到末值；控制序列不会挡住业务退休前缀。FEC 组分别恰好结束于 UINT32_MAX、超出一项或未满组就换连接。旧片、parity、recovered_sid、data_retired 到达新会话均无效。用 base_pn=0、1、63、64 验证真实位、越零位和预留未发 PN；非法 ACK 不改变信用、在途字节、RTT 或窗口。 |
| 消息与握手序号回环 | 从 UINT64_MAX 附近驱动业务分配器和本地握手分配器，观察回环后的首值分别为 1 和 2。confirm 正文回显握手序号，消息头独立分配。令显式 sequence 与仍在途的请求重复，并在同序号的新连接请求前后送达旧响应；登记没有被覆盖，只有匹配的响应完成一次回调。 |
| 默认合包与显式关闭 | 在窗口可用、同一次 flush 前连续提交 3 条可装入一包的小消息。默认配置应发 1 个含 3 条 record 的业务 DATA，关闭后应发 3 个业务 DATA。两端设置相反时，双向均按各自的发送策略发包，对端各交付 3 条消息。单条消息在首次可发送回调发出。 |
| 合包边界与反馈 | 提交 33 条总字节数可装入一包的小消息，默认按 32+1 拆包；字节先达到 MTU 上限时提前拆包。反向 DATA 能捎带 ACK 时只发一包。单向流、ACK 单独丢失、满窗、反向包恰好装满和信用恢复都能继续发送。纯 ACK 之间无往复，无效末条不能留下半个已接纳批次。 |
| 浮点冗余和线格式 | 按配置表示例核对原件、副本和 parity；覆盖紧邻 `1/256` 的两侧、整数、`0.4`（K=3）、`0.75`（K=1）、非有限值。`1.11` 连续 18 个源包跨多次 flush 产生 18 个副本、2 个修复包；实际 count=256 能原样往返，首 SID 加组长越界时拒绝。仅发副本时 SID 均为 0，业务只交付一次。对相同载荷和 ACK 状态切换 FEC，核对相同 oneof、显式 fixed32 的 presence 及同载荷的包长；两端配置相反时双向均能解析。长头注册不接受业务 DATA。 |
| 组尺寸与 MTU | 长短源符号混排，轮流缺最长、最短和中间项；检查 XOR 长度等于最长 symbol、用 length_xor 恢复原始长度及零填充；生成字段顺序不同但语义相同的 PB symbol，核对恢复的原始字节，禁止用重编码结果替换。分别在封组前、parity 排队后和接收旧组中途降低 D，覆盖仍装得下和超限的两种情况，检查新 PN、重切后 SID 为 0、已到修复包仍可使用及无重复交付。 |
| 变长 XOR 与交付 | 覆盖一条消息跨包、多 MID 合包、parity 先到、各位置单失、双失、恢复报告丢失及重切后原件晚到。在四种投递模式下逐 MID 核对次数、顺序与过期；恢复的符号不生成物理 ACK，真实丢包仍进入拥塞统计。 |
| 丢包、迟到和无反馈 | 用上述 100 个首发 PN 的样例，分别验证 6/96、4/96 和始终为 96% 的覆盖率。重复和重叠位图、另选 base 确认超过 63 的旧 PN，以及错阶段或无效标签均不重复或越权入账。在全丢、仅反向 ACK 丢和连接闲置三种情况下，核对 PTO、无样本状态及关闭时 `pending → unknown`。 |
| 合包、FEC 与字节率 | 32 条小消息合成一个 PN，大消息跨多个 PN；原件和副本交错、FEC 已修复、重传成功时分别核对首发包数和交付数。单独发送两个首发包，实际 UDP 负载为 300 B 和 900 B，仅后者按阈值判丢，以独立控制 PN 提供后续确认；预期包丢失率 1/2、字节丢失率 900/1200。纯 ACK、候选 MTU 失败和本地发送失败不污染这两个分母。 |
| 窗口、路径与容量 | 可控时钟跨秒、跨 10 秒及纠正保留期，分别检查原桶修正、仅累计值修正和超期冻结。填满历史上限检查 `correction_expired`、活跃账本与内存界限。向 10 个等发送量的秒桶分别注入均匀丢包和单秒集中丢包，验证总比率相同、逐秒分布不同。两条同路径连接同窗分别丢 1/2 和 1/98，聚合为 2/100；旧代次反馈或另一方向的包不进入新路径样本。 |
| MTU 与资源 | 模拟 IPv6 1280 加 32 B 扩展头、PPPoE 1492、VLAN 1500、VXLAN 内层 1450、Jumbo 突降。检查 DATA、附带 ACK 和 parity 的实发长度、禁分片、探测 PN、双方向回退及额度释放。 |
| 调度与负载 | 分开测单条低频消息、同轮突发、单向满载、多连接持续流。交叉开关合包和 FEC，记录每有效业务字节的拷贝量、分配次数、每报文消息数、ACK_ONLY 比例、timer 重设次数、内存峰值、CPU 及排队到发送 p50/p99，与立即逐包发送比较。loop 忙时单列截止时间超期量。 |
| 可靠乱序的信用停顿 | 令最早业务 MID 缺一片，后继消息完整交付直到填满 rx_mids 或 rx_bytes。记录停发时长和有效吞吐；补齐首个 MID 后，退休前缀一次推进到连续末端，发送恢复，后继消息不重复分发。 |
