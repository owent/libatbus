# TCP / PIPE 可信连接上的自定义命令鉴权改造计划

**状态：待实施。** 本计划适用于 libatbus 的 TCP、Unix domain socket 和 Windows named pipe。目标是让已经验证对端身份的双向流连接复用握手结果：发送 `custom_command_req`、`custom_command_rsp` 时省去命令级参数摘要、token 遍历和 HMAC 生成，接收时凭本连接对该条消息的完整性验证和已确认身份分发。注册鉴权、命令权限、消息大小限制及请求与响应的关联继续生效。

## 现有路径与改造位置

| 位置 | 当前行为 | 实施时要解决的问题 |
| --- | --- | --- |
| [请求构造和选路](../src/atbus_node.cpp) | `node::send_custom_command` 在有 token 时先调用 `generate_access_data`，再调用 `send_data_message`。实际连接由 `node::send_message` 选择，自发自收另有队列。 | 必须在知道实际出口连接后决定签名方式。提前按目标 bus ID 缓存决定会误用另一条连接的信任。 |
| [命令处理](../src/atbus_message_handler.cpp) | 请求在 `on_custom_command_request` 前调用 `check_access_hash`。响应由 `send_custom_command_response` 生成签名，通常沿原连接返回，也有走 `send_ctrl_message` 的分支。当前接收响应会把参数和 sequence 交给回调，没有调用同一验签函数。 | 分别处理请求和响应。请求方向节省生成和校验，响应方向主要节省生成，并为新模式明确响应来源和关联条件。 |
| [注册与连接状态](../src/atbus_message_handler.cpp) | 注册请求和响应都会检查 access data。`check_access_hash` 允许“本地无 token 且对端无签名”，也允许多个 token 中任一匹配。零 ID 临时节点可成功注册而不绑定 endpoint。 | 保留注册成功与“有凭据地验证了谁”的区别。不能直接把 `is_connected()`、`kRegFd`、存在 binding 或握手 sequence 当成鉴权结论。 |
| [协商与帧编解码](../src/atbus_connection_context.cpp) | 加密按协商配置可选，允许非 AEAD 算法。现有 AEAD 以 `head.crypto.aad` 的内容作为附加数据；通用解包还允许消息头声明无加密。常规 `handshake_confirm` 按 sequence 切换待用接收密钥。 | 新模式必须拿到**这条命令帧**的可信解包结果，并绑定类型、身份和 sequence。仅检查连接上存在 cipher，或流层 MurmurHash 正确，不能取代命令签名。 |

## 哪些连接可以省略签名

首版采用双端协商，建议初始默认关闭，以便先部署支持新格式的接收端。发送和接收分别记录就绪状态，归属于具体 `connection` 及本次认证会话。只有以下条件同时成立才启用：

1. 选中的是已经注册的 TCP 或 PIPE 直连，且确定命令的发送方和接收方就是这条连接认证的两端。按实际传输后端识别，覆盖 `atcp`、IPv4/IPv6、经 DNS 建立的 TCP、Unix socket 和 Windows pipe。地址字符串、回环地址或管道文件权限本身不授予资格。
2. 双方显式支持并接受同一版本的“连接鉴权命令”能力，注册验证确实匹配非空凭据。将验证结果关联到连接对端的 bus ID 和本地授权范围。共享 token 只能证明凭据组成员身份；不同节点若需不同命令权限，须由现有授权策略或独立凭据区分。
3. 本连接已经确认当前会话密钥。首版对 TCP 和 PIPE 采用同一条件：命令使用协商的 AEAD，并能验证其来源、完整性、方向和记录序号。只完成明文注册、只协商 CBC 或当前帧没有通过 AEAD 验证，均不能进入免签分支。这样默认未启用密钥交换的现有部署仍有明确的旧路径。
4. 对端为 `bus_id=0` 时，须在本连接上验证其凭据允许临时命令身份。服务端保存该临时身份并沿原连接回包；同为零 ID 的两个客户端不能共享信任或待处理请求。网络连接收到的 `custom_command_data.from` 必须和已认证对端一致。

| 连接或消息状态 | 发送 | 接收 |
| --- | --- | --- |
| 已协商、已确认，命令属于本次直连会话 | 使用可信命令帧，省略整个 `access_key` 子消息 | 完成本帧 AEAD、身份和命令授权检查后跳过命令级 HMAC |
| 对端为旧版本、未声明能力、任一端关闭功能，或未满足可信条件 | 使用该路径原有的命令编码和签名策略 | 使用旧处理逻辑。旧配置允许无 token 的结果不得被提升为可信连接 |
| 声称使用新模式，但协商、认证状态、帧或身份不匹配 | 停止使用失效会话 | 拒绝且不调用业务回调。不能改按旧规则再次解释同一条消息 |
| 自发自收、SHM/mem，或选路不能证明最终对端是本连接对端 | 延续原有路径，包括本地队列所需的签名行为 | 不从其他 fd、endpoint 或上一轮连接继承免签资格 |

## 执行步骤

### 1. 固定基线和兼容边界

- 在单独的实现分支确认注册、命令、确认、重连和 ping/pong 换钥的实际入口。记录 libatbus 提交、protobuf 描述符、启用的编译后端和测试配置。保留可运行的旧端二进制，供后面的混合版本测试使用。
- 用现有普通节点、临时节点、发给自身的命令用例记录请求和响应回调次数、参数顺序、sequence、返回路径。分别记录双方无 token、仅一端有 token 和 token 相同的现状；尤其要把旧响应端未验命令 HMAC 单独记下来。
- 先增加以预期行为编写的用例：默认兼容、协商成功后连续发送两条命令、手握同一 endpoint 的第二条未确认连接。确认新行为用例在旧代码上因功能缺失失败。

### 2. 确定线格式和握手确认

- 在 [libatbus_protocol.proto](../include/libatbus_protocol.proto) 中为注册能力 offer/selection、确认凭据和可信命令记录标识分配新的可选字段。执行时核对目标分支的字段号；`register_data.flags` 目前承载 endpoint flags，不复用其位。保留现有命令 oneof、`access_key` 字段号和协议 v5 旧编码。新发新收须有显式能力交集；缺少 `access_key` 本身没有模式选择语义。
- 把能力版本、双方角色与身份、实际注册请求和响应、双方临时公钥及选择的算法绑定到一次握手。可在服务端注册响应中携带服务端 Finished，在客户端既有 `handshake_confirm` 中携带客户端 Finished，复用现有消息往返。Finished 仅在协商时计算。定义不含证明字段的确定性握手输入、字段长度与字节序，区分两个方向，并以固定向量锁定；不依赖 protobuf map 的重新序列化顺序。
- 从本次已通过 token 验证的 ECDH 握手派生命令专用的双向密钥与 nonce 基值，分别对确认密钥、命令流量密钥、发送方向做域分离。沿用项目提供的 HKDF 和 AEAD；旧端继续原有密钥派生。接收端根据本地保存的协商状态校验对端证明。错序、缺失或错误的必需证明不能激活新模式。新模式只需一次记录加密；不在现有密文外再次套一层加密。[握手确认参考](https://www.rfc-editor.org/rfc/rfc8446.html#section-4.4.4) · [AEAD 接口与 nonce 要求](https://www.rfc-editor.org/rfc/rfc5116.html)
- 规定可信命令帧的记录序号独立于业务 `head.sequence`。每方向单调递增，从独立基值和记录序号构造唯一 nonce。把实际发送的长度前缀和原始消息头字节作为 AAD，覆盖模式、记录序号、业务 sequence、结果码和压缩元信息；命令 oneof、`from` 和参数边界在受保护的正文中。先限长、再验标签，再解压和解析。记录号耗尽或超出所用 AEAD 的密钥用量限制之前更新会话。流上密封后入队失败且无法保证连续性时，结束该代会话，不回收 nonce。
- 在本步骤结束时写出一组独立可复算的注册确认、双向命令和错误响应向量。只有格式、收发状态转换和兼容矩阵都确定后再改默认发送路径。

### 3. 把信任保存在连接上

- 在 [connection](../include/atbus_connection.h) 和 [connection_context](../include/atbus_connection_context.h) 的私有状态中保存传输类型、认证身份、凭据匹配结果或安全标识、握手代次、收发就绪状态及方向计数器。不能缓存 token 明文副本或把一次成功结果写成 endpoint 全局布尔值。评估公开类布局和动态库 ABI；若布局改变，按仓库版本策略安排消费者重建。
- 为注册校验提供能区分“未配置凭据但按旧策略允许”“已匹配有效凭据”“拒绝”的内部结果。继续使用已有的签名构造逻辑，保留旧调用者的返回语义。认证证据只在成功处理当前连接的注册消息后写入。
- 客户端验证服务端 Finished 并成功将自己的确认排在同一有序流上后，才可发送可信命令。服务端验证客户端 Finished 后才激活双向命令。失败响应、写确认失败、连接已关闭、角色不符、旧 sequence、仅收到普通注册事件均不得激活。将这两个就绪条件与已有注册回调分开，避免回调重入时过早放行。
- 断开、reset、重连、身份或凭据失效时撤销该代信任，释放密钥，并结束关联的待处理请求。旧 fd 重用、同 bus ID 的新连接和旧异步回调不得复用记录号。普通 ping/pong 的换钥不能单凭 sequence 替换命令专用密钥或刷新资格。首版将命令密钥绑定到已确认的注册代次：独立换钥前排空在途命令，重新完成带身份验证的确认；无法安全衔接时关闭并重新注册。对现有通知得到的凭据撤销立即停用，部署仅在重启加载凭据时，以关闭旧连接完成撤销。

### 4. 调整请求和响应的发送路径

- 保留 `node::send_custom_command` 的公开调用、二进制参数、大小校验和 sequence 分配。把“按何种方式封装命令”挪到实际出口已选定、尚未调用 `pack_message` 的位置。对新建的本地命令可沿用同一私有封装入口；不要将一个已经签名的转发消息悄悄替换成本节点身份。
- 可信直连路径清除可能残留的 `access_key`，直接使用本方向会话密钥和记录号，不执行命令参数摘要、`generate_access_data` 或 token 遍历。普通路径在发送一次时按旧语义生成签名；特别检查自发自收在网络选路前返回的分支。继续使用现有正文序列化、压缩阈值、长度限制和 TCP/PIPE 流分帧。
- `send_custom_command_response` 使用该请求对应连接的认证模式。正常结果、空响应和来自已验证命令的业务错误都保留 sequence 及结果码。收到无效的新模式记录直接拒绝；不根据其中的来源地址或命令字段产生业务响应。无法证明为原连接的路由回包不得使用这条连接的免签身份。

### 5. 调整接收分发和响应关联

- 从解包层向命令处理器传递本地生成的逐帧认证结果，包含实际连接、方向、代次、记录号及验证过的元信息。把结果放在本次解包结果或私有消息上下文，不能从未经验证的 protobuf 标志推断成功，不能把上一条消息的结果留在连接上供下一条读取。
- 在调用 `on_custom_command_request` 前检查实际 oneof、协议版本、注册身份、`from`、记录顺序和命令权限。全部匹配才走免签分支。其余合法旧模式仍调用原有 `check_access_hash`，保留旧拒绝响应、自发自收的身份条件和错误码。
- 按 `(实际连接, 认证代次, sequence)` 登记本地发起的可信请求和期望响应方。登记先于可能触发收包回调的发送操作；同步失败撤销，超时、关闭或回调完成时释放。响应在调用 `on_custom_command_response` 之前核对帧认证及登记，匹配后只消费一次。未登记、错连接、重复或旧模式响应不得完成可信请求。
- 一旦某方向启用可信模式，该方向直接交换的命令必须具有该模式的帧保护，防止落入宽松的旧响应处理器。实现切换时明确处理此前已发出的旧请求：先排空或按已登记的旧代次完成，禁止以旧响应满足新请求。对于已确认必须可信的流，不因单条验证失败自动降级。关闭功能后通过重新注册恢复旧路径。

## 验证步骤

### 行为矩阵

所有成功用例检查真实业务回调、参数和 sequence；拒绝用例检查错误结果、业务回调次数为零及待处理请求状态。在测试构建中对命令专用的摘要、签名生成、验签调用计数，分开记录握手阶段和命令阶段，无需向生产 API 暴露计数。

| 场景 | 执行与通过条件 |
| --- | --- |
| 新端互连 | 在真实 TCP 和 PIPE 上分别启用能力，使用匹配 token 和 AEAD。命令连续执行两次，收到普通、空及错误响应；逐帧认证成功，请求/响应无 `access_key`。握手有凭据校验，命令阶段生成与校验 HMAC 的增量均为 0。 |
| 普通与临时身份 | 两个普通注册节点双向发命令；另以零 ID 临时客户端拨号，服务端保持空 endpoint binding 并经原连接回包。两个零 ID 客户端可使用同一业务 sequence，响应各归原请求。 |
| 混合版本与禁用 | 旧→新、新→旧、双方旧，以及双方新但任一端关闭。分别检查请求和响应的旧编码及行为；要求 token 的旧接收端仍收到有效签名。缺少能力的对端不应收到新帧。保留双方无 token 的既有策略。 |
| 信任边界 | 未注册、注册失败、凭据不匹配、仅一端配置 token、未完成确认、明文或非 AEAD、下一帧未获认证，都不能提升连接或按新模式分发。对同一 endpoint 建两条连接，只认证其中一条；验证另一条不能继承资格。 |
| 消息与响应完整性 | 使用固定向量分别校验方向、序号、头、标签和正文。无效样本只断言拒绝，不执行命令；错来源、错连接、旧代次、重复响应或不匹配的 sequence 均不能唤醒等待方。登记表在失败、超时和断开后恢复基线。 |
| 生命周期 | 在确认前断开、确认入队失败、密钥切换期间有在途命令、凭据撤销、相同 bus ID 重连后接收迟到回调。检查旧证据失效、nonce 无重用、无双重回调，新连接完成认证前只能按约定的旧路径运行或拒绝发送。 |
| 既有投递语义 | 发送含空项、嵌入 NUL 的参数，覆盖可压缩大正文、刚好到消息上限和超限、发送队列满及应用拒绝。核对参数边界、错误码及回调次数。另跑自发自收、SHM/mem 和非直连选路，确认未误用免签路径。 |

### 构建与运行

1. 实施前后在同一编译配置运行现有基线。下面 PowerShell 命令从包含 libatbus 的工作区根目录执行，沿用当前工作区已配置的 `build_jobs_cmake_tools`。独立检出时将 `$buildDir` 换成自己的已配置构建目录；Windows 使用与 CMake 缓存匹配的 MSVC Developer PowerShell。完整 CTest 使用项目设置的运行时库路径。

   ```powershell
   $buildDir = (Resolve-Path 'build_jobs_cmake_tools').Path
   $vectors = New-Item -ItemType Directory -Force -Path (Join-Path $buildDir '_agent_tmp/trusted-stream-command/vectors')
   $env:ATBUS_TEST_VECTOR_OUTPUT_DIR = $vectors.FullName
   cmake --build $buildDir --target atbus-generate-protocol
   if ($LASTEXITCODE -ne 0) { throw 'Protocol generation failed' }
   cmake --build $buildDir --target atbus_unit_test
   if ($LASTEXITCODE -ne 0) { throw 'Unit-test build failed' }
   ctest --test-dir $buildDir -R '^libatbus\.unit_test$' --output-on-failure --no-tests=error
   if ($LASTEXITCODE -ne 0) { throw 'libatbus tests failed' }
   ```

2. 用 `atbus_unit_test -l` 确认用例被编入。定向运行 `-r atbus_message_handler`、`-r atbus_connection_context`、`-r atbus_node_msg.custom_cmd`、`-r atbus_node_msg.custom_cmd_by_temp_node` 和 `-r atbus_node_msg.send_cmd_to_self`，再按新增用例的真实名字运行上表用例。Windows 直接运行 exe 时将测试目录、构建产物的 `publish/bin` 及本次依赖的 DLL 目录加入当前进程 PATH。检查输出中的实际用例名、数量及跳过原因。[现有命令用例](../test/case/atbus_node_msg_test.cpp) · [签名用例](../test/case/atbus_message_handler_test.cpp)
3. 用两个独立进程执行新旧组合，明确记录哪一端拨号、哪一端发命令。Linux 验证 TCP 和 Unix domain socket，Windows 验证 TCP 和 named pipe。用真实 libatapp 命令客户端执行一次可重复、安全的查询命令，核对零 ID 请求与输出。旧端不可用时记录缺少的组合，不用两份新二进制充当混合版本验证。
4. 用固定输入验证旧向量仍能解码，新向量在独立实现或独立解码器中得到相同的协商结果、方向密钥、记录字节和认证结果；随机量使用测试注入。生成器输出指向构建目录，检查源码向量没有被临时产物覆盖。[向量工作流](experience/protocol_test.md) · [编解码用例](../test/case/atbus_connection_context_test.cpp)
5. 对同一长连接发送相同数量的短命令和大参数命令，分别配置单个和多个 token，比较启用前后的每条命令 HMAC 次数、线上字节数、CPU 和延迟。另测一次连接只发一次命令的 CLI 场景，将握手成本单列。验收以可信命令阶段 HMAC 次数为零、旧端互通及行为矩阵通过为准，记录实际性能数据。

## 启用与回退

先部署双模式读取和关闭状态的发送开关，再对一对可控的新端开启并建立新连接。按连接统计协商成功、使用旧模式、验证拒绝和命令完成的数量；日志避免记录 token、密钥或命令参数。观察临时客户端、空响应、重连及旧端实例后，再扩大启用范围。回退时关闭本地能力，对已启用连接有界排空或明确报错后重建，不能自动重发执行结果未知的命令。实施完成后将实际配置、默认值和发布兼容性写入 [Usage.md](Usage.md)，把测试环境、未覆盖组合及回退演练结果记入本计划。
