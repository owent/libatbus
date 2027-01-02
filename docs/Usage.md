使用示例
======

+ 配置里的 subnets 决定了子节点的BUS ID范围，规则类似路由器。
> 比如 mask_bits=8,id_prefix=0x12345678, 则0x12345600-0x123456FF都是它的子节点，0x12345778则是它的兄弟节点

+ 父子节点之间会自动断线重连
+ 拥有相同父节点的兄弟节点之间会自动按需断线重连
+ 没有相同父节点的兄弟节点之间**不会自动断线重连**。建议使用心跳或其他机制重新执行***connect***api来维持在线信息


XXTEA 报文使用 `atframe_utils::crypto::cipher` 的 8 字节块约束。序列化后的消息体（或压缩数据）按 8 字节对齐，
填充值为新增字节数；接收端按消息头中的原始长度截断。空命令回复等短消息也会加密为至少 8 字节，
避免进入无法正确往返的单 word 路径。非空且按 8 字节对齐是 XXTEA 密文的必要条件，非法长度返回
`EN_ATBUS_ERR_CRYPTO_DECRYPT`。

监听和连接的地址目前支持:

1. ipv4://IP地址:端口
2. ipv6://IP地址:端口
3. unix://Unix Socket地址（仅Unix like系统下有效）
4. dns://域名:端口
5. shm://共享内存地址（仅本机通信有效）。整数 Key 可写作 `shm://0x1234FF00` 或 `shm://305463040`。Unix 上也支持 POSIX 名字，如 `shm:///atbus-recv`。
6. mem://内存地址（整数，仅本机通信有效，支持16进制或10进制表示，内存通道必须先分配好。比如 mem://0x1234FF00 或 mem://305463040）

## 查询通道上的待完成连接

在关闭或失效回调中，可用 `node::has_pending_connection(conn->get_address().address)` 查询同一通道是否仍有连接在建连或握手。
只有拨号地址时，先用 `connection::make_channel_address(addr, false).address` 取得同一通道的索引键。
例如 `ipv4://0.0.0.0:16433` 对应 `atcp://127.0.0.1:16433`，`ipv6://:::16433` 对应 `atcp://::1:16433`。
`get_origin_address()` 保留发起握手时的原始地址。首次拨号和自动重连在查重前记录上游的归一化通道地址，
供注册、失败和断线回调匹配。普通拨号不会改写该地址，`node::reset()` 会清除它。
即使回环握手先于通配地址的上游拨号发起，总线也能复用该握手并识别直属上游。
等待上游注册时，旧连接关闭不会中断同通道上仍在进行的握手。
同址的多个握手独立登记，最后一个握手移除后查询才返回 `false`。其他地址的并发握手不影响结果。

普通 `node::connect(addr)` 按归一化后的地址复用在途握手。`node::connect(addr, ep)` 只复用同通道上已绑定到指定端点的握手。
移除任一连接后，其余同通道握手仍参与去重。调用返回成功时，握手可能仍在进行。

## 拓扑删除与重新注册

`topology_registry::remove_peer(id)` 从父节点的下游集合中移除该节点。仍有下游时，注册表保留它作为占位，
它和下游节点的上游指针都保持不变。最后一个下游被删除或通过 `update_peer()` 改挂后，注册表递归回收
已无下游的被动占位。仍有其他下游、已显式重新注册或已被同 ID 新实例替换的父节点不会被误删。

再次调用 `update_peer(id, parent_id, data)` 时，即使父节点 ID 不变，也会补回缺失的下游关系。
`node::set_topology_upstream(parent_id)` 在同一上游重新注册时执行相同的修复，保留已绑定的上游端点，不重复触发上游变更回调。

## 协议版本 6

流通道的帧头用 4 字节小端序保存负载的 `XXH3_64bits` 低 32 位。帧校验发生在读取协议版本之前，
因此连接两端需要同时升级到版本 6。

内存和共享内存通道使用完整的 `XXH3_64bits` 校验值，通道格式版本从 2 升为 3。升级时先停止该通道的收发进程，
再用新版本重新创建通道。POSIX 命名共享内存可按下文步骤清理旧对象。

**POSIX 命名共享内存的重启与扩容**

发送端和接收端都可以先创建通道。`shm_close()` 在最后一个本地引用关闭时解除本进程的映射，名字在所有进程退出后仍会保留。
任一端重启时，`listen()` 和 `connect()` 会先按原名附加到同一对象，仍在线的对端可以继续收发。
通道头有效时，进程会沿用原容量和队列中尚未消费的消息。调大 `receive_buffer_size` 需要重新创建对象。
Linux 上的 `listen()` 和 `connect()` 可以同时首次打开同一个 POSIX 名字。它们使用同一把文件锁检查和初始化通道头；
先完成的一方确定容量，另一方保留已有队列。竞争初始化锁时最多等待约 100 ms，超时返回 `EN_ATBUS_ERR_SHM_GET_FAILED`。

永久下线或变更容量时，由部署方清理该名字。以 `shm:///atbus-recv` 为例。

1. 停止使用该通道的接收端和全部发送端，并暂停自动重连或拉起。只删除名字会保留旧映射，此时重建同名对象会让新旧进程使用两块不同的内存。
2. 调用 POSIX 的 `shm_unlink("/atbus-recv")` 删除这个确切的名字。Linux 使用默认的 `/dev/shm` 挂载时，也可以在服务所在的挂载命名空间执行 `unlink -- /dev/shm/atbus-recv`。
3. 如需重建，先按新的 `receive_buffer_size` 启动接收端，待其建好通道后再启动发送端。

初始化中断也可能留下名字。若对象长度仍为零，`shm_init` 可以按请求大小重新初始化。
直接调用 `shm_init` 会重置通道内容，应由一个初始化方执行，其余进程在初始化完成后调用 `shm_attach`。

Unix socket 地址锁在 exec 时自动关闭。父子进程的 fd 引用同一把锁，只有创建监听的进程可以执行
`LOCK_UN` 和删除锁文件。fork 后子分支直接 exec，失败时用 `_exit()`。继承的 node、connection 和
stream channel 只在父进程继续使用和停机。exec 后的新实例使用自己的监听地址，并走正常的事件处理和回收流程。

## 可信通道上的自定义命令

内存和共享内存通道总是可信。TCP 和 PIPE 在注册验签匹配非空 token 后，连接自动标记为可信。
可信通道省略命令级 token，连接的加密、换钥和帧编解码仍由原配置决定。
明文流的传输完整性由部署环境负责。配置了 token 的部署需同步升级通信两端，因为旧端仍要求命令请求携带签名。

最简单的完整代码流程如下：
```cpp
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <iomanip>
#include <iostream>
#include <string>


#include <atbus_node.h>
#include <libatbus_protocol.h>

int main() {
    // 初始化默认配置
    atbus::node::conf_t conf;
    atbus::node::default_conf(&conf);

    // 初始化libuv事件分发器
    uv_loop_t ev_loop;
    uv_loop_init(&ev_loop);

    // 指定事件分发器
    conf.ev_loop = &ev_loop;

    {
        // 创建两个通信节点
        atbus::node::ptr_t node1 = atbus::node::create();
        atbus::node::ptr_t node2 = atbus::node::create();

        // 初始化
        node1->init(0x12345678, &conf); // BUS ID=0x12345678
        node2->init(0x12356789, &conf); // BUS ID=0x12356789
        // 未设置拓扑，所以这两个是kOtherUpstreamPeer关系

        // 各自监听地址
        node1->listen("ipv4://127.0.0.1:16387");
        node2->listen("ipv4://127.0.0.1:16388");

        // 启动初始化
        node1->start();
        node2->start();

        // 启动连接
        node1->connect("ipv4://127.0.0.1:16388");

        // 等待连接成功
        // 如果是拥有共同父节点的兄弟节点不能这么判定，因为在第一次发消息前是不会建立连接的
        for (int i = 0; i < 512; ++i) {
            if (node2->is_endpoint_available(node1->get_id()) && node1->is_endpoint_available(node2->get_id())) {
                break;
            }

            uv_run(conf.ev_loop, UV_RUN_ONCE);

            // 定期执行proc函数，用于处理内部定时器
            // 第一个参数是Unix时间戳（秒），第二个参数是微秒
            node1->proc(time(nullptr), 0);
            node2->proc(time(nullptr), 0);
        }

        // 设置接收到消息后的回调函数
        bool recved = false;
        node2->set_on_forward_request_handle([&recved](const atbus::node &n, const atbus::endpoint *ep, const atbus::connection *conn,
                                            const atbus::msg_t &m, const void *buffer, size_t len) {
            if (nullptr != ep && nullptr != conn) {
                std::cout << "atbus node 0x" << std::ios::hex << n.get_id() << " receive data from 0x" << std::ios::hex << ep->get_id()
                          << "(connection: " << conn->get_address().address << "): ";
            }
            std::cout.write(reinterpret_cast<const char *>(buffer), len);
            std::cout << std::endl;
            recved = true;
            return 0;
        });


        // 发送数据
        std::string send_data = "hello world!";
        node1->send_data(node2->get_id(), 0, send_data.data(), send_data.size());

        // 等待发送完成
        while (!recved) {
            uv_run(conf.ev_loop, UV_RUN_ONCE);

            // 定期执行proc函数，用于处理内部定时器
            // 第一个参数是Unix时间戳（秒），第二个参数是微秒
            node1->proc(time(nullptr), 0);
            node2->proc(time(nullptr), 0);
        }

        // 析构时会自动关闭所持有的资源
    }

    // 关闭libuv事件分发器
    while (UV_EBUSY == uv_loop_close(&ev_loop)) {
        uv_run(&ev_loop, UV_RUN_ONCE);
    }
    return 0;
}
```

编译时请包含msgpack、libuv和libatbus的include目录，链接atbus、atframe_utils和libuv
