/*
 * Copyright [2026] @github-crazyleojay (crazyleojay@163.com/gmail.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 * http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 *
 */
/**
 * 握手与缓存路径回归（确定性；每项对应一个核心缺陷，缺陷存在时必失败）
 *
 * 1. PacketsStagedBeforeHandshakeArriveIntact
 *    握手完成前缓存待发的包，握手后必须原样、按序、及时送达。
 *    缺陷 a：缓存包曾用 std::vector 的 (count, value) 填充构造，被误当 (first, last) 拷贝，
 *    缓存包发出即垃圾（包首字节个数 × 包长度值）。
 *    缺陷 b（436cc81 引入的回归）：限速时刻改到"发送成功后"更新后，构造与发出之间出现
 *    窗口——启动时 tun 线程（缓存包触发）与心跳线程各发出一个握手请求，两个响应在本端
 *    都无法通过校验，首个握手整体作废，要等 5 秒限频过去才恢复。本用例同时断言握手请求
 *    只发出一次且缓存包 3 秒内送达。
 * 2. SkippedHandshakeKeepsResponderSessionSendable
 *    握手包并没有发出（空端点被跳过）时，不得改变对端角色，响应端会话必须仍可发送。
 *    缺陷：曾在发起握手的第一步就切换为"发起端"，响应端被判"不可发送"，出包进缓存，
 *    直到 5 秒限频过去重新握手才恢复。
 * 3. CookieReplyResendsInitiationWithoutDeadlock
 *    收到对端 Cookie 应答后重发握手（携带 mac2），socket 读线程不得死锁，close() 必须能返回。
 *    缺陷：曾在持有 _indexMutex 时调用 sendInitiation，后者内部的 createNewIndex 重入同一把
 *    非递归锁。
 * 4. StagedPacketQueueIsBounded
 *    握手前缓存队列有上限，超出丢最旧。
 *    缺陷：曾无上限，对端长期不可达时出站包无界堆积。
 * 5. ResponseArrivingBeforeHandshakeMarkedIsNotDropped
 *    握手包已发出、发送线程尚未标记"已发出"时，先到的握手响应不得被丢弃。
 *    缺陷（436cc81 引入的回归）：状态改为发送成功后才标记，而 sendto 会唤醒对端、发送线程
 *    常在此被抢占；应答先到时读线程按状态校验直接丢弃，整个握手作废，要等 5 秒限频重试。
 *    用例1 在同进程场景下约 7% 的失败率即由此而来。
 */

#include "cookie.h"
#include "crypto/nonce.h"
#include "mesh_test_util.h"
#include "messages.h"
#include "peer.h"

#include <cerrno>
#include <cstring>
#include <thread>

using namespace wg_mesh_test;

namespace {
    // 各用例独占端口，避免与组网中继测试（51821）及彼此互相干扰
    constexpr uint16_t kStashServerPort = 51831; // 用例1
    constexpr uint16_t kRoleServerPort = 51832; // 用例2
    constexpr uint16_t kRoleClientPort = 51833;
    constexpr uint16_t kCookieClientPort = 51834; // 用例3
    constexpr uint16_t kCookiePeerPort = 51835;

    /** 轮询等待条件成立；超时返回 false */
    template<typename Pred>
    bool waitCondition(Pred pred, const int timeoutMs) {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
        while (std::chrono::steady_clock::now() < deadline) {
            if (pred()) {
                return true;
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(10));
        }
        return pred();
    }

    sockaddr_in loopbackAddr(const uint16_t port) {
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
        return addr;
    }
} // namespace

TEST(HandshakeGuardTest, PacketsStagedBeforeHandshakeArriveIntact) {
    PrivateKey skS, skC;
    PublicKey pkS, pkC;
    genKeyPair(skS, pkS);
    genKeyPair(skC, pkC);

    // Server：纯被动（无 Endpoint），只认 Client 的 /32
    DeviceRegisterConfig drcS{};
    drcS.client.device_name = "guard-server";
    drcS.client.private_key = skS;
    drcS.client.listener_port = std::make_shared<uint32_t>(kStashServerPort);
    drcS.peers.push_back(MeshEnv::makeServerSpoke(pkC, kClientATunIp));
    NodeCtx server;
    server.name = "server";
    server.device = std::make_unique<Device>(drcS);
    MeshEnv::wireStreamLog(server);

    DeviceRegisterConfig drcC{};
    drcC.client.device_name = "guard-client";
    drcC.client.private_key = skC;
    drcC.peers.push_back(MeshEnv::makeClientPeer(pkS, kStashServerPort));
    NodeCtx client;
    client.name = "client";
    client.device = std::make_unique<Device>(drcC);
    MeshEnv::wireStreamLog(client);

    FakeTun tunS, tunC;
    ASSERT_TRUE(tunS.create());
    ASSERT_TRUE(tunC.create());
    server.testFd = tunS.sv[0];
    client.testFd = tunC.sv[0];

    server.device->initSocketStart([](int &) {});
    client.device->initSocketStart([](int &) {});

    // 1) 两端 socket 已就位但 Server 先不启动：只启动 Client 并立刻注入数据包。
    //    此时握手不可能完成，Client 的发送闸门必然关闭，注入的包全部进缓存队列。
    client.device->start(static_cast<uint32_t>(tunC.sv[1]));

    std::vector<std::vector<uint8_t>> staged;
    for (int i = 1; i <= 3; ++i) {
        staged.push_back(buildUdpPacket(kClientATunIp, kServerTunIp, 40000, 50000,
                                        "STAGED-BEFORE-HANDSHAKE-" + std::to_string(i)));
        injectPacket(client.testFd, staged.back());
    }

    // 2) 再启动 Server：读到接收队列里积压的握手请求并响应 → Client 握手完成、释放缓存
    server.device->start(static_cast<uint32_t>(tunS.sv[1]));

    // 3) 缓存包必须在 3 秒内送达（远小于 5 秒限频窗口：握手若因重复发起而作废，
    //    要等限频过去才会重试；窗口留 3 秒是为了在机器高负载时不误报），且与注入的逐字节一致、顺序一致
    for (size_t i = 0; i < staged.size(); ++i) {
        std::vector<uint8_t> got;
        ASSERT_TRUE(recvPacket(server.testFd, got, 3000)) << "第 " << i + 1 << " 个缓存包 3 秒内未送达";
        EXPECT_EQ(got, staged[i]) << "第 " << i + 1 << " 个缓存包内容与注入不一致";
    }
    std::vector<uint8_t> extra;
    EXPECT_FALSE(recvPacket(server.testFd, extra, 300)) << "收到了多余的包";

    // 启动时 tun 线程（缓存包触发）与心跳线程同时发起握手，只允许真正发出一个握手请求
    EXPECT_EQ(client.initSent.load(), 1) << "启动阶段发出了多个握手请求（并发重复发起）";

    client.device->close();
    server.device->close();
    tunS.closeAll();
    tunC.closeAll();
}

TEST(HandshakeGuardTest, SkippedHandshakeKeepsResponderSessionSendable) {
    MeshEnv env;
    env.serverPort = kRoleServerPort;
    env.clientAListenPort = kRoleClientPort; // 从测试侧可知 ClientA 的真实端点
    ASSERT_TRUE(env.start()) << env.error;

    // Server 是纯响应端：会话由 ClientA 发起建立，此刻可以正常向 ClientA 发送。
    // 把端点置空后强制握手：sendInitiation 走"端点为空"提前返回，握手包并没有发出。
    const Endpoint realEp{Tools::ipAddressForIpv4("127.0.0.1"), kRoleClientPort};
    const Endpoint emptyEp{};
    ASSERT_TRUE(env.server.device->updatePeerEndpoint(env.pkA, emptyEp));
    ASSERT_TRUE(env.server.device->handshakePeer(env.pkA)) << "对端存在且未抛异常时应返回 true";
    ASSERT_TRUE(env.server.device->updatePeerEndpoint(env.pkA, realEp));

    // 恢复端点后，Server 必须能立即向 ClientA 发送（限频窗口 5 秒内完成，确保不是靠重新握手恢复的；
    // 窗口取 3 秒：机器高负载时不误报，仍远小于缺陷造成的 5 秒停顿）
    drainTun(env.clientA.testFd);
    const auto pkt = buildUdpPacket(kServerTunIp, kClientATunIp, 50000, 40000, "REPLY-FROM-PASSIVE-SERVER");
    const auto t0 = std::chrono::steady_clock::now();
    injectPacket(env.server.testFd, pkt);
    std::vector<uint8_t> got;
    const bool arrived = recvPacket(env.clientA.testFd, got, 3000);
    printf("[GUARD] 握手被跳过后 Server→ClientA 送达%s，耗时 %.1f ms\n", arrived ? "成功" : "失败", elapsedMs(t0));
    EXPECT_TRUE(arrived) << "握手包并未发出，响应端会话却失去了发送能力（3 秒内未送达）";
    EXPECT_EQ(got, pkt) << "ClientA 收到的内容与 Server 注入的不一致";

    env.stop();
}

TEST(HandshakeGuardTest, CookieReplyResendsInitiationWithoutDeadlock) {
    // 测试自持一个 UDP socket 扮演对端（不跑 Device）：收握手请求 → 回 Cookie 应答
    const int peerFd = socket(AF_INET, SOCK_DGRAM, 0);
    ASSERT_GE(peerFd, 0) << strerror(errno);
    const sockaddr_in peerAddr = loopbackAddr(kCookiePeerPort);
    ASSERT_EQ(bind(peerFd, reinterpret_cast<const sockaddr *>(&peerAddr), sizeof(peerAddr)), 0) << strerror(errno);

    PrivateKey skC, skS;
    PublicKey pkC, pkS;
    genKeyPair(skC, pkC);
    genKeyPair(skS, pkS);

    DeviceRegisterConfig drc{};
    drc.client.device_name = "cookie-client";
    drc.client.private_key = skC;
    drc.client.listener_port = std::make_shared<uint32_t>(kCookieClientPort);
    drc.peers.push_back(MeshEnv::makeClientPeer(pkS, kCookiePeerPort));
    NodeCtx node;
    node.name = "client";
    node.device = std::make_unique<Device>(drc);
    MeshEnv::wireStreamLog(node);

    FakeTun tun;
    ASSERT_TRUE(tun.create());
    node.testFd = tun.sv[0];
    node.device->initSocketStart([](int &) {});
    node.device->start(static_cast<uint32_t>(tun.sv[1]));

    // 1) 收到第一条握手请求（心跳线程发出）
    uint8_t buf[2048];
    sockaddr_in from{};
    socklen_t fromLen = sizeof(from);
    ASSERT_TRUE(waitReadable(peerFd, 5000)) << "5 秒内未收到握手请求";
    ssize_t n = recvfrom(peerFd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&from), &fromLen);
    ASSERT_EQ(n, static_cast<ssize_t>(sizeof(MessageInitiation)));
    const auto &first = *reinterpret_cast<const MessageInitiation *>(buf);
    const uint32_t firstIndex = ntohl(first.senderIndex);

    // 2) 按对端身份构造并回送 Cookie 应答（与 Device::sendCookieReply 同一构造方式）
    Endpoint fromEp{};
    fromEp.address.family = IPAddress::IPv4;
    fromEp.address.ip.ipv4 = from.sin_addr.s_addr;
    fromEp.port = ntohs(from.sin_port);
    const ContentKey serverKey{skS}; // CookieChecker 持有引用，须为具名对象
    CookieChecker checker{serverKey}; // createCookieReply/getCookie 会惰性生成密钥，非 const
    const auto reply = checker.createCookieReply(first, fromEp, pkS);
    ASSERT_EQ(sendto(peerFd, &reply, sizeof(reply), 0, reinterpret_cast<const sockaddr *>(&from), fromLen),
              static_cast<ssize_t>(sizeof(reply)))
            << strerror(errno);

    // 3) 必须在限频窗口（5 秒）内收到重发的握手请求——只可能来自 handleCookie 的锁外重发
    ASSERT_TRUE(waitReadable(peerFd, 3000)) << "收到 Cookie 应答后未重发握手（socket 读线程疑似死锁）";
    n = recvfrom(peerFd, buf, sizeof(buf), 0, reinterpret_cast<sockaddr *>(&from), &fromLen);
    ASSERT_EQ(n, static_cast<ssize_t>(sizeof(MessageInitiation)));
    const auto &second = *reinterpret_cast<const MessageInitiation *>(buf);
    EXPECT_NE(ntohl(second.senderIndex), firstIndex) << "重发的握手应使用新的索引";
    EXPECT_NO_THROW(CookieChecker::verifyMac2(second, checker.getCookie(fromEp))) << "重发的握手未携带有效 mac2";

    // 4) close() 必须能返回：读线程死锁时 join 会永久挂起
    std::atomic<bool> closed{false};
    std::thread closer([&] {
        node.device->close();
        closed.store(true);
    });
    if (!waitCondition([&] { return closed.load(); }, 5000)) {
        // 放弃设备所有权并分离线程，避免析构再次卡在 close()；由进程退出回收
        const std::unique_ptr<Device> orphan{node.device.release()}; // 有意泄漏
        closer.detach();
        FAIL() << "close() 5 秒未返回（socket 读线程疑似死锁）";
    }
    closer.join();

    close(peerFd);
    tun.closeAll();
}

TEST(HandshakeGuardTest, StagedPacketQueueIsBounded) {
    PrivateKey sk;
    PublicKey pk;
    genKeyPair(sk, pk);
    const ContentKey contentKey{sk};
    PeerConfig cfg{};
    cfg.public_key = pk;
    Peer peer(0, contentKey, cfg);

    constexpr size_t kPushed = Peer::kMaxStagedPackets + 44;
    for (size_t i = 0; i < kPushed; ++i) {
        // 包内编码序号，便于核对保留的是"最近的"且顺序不变
        peer.queuePacket(std::vector<uint8_t>{static_cast<uint8_t>(i >> 8), static_cast<uint8_t>(i & 0xff)});
    }

    auto packets = peer.consumeStagedPackets();
    ASSERT_EQ(packets.size(), Peer::kMaxStagedPackets) << "缓存队列未受上限约束";
    size_t expected = kPushed - Peer::kMaxStagedPackets;
    while (!packets.empty()) {
        const auto &p = packets.front();
        ASSERT_EQ(p.size(), 2u);
        EXPECT_EQ((static_cast<size_t>(p[0]) << 8) | p[1], expected++) << "保留的不是最近的包，或顺序错乱";
        packets.pop();
    }
    EXPECT_TRUE(peer.consumeStagedPackets().empty()) << "取出后队列应已清空";
}

TEST(HandshakeGuardTest, ResponseArrivingBeforeHandshakeMarkedIsNotDropped) {
    // 发起端：构造握手请求（进入在途状态），但先不标记"已发出"——对应发包线程在 socket.write
    // 返回后被抢占、尚未执行 markHandshakeSent 的窗口
    PrivateKey skI, skR;
    PublicKey pkI, pkR;
    genKeyPair(skI, pkI);
    genKeyPair(skR, pkR);
    const ContentKey initiatorKey{skI};
    PeerConfig cfg{};
    cfg.public_key = pkR;
    Peer initiator(0, initiatorKey, cfg);
    initiator.init();
    const auto initiation = initiator.createHandshakeInitiation(0x1234);

    // 响应端按标准流程处理该请求并生成合法的握手响应
    Noise::NOISEReceive responder;
    responder.init(skR);
    responder.decodeCheckHandshakeInitiation(initiation);
    const auto response = responder.createHandshakeResponse(0x5678);

    // 发送线程 50ms 后才完成"已发出"标记
    std::thread sender([&] {
        std::this_thread::sleep_for(std::chrono::milliseconds(50));
        initiator.markHandshakeSent();
    });
    // 读线程此刻处理先到的响应：必须等到标记完成后通过校验，而不是按状态丢弃
    const auto t0 = std::chrono::steady_clock::now();
    EXPECT_NO_THROW(initiator.verifyHandshakeInitiationResponse(response))
            << "握手响应先于状态标记到达时被丢弃（握手作废，需等 5 秒限频重试）";
    sender.join();
    printf("[GUARD] 先到的握手响应等待标记后通过校验，耗时 %.1f ms\n", elapsedMs(t0));
}
