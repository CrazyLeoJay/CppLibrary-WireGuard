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
 * 组网中继单元测试（协议层，离线可跑）
 *
 * 拓扑（Hub-and-Spoke，同进程 3 个 Device 互为对端）、模拟网卡与组网环境见
 * mesh_test_util.h：
 *
 *   ClientA(10.0.0.2) ──┐                       ┌── ClientB(10.0.0.3)
 *                       └──> Server(10.0.0.1) <──┘
 *
 * 验证链路：
 * 1) 双客户端握手建链（客户端收 HANDSHAKE_RESPONSE，服务端发 2 次 RESPONSE）；
 * 2) ClientA → Server 中继 → ClientB 的 ICMP ping 与回程（字节级一致）；
 * 3) ClientA ping Server 本机地址（服务端数据面 + 本机投递模拟）；
 * 4) ClientA/B 之间的 UDP "请求-访问数据"双向载荷交换。
 */

#include "mesh_test_util.h"

using namespace wg_mesh_test;

/** Suite 级共享：一次建网，多用例复用（每个测试进程内 SetUpTestSuite 执行一次） */
class MeshRelayTest : public testing::Test {
protected:
    static MeshEnv *env;

    static void SetUpTestSuite() {
        env = new MeshEnv();
        env->start();
        printf("[MESH] 组网就绪=%s serverPort=%u server: init=%d resp=%d "
               "clientA.resp=%d clientB.resp=%d\n",
               env->ready ? "true" : "false", env->serverPort, env->server.initRecv.load(), env->server.respSend.load(),
               env->clientA.respRecv.load(), env->clientB.respRecv.load());
    }

    static void TearDownTestSuite() {
        if (env != nullptr) {
            printf("[MESH] 拆网：kernel forwarded=%lu localReplied=%lu dropped=%lu\n", env->kernel.forwarded.load(),
                   env->kernel.localReplied.load(), env->kernel.dropped.load());
            env->stop();
            delete env;
            env = nullptr;
        }
    }
};

MeshEnv *MeshRelayTest::env = nullptr;

/** 用例1：Hub-and-Spoke 建链——双客户端握手，服务端纯被动漫游学习对端地址 */
TEST_F(MeshRelayTest, HandshakeHubAndTwoSpokes) {
    ASSERT_TRUE(env->ready) << env->error;
    EXPECT_GE(env->clientA.respRecv.load(), 1) << "ClientA 未收到握手响应";
    EXPECT_GE(env->clientB.respRecv.load(), 1) << "ClientB 未收到握手响应";
    EXPECT_GE(env->server.initRecv.load(), 2) << "服务端未收到 2 个客户端的握手请求";
    EXPECT_GE(env->server.respSend.load(), 2) << "服务端未发出 2 个握手响应";
}

/** 用例2：ClientA 经 Server 中继 ping ClientB，回程 reply 原路返回（字节级一致） */
TEST_F(MeshRelayTest, ClientToClientIcmpPingRelay) {
    ASSERT_TRUE(env->ready) << env->error;
    drainTun(env->clientA.testFd);
    drainTun(env->clientB.testFd);

    // A → B 的 ICMP echo request（应经服务端中继到达 B）
    const auto request = buildIcmpEcho(kClientATunIp, kClientBTunIp, 0x08, 0xA1B2, 1, 24);
    printf("[PING] A→B echo request %zu 字节注入\n", request.size());
    injectPacket(env->clientA.testFd, request);

    std::vector<uint8_t> gotAtB;
    ASSERT_TRUE(recvPacket(env->clientB.testFd, gotAtB, 10000)) << "ClientB 10s 内未收到中继的 ping";
    EXPECT_EQ(gotAtB, request) << "B 收到的包与 A 注入的不一致（中继丢改包？）";
    EXPECT_TRUE(dstIs(gotAtB, kClientBTunIp));

    // B → A 的 ICMP echo reply（应经服务端中继原路返回 A）
    const auto reply = buildIcmpEcho(kClientBTunIp, kClientATunIp, 0x00, 0xA1B2, 1, 24);
    printf("[PING] B→A echo reply %zu 字节注入\n", reply.size());
    injectPacket(env->clientB.testFd, reply);

    std::vector<uint8_t> gotAtA;
    ASSERT_TRUE(recvPacket(env->clientA.testFd, gotAtA, 10000)) << "ClientA 10s 内未收到回程 reply";
    EXPECT_EQ(gotAtA, reply) << "A 收到的 reply 与 B 注入的不一致（回程丢改包？）";
    printf("[PING] A↔B 经服务端中继双向 ping 通过\n");
}

/** 用例3：ClientA ping Server 本机隧道地址——服务端数据面 + 内核本机投递模拟 */
TEST_F(MeshRelayTest, ClientToServerIcmpPing) {
    ASSERT_TRUE(env->ready) << env->error;
    drainTun(env->clientA.testFd);

    const auto request = buildIcmpEcho(kClientATunIp, kServerTunIp, 0x08, 0x5E5E, 7, 16);
    injectPacket(env->clientA.testFd, request);

    const auto expected = kernelIcmpReply(request);
    std::vector<uint8_t> got;
    ASSERT_TRUE(recvPacket(env->clientA.testFd, got, 10000)) << "Server 本机未响应 ping";
    EXPECT_EQ(got, expected) << "Server 的 ICMP reply 内容不符";
    EXPECT_GE(env->kernel.localReplied.load(), 1u);
    printf("[PING] A→Server 本机投递 ping 通过（kernel localReplied=%lu）\n", env->kernel.localReplied.load());
}

/** 用例4：ClientA/B 之间的 UDP"请求-访问数据"——请求与数据载荷双向交换 */
TEST_F(MeshRelayTest, ClientToClientUdpDataExchange) {
    ASSERT_TRUE(env->ready) << env->error;
    drainTun(env->clientA.testFd);
    drainTun(env->clientB.testFd);

    // A → B：UDP 请求（模拟客户端向对端服务发起数据访问）
    const auto request = buildUdpPacket(kClientATunIp, kClientBTunIp, 40000, 50000, "REQ-DATA-FROM-CLIENT-A");
    printf("[DATA] A→B UDP 请求 %zu 字节（sport=40000 dport=50000）\n", request.size());
    injectPacket(env->clientA.testFd, request);

    std::vector<uint8_t> gotAtB;
    ASSERT_TRUE(recvPacket(env->clientB.testFd, gotAtB, 10000)) << "ClientB 未收到 UDP 请求";
    EXPECT_EQ(gotAtB, request) << "B 收到的 UDP 请求与原始不一致";
    EXPECT_EQ(payloadTail(gotAtB), "CLIENT-A") << "请求载荷不完整";

    // B → A：UDP 响应（对端返回数据）
    const auto response = buildUdpPacket(kClientBTunIp, kClientATunIp, 50000, 40000, "RESP-DATA-FROM-CLIENT-B");
    printf("[DATA] B→A UDP 响应 %zu 字节（sport=50000 dport=40000）\n", response.size());
    injectPacket(env->clientB.testFd, response);

    std::vector<uint8_t> gotAtA;
    ASSERT_TRUE(recvPacket(env->clientA.testFd, gotAtA, 10000)) << "ClientA 未收到 UDP 响应";
    EXPECT_EQ(gotAtA, response) << "A 收到的 UDP 响应与原始不一致";
    EXPECT_EQ(payloadTail(gotAtA), "CLIENT-B") << "响应载荷不完整";
    printf("[DATA] A↔B 经服务端中继的请求-数据交换双向通过\n");
}
