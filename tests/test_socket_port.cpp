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
 */

/**
 * UDPSocket 端口稳定策略
 *
 * 始终显式 bind 并记录：未指定端口时由系统分配并记为首次连接端口；换fd/重建都在
 * 已记录端口上恢复；指定端口被占用时退让并改记录。
 *
 * Created on 2026/11/25.
 * @author leojay`fu
 */

#include <gtest/gtest.h>

#include <arpa/inet.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <memory>

#include "tools/socket/socket_tools.h"

namespace {
    using WireGuard::UDPSocket;

    constexpr std::chrono::milliseconds kRecvTimeout{1000};

    /** 向 127.0.0.1:port 发一个字节的 IPv4 UDP 包（双栈 socket 绑 [::] 时也能收到） */
    void sendToLoopback(const uint16_t port) {
        const int fd = ::socket(AF_INET, SOCK_DGRAM, 0);
        ASSERT_GE(fd, 0);
        sockaddr_in addr{};
        addr.sin_family = AF_INET;
        addr.sin_port = htons(port);
        addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        constexpr char kPayload = 'x';
        const ssize_t sent = ::sendto(fd, &kPayload, 1, 0, reinterpret_cast<sockaddr *>(&addr), sizeof(addr));
        ::close(fd);
        ASSERT_EQ(sent, 1);
    }

    /** 非阻塞收包：超时时间内没收到返回 -1，否则返回收到的字节数 */
    ssize_t recvOne(const int fd, const std::chrono::milliseconds timeout) {
        pollfd pfd{fd, POLLIN, 0};
        if (::poll(&pfd, 1, static_cast<int>(timeout.count())) <= 0) {
            return -1;
        }
        char buf[8];
        return ::recv(fd, buf, sizeof(buf), MSG_DONTWAIT);
    }

    /**
     * 模拟"别的进程"的双栈 UDP socket：系统分配端口，但不设 SO_REUSEADDR
     *
     * @param outPort 带出占用的端口
     * @return 占位 socket 的 fd，失败返回 -1
     */
    int occupyPort(uint16_t &outPort) {
        const int fd = ::socket(AF_INET6, SOCK_DGRAM, 0);
        if (fd < 0) {
            return -1;
        }
        int v6only = 0;
        setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only));
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_addr = in6addr_any;
        socklen_t len = sizeof(addr);
        if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), len) < 0 ||
            ::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) < 0) {
            ::close(fd);
            return -1;
        }
        outPort = ntohs(addr.sin6_port);
        return fd;
    }

    /** fd 实际绑定的端口（与 socket.port() 的记录值核对） */
    uint16_t boundPortOf(const int fd) {
        sockaddr_in6 addr{};
        socklen_t len = sizeof(addr);
        EXPECT_EQ(::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len), 0);
        return ntohs(addr.sin6_port);
    }
} // namespace

TEST(SocketPortTest, PortIsZeroBeforeInit) {
    UDPSocket socket(WireGuard::DNS::IPV6);
    EXPECT_EQ(socket.port(), 0u);
}

TEST(SocketPortTest, LearnsSystemAssignedPortWhenUnspecified) {
    UDPSocket socket(WireGuard::DNS::IPV6);
    const int fd = socket.initSocketStart();
    ASSERT_GE(fd, 0);
    EXPECT_GT(socket.port(), 0u);
    EXPECT_LE(socket.port(), 65535u);
    // 记录的端口就是实际绑定的端口：显式 bind，不再等首次发包才由内核分配
    EXPECT_EQ(socket.port(), boundPortOf(fd));
}

TEST(SocketPortTest, PreferredPortIsUsedWhenFree) {
    // 先让系统分配一个空闲端口，释放后作为期望端口
    uint16_t freePort = 0;
    const int probe = occupyPort(freePort);
    ASSERT_GE(probe, 0);
    ::close(probe);

    UDPSocket socket(WireGuard::DNS::IPV6);
    const int fd = socket.initSocketStart(std::make_shared<uint32_t>(freePort));
    ASSERT_GE(fd, 0);
    EXPECT_EQ(socket.port(), freePort);
    EXPECT_EQ(boundPortOf(fd), freePort);
}

TEST(SocketPortTest, SwapKeepsPortAndDeliversToNewFd) {
    UDPSocket socket(WireGuard::DNS::IPV6);
    const int fd = socket.initSocketStart();
    ASSERT_GE(fd, 0);
    const uint32_t port = socket.port();

    const int newFd = socket.swapSocketFd();
    ASSERT_GE(newFd, 0);
    EXPECT_NE(newFd, fd);
    EXPECT_EQ(socket.fd(), newFd);
    // 换fd后端口不变：对端凭原端点仍能发包过来
    EXPECT_EQ(socket.port(), port);
    EXPECT_EQ(boundPortOf(newFd), port);
    sendToLoopback(static_cast<uint16_t>(port));
    EXPECT_EQ(recvOne(newFd, kRecvTimeout), 1);
}

TEST(SocketPortTest, ResetKeepsPortAndDeliversToNewFd) {
    UDPSocket socket(WireGuard::DNS::IPV6);
    const int fd = socket.initSocketStart();
    ASSERT_GE(fd, 0);
    const uint32_t port = socket.port();

    const int newFd = socket.resetSocketFd();
    ASSERT_GE(newFd, 0);
    // 完整重建（读线程自愈）同样在已记录端口上恢复
    EXPECT_EQ(socket.port(), port);
    EXPECT_EQ(boundPortOf(newFd), port);
    sendToLoopback(static_cast<uint16_t>(port));
    EXPECT_EQ(recvOne(newFd, kRecvTimeout), 1);
}

TEST(SocketPortTest, SwapRebindsPreferredPortAfterReset) {
    UDPSocket socket(WireGuard::DNS::IPV6);
    const int fd = socket.initSocketStart();
    ASSERT_GE(fd, 0);
    const uint32_t port = socket.port();

    ASSERT_GE(socket.resetSocketFd(), 0);
    ASSERT_GE(socket.swapSocketFd(), 0);
    EXPECT_EQ(socket.port(), port);
    EXPECT_EQ(boundPortOf(socket.fd()), port);
    sendToLoopback(static_cast<uint16_t>(port));
    EXPECT_EQ(recvOne(socket.fd(), kRecvTimeout), 1);
}

TEST(SocketPortTest, FallsBackWhenPreferredPortIsTaken) {
    // 别的 socket（未设 SO_REUSEADDR）独占该端口：退让到系统分配的端口并改记录
    uint16_t taken = 0;
    const int occupier = occupyPort(taken);
    ASSERT_GE(occupier, 0);
    UDPSocket socket(WireGuard::DNS::IPV6);
    const int fd = socket.initSocketStart(std::make_shared<uint32_t>(taken));
    ::close(occupier);
    ASSERT_GE(fd, 0);
    EXPECT_NE(socket.port(), taken);
    EXPECT_EQ(socket.port(), boundPortOf(fd));

    // 改记录后的端口在换fd时保持
    const uint32_t fallback = socket.port();
    ASSERT_GE(socket.swapSocketFd(), 0);
    EXPECT_EQ(socket.port(), fallback);
    EXPECT_EQ(boundPortOf(socket.fd()), fallback);
}

TEST(SocketPortTest, Ipv4SocketLearnsAndKeepsPort) {
    UDPSocket socket(WireGuard::DNS::IPV4);
    const int fd = socket.initSocketStart();
    ASSERT_GE(fd, 0);
    const uint32_t port = socket.port();
    EXPECT_GT(port, 0u);

    sockaddr_in addr{};
    socklen_t len = sizeof(addr);
    ASSERT_EQ(::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len), 0);
    EXPECT_EQ(ntohs(addr.sin_port), port);

    ASSERT_GE(socket.swapSocketFd(), 0);
    EXPECT_EQ(socket.port(), port);
    sendToLoopback(static_cast<uint16_t>(port));
    EXPECT_EQ(recvOne(socket.fd(), kRecvTimeout), 1);
}
