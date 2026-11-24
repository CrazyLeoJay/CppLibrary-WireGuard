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
 * 组网中继性能基线（同进程三设备，拓扑与模拟网卡见 mesh_test_util.h）
 *
 * - ClientToClientOneWayLatency：A→Server→B 单向中继延迟，每方向逐包计时 1000 次，
 *   任一包丢失或内容不符即失败。
 * - ClientToClientSustainedBidirectionalFlow：两个方向同时持续发送 2000 个 1200 字节的包，
 *   默认每方向 2000 包/秒（合计约 38 Mbps），统计丢包与内容/顺序错乱。
 *   发送速率必须落在中继的处理能力之内：中继节点的 UDP 接收缓冲区是内核默认值（约 208KB），
 *   超出处理能力的突发会被内核直接丢弃（/proc/net/snmp 的 Udp RcvbufErrors）。
 *   标定容量用 WG_MESH_RATE_PPS（每方向速率，0 = 不限速）与 WG_MESH_PACKETS（每方向包数）。
 * - RekeySoakAcrossRekey：长跑跨越 120 秒重握手点（REKEY_AFTER_TIME），每 20ms 一来一回，
 *   统计丢包与延迟尖峰出现的时间点。默认跳过，设 WG_MESH_SOAK=1 启用，
 *   WG_MESH_SOAK_SECONDS 可调时长（默认 130 秒）。
 *
 * 测量期间把日志处理器换成空实现：逐包日志的输出不属于被测的核心转发路径。
 * 日志调用的格式化开销仍在，所以这里测得的是核心转发延迟的上界。
 */

#include "logs.h"
#include "mesh_test_util.h"

#include <algorithm>
#include <atomic>
#include <cstdlib>
#include <thread>
#include <vector>

using namespace wg_mesh_test;

namespace {
    // 达标线（与测试计划一致）
    constexpr double kP99LimitMs = 20.0;
    constexpr double kMaxLimitMs = 500.0;

    struct LatencyStats {
        size_t count = 0;
        double minMs = 0;
        double medianMs = 0;
        double p99Ms = 0;
        double maxMs = 0;
    };

    LatencyStats summarize(std::vector<double> samples) {
        LatencyStats s;
        s.count = samples.size();
        if (samples.empty()) {
            return s;
        }
        std::sort(samples.begin(), samples.end());
        s.minMs = samples.front();
        s.medianMs = samples[samples.size() / 2];
        // p99：取排序后 99% 位置的样本（下标转为有符号类型供下标访问）
        const auto p99Index = static_cast<std::ptrdiff_t>(
                std::min(samples.size() - 1, static_cast<size_t>(static_cast<double>(samples.size()) * 0.99)));
        s.p99Ms = samples[p99Index];
        s.maxMs = samples.back();
        return s;
    }

    void printStats(const char *label, const LatencyStats &s) {
        printf("[STAT] %s：n=%zu min=%.3f median=%.3f p99=%.3f max=%.3f ms\n", label, s.count, s.minMs, s.medianMs,
               s.p99Ms, s.maxMs);
    }

    double msBetween(const std::chrono::steady_clock::time_point &from,
                     const std::chrono::steady_clock::time_point &to) {
        return std::chrono::duration<double, std::milli>(to - from).count();
    }

    /** 三设备组网（Suite 级一次建网） */
    class MeshPerfTest : public testing::Test {
    protected:
        static MeshEnv *env;
        static std::chrono::steady_clock::time_point meshT0; // 组网完成时刻（长跑的时间轴原点）

        static void SetUpTestSuite() {
            // 逐包日志的输出不属于被测路径：换成空处理器
            Logs::setLogHandler([](Logs::LogLevel, const char *, int, const std::string &) {});
            env = new MeshEnv();
            const bool ready = env->start();
            meshT0 = std::chrono::steady_clock::now();
            ASSERT_TRUE(ready) << env->error;
        }

        static void TearDownTestSuite() {
            if (env != nullptr) {
                env->stop();
                delete env;
                env = nullptr;
            }
        }
    };

    MeshEnv *MeshPerfTest::env = nullptr;
    std::chrono::steady_clock::time_point MeshPerfTest::meshT0;
} // namespace

TEST_F(MeshPerfTest, ClientToClientOneWayLatency) {
    ASSERT_TRUE(env->ready) << env->error;
    drainTun(env->clientA.testFd);
    drainTun(env->clientB.testFd);

    constexpr int kCount = 1000;
    std::vector<double> aToB, bToA;
    aToB.reserve(kCount);
    bToA.reserve(kCount);
    for (int seq = 1; seq <= kCount; ++seq) {
        const auto request = buildIcmpEcho(kClientATunIp, kClientBTunIp, 0x08, 0x4C41, static_cast<uint16_t>(seq), 32);
        auto t0 = std::chrono::steady_clock::now();
        injectPacket(env->clientA.testFd, request);
        std::vector<uint8_t> got;
        ASSERT_TRUE(recvPacket(env->clientB.testFd, got, 2000)) << "A→B 第 " << seq << " 个包丢失";
        const auto t1 = std::chrono::steady_clock::now();
        ASSERT_EQ(got, request) << "A→B 第 " << seq << " 个包内容不一致";
        aToB.push_back(msBetween(t0, t1));

        const auto reply = buildIcmpEcho(kClientBTunIp, kClientATunIp, 0x00, 0x4C41, static_cast<uint16_t>(seq), 32);
        t0 = std::chrono::steady_clock::now();
        injectPacket(env->clientB.testFd, reply);
        ASSERT_TRUE(recvPacket(env->clientA.testFd, got, 2000)) << "B→A 第 " << seq << " 个包丢失";
        const auto t2 = std::chrono::steady_clock::now();
        ASSERT_EQ(got, reply) << "B→A 第 " << seq << " 个包内容不一致";
        bToA.push_back(msBetween(t0, t2));
    }

    const auto ab = summarize(aToB);
    const auto ba = summarize(bToA);
    printStats("A→Server→B 单向中继延迟", ab);
    printStats("B→Server→A 单向中继延迟", ba);
    EXPECT_LT(ab.p99Ms, kP99LimitMs) << "A→B p99 超标";
    EXPECT_LT(ba.p99Ms, kP99LimitMs) << "B→A p99 超标";
    EXPECT_LT(ab.maxMs, kMaxLimitMs) << "A→B 出现停顿";
    EXPECT_LT(ba.maxMs, kMaxLimitMs) << "B→A 出现停顿";
}

TEST_F(MeshPerfTest, ClientToClientSustainedBidirectionalFlow) {
    ASSERT_TRUE(env->ready) << env->error;
    drainTun(env->clientA.testFd);
    drainTun(env->clientB.testFd);

    constexpr size_t kPackets = 2000; // 每方向
    constexpr size_t kPacketLen = 1200; // IPv4 包长
    constexpr size_t kPayloadLen = kPacketLen - kIcmpOffset - 8;
    const auto makePacket = [](const bool aToB, const uint32_t seq) {
        std::string payload(kPayloadLen, '\0');
        payload[0] = 'W';
        payload[1] = 'G';
        payload[2] = 'M';
        payload[3] = 'S';
        for (size_t i = 0; i < 4; ++i) {
            payload[4 + i] = static_cast<char>((seq >> (24 - 8 * i)) & 0xff); // 网络字节序序号
        }
        for (size_t i = 8; i < payload.size(); ++i) {
            payload[i] = static_cast<char>((static_cast<size_t>(seq) * 31 + i) & 0xff); // 序号相关的填充
        }
        return aToB ? buildUdpPacket(kClientATunIp, kClientBTunIp, 40000, 50000, payload)
                    : buildUdpPacket(kClientBTunIp, kClientATunIp, 50001, 40001, payload);
    };

    // 默认每方向 2000 包/秒（实测中继在每方向 8000 包/秒以内零丢包，留 4 倍余量）。
    // 速率扫描（标定中继容量用）：WG_MESH_RATE_PPS 为每个方向的发包速率（0 = 不限速连发），
    // WG_MESH_PACKETS 为每个方向的包数
    constexpr double kDefaultRatePps = 2000.0;
    const char *rateEnv = getenv("WG_MESH_RATE_PPS");
    const char *countEnv = getenv("WG_MESH_PACKETS");
    const double ratePps = rateEnv != nullptr ? strtod(rateEnv, nullptr) : kDefaultRatePps;
    const size_t packets =
            countEnv != nullptr && *countEnv != '\0' ? static_cast<size_t>(strtol(countEnv, nullptr, 10)) : kPackets;

    std::atomic<size_t> receivedAB{0}, receivedBA{0}, mismatchAB{0}, mismatchBA{0};
    std::atomic<size_t> writeFailAB{0}, writeFailBA{0};

    // 接收端：第 i 个收到的包必须与第 i 个发出的包一致（丢包/乱串/内容损坏都记为不一致）
    const auto receiver = [&](const int fd, const bool aToB) {
        auto &received = aToB ? receivedAB : receivedBA;
        auto &mismatch = aToB ? mismatchAB : mismatchBA;
        uint32_t expectedSeq = 0;
        std::vector<uint8_t> got;
        while (expectedSeq < packets) {
            if (!recvPacket(fd, got, 10000)) {
                break; // 10 秒无包：对端已停止发送（存在丢包时才会走到这里）
            }
            if (got == makePacket(aToB, expectedSeq)) {
                received.fetch_add(1);
            } else {
                mismatch.fetch_add(1);
            }
            ++expectedSeq;
        }
    };
    const auto sender = [&](const int fd, const bool aToB) {
        auto &writeFail = aToB ? writeFailAB : writeFailBA;
        const auto interval = std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                std::chrono::duration<double>(ratePps > 0 ? 1.0 / ratePps : 0.0));
        const auto t0 = std::chrono::steady_clock::now();
        for (uint32_t seq = 0; seq < packets; ++seq) {
            if (!writePacket(fd, makePacket(aToB, seq))) {
                writeFail.fetch_add(1);
            }
            if (ratePps > 0) {
                std::this_thread::sleep_until(t0 + interval * (seq + 1));
            }
        }
    };

    const auto t0 = std::chrono::steady_clock::now();
    std::thread recvB([&] { receiver(env->clientB.testFd, true); });
    std::thread recvA([&] { receiver(env->clientA.testFd, false); });
    std::thread sendA([&] { sender(env->clientA.testFd, true); });
    std::thread sendB([&] { sender(env->clientB.testFd, false); });
    sendA.join();
    sendB.join();
    recvB.join();
    recvA.join();
    const auto seconds = msBetween(t0, std::chrono::steady_clock::now()) / 1000.0;

    const auto total = receivedAB.load() + receivedBA.load();
    const auto pps = seconds > 0 ? static_cast<double>(total) / seconds : 0.0;
    printf("[STAT] 双向并发：%zu 字节/包，每方向发出 %zu（%s），A→B 收到 %zu（错乱 %zu），B→A 收到 %zu（错乱 %zu），"
           "耗时 %.3f s，合计 %.0f 包/秒（%.1f Mbps）\n",
           kPacketLen, packets,
           ratePps > 0 ? (std::to_string(static_cast<long>(ratePps)) + " 包/秒/方向").c_str() : "不限速",
           receivedAB.load(), mismatchAB.load(), receivedBA.load(), mismatchBA.load(), seconds, pps,
           pps * kPacketLen * 8 / 1e6);

    EXPECT_EQ(writeFailAB.load(), 0u) << "A→B 注入失败";
    EXPECT_EQ(writeFailBA.load(), 0u) << "B→A 注入失败";
    EXPECT_EQ(receivedAB.load(), packets) << "A→B 丢包 " << (packets - receivedAB.load()) << " 个";
    EXPECT_EQ(receivedBA.load(), packets) << "B→A 丢包 " << (packets - receivedBA.load()) << " 个";
    EXPECT_EQ(mismatchAB.load(), 0u) << "A→B 存在内容/顺序错乱";
    EXPECT_EQ(mismatchBA.load(), 0u) << "B→A 存在内容/顺序错乱";
}

TEST_F(MeshPerfTest, RekeySoakAcrossRekey) {
    constexpr int kDefaultSoakSeconds = 130; // 覆盖 120 秒的 REKEY_AFTER_TIME
    if (getenv("WG_MESH_SOAK") == nullptr) {
        printf("[SKIP] 跨重握手长跑：设 WG_MESH_SOAK=1 启用（默认 %d 秒，WG_MESH_SOAK_SECONDS 可调）\n",
               kDefaultSoakSeconds);
        return;
    }
    ASSERT_TRUE(env->ready) << env->error;
    drainTun(env->clientA.testFd);
    drainTun(env->clientB.testFd);

    const char *secondsEnv = getenv("WG_MESH_SOAK_SECONDS");
    const int seconds = secondsEnv != nullptr && *secondsEnv != '\0' ? static_cast<int>(strtol(secondsEnv, nullptr, 10))
                                                                     : kDefaultSoakSeconds;
    constexpr auto kInterval = std::chrono::milliseconds(20);

    struct Sample {
        double atMs; // 相对组网完成的时刻
        double aToBMs;
        double bToAMs;
    };
    std::vector<Sample> samples;
    size_t lost = 0, corrupted = 0;
    uint16_t seq = 0;

    const auto start = std::chrono::steady_clock::now();
    auto next = start;
    while (msBetween(start, std::chrono::steady_clock::now()) < seconds * 1000.0) {
        ++seq;
        Sample sample{};
        sample.atMs = msBetween(meshT0, std::chrono::steady_clock::now());

        // A → Server → B
        const auto request = buildIcmpEcho(kClientATunIp, kClientBTunIp, 0x08, 0x5041, seq, 32);
        auto t0 = std::chrono::steady_clock::now();
        injectPacket(env->clientA.testFd, request);
        std::vector<uint8_t> got;
        if (!recvPacket(env->clientB.testFd, got, 2000)) {
            ++lost;
        } else {
            if (got != request) {
                ++corrupted;
            }
            sample.aToBMs = msBetween(t0, std::chrono::steady_clock::now());
        }

        // B → Server → A
        const auto reply = buildIcmpEcho(kClientBTunIp, kClientATunIp, 0x00, 0x5041, seq, 32);
        t0 = std::chrono::steady_clock::now();
        injectPacket(env->clientB.testFd, reply);
        if (!recvPacket(env->clientA.testFd, got, 2000)) {
            ++lost;
        } else {
            if (got != reply) {
                ++corrupted;
            }
            sample.bToAMs = msBetween(t0, std::chrono::steady_clock::now());
        }
        samples.push_back(sample);

        next += kInterval;
        std::this_thread::sleep_until(next);
    }

    std::vector<double> aToB, bToA;
    for (const auto &s: samples) {
        aToB.push_back(s.aToBMs);
        bToA.push_back(s.bToAMs);
    }
    const auto ab = summarize(aToB);
    const auto ba = summarize(bToA);
    printf("[STAT] 跨重握手长跑：%d 秒，一来一回 %zu 次，丢包 %zu，内容不符 %zu\n", seconds, samples.size(), lost,
           corrupted);
    printStats("长跑 A→Server→B", ab);
    printStats("长跑 B→Server→A", ba);

    // 延迟最大的 5 个样本及其时间点（重握手尖峰应落在 120 秒附近）
    std::vector<size_t> order(samples.size());
    for (size_t i = 0; i < order.size(); ++i) {
        order[i] = i;
    }
    const auto top = std::min<size_t>(5, order.size());
    std::partial_sort(order.begin(), order.begin() + static_cast<std::ptrdiff_t>(top), order.end(),
                      [&](const size_t x, const size_t y) {
                          return std::max({samples[x].aToBMs, samples[x].bToAMs}) >
                                 std::max({samples[y].aToBMs, samples[y].bToAMs});
                      });
    for (size_t i = 0; i < top; ++i) {
        const auto &s = samples[order[i]];
        printf("[STAT]   尖峰 #%zu：t=%.1f s  A→B %.3f ms  B→A %.3f ms\n", i + 1, s.atMs / 1000.0, s.aToBMs, s.bToAMs);
    }

    // 每 10 秒一个桶的最大延迟，直观呈现尖峰位置
    std::vector<double> bucketMax;
    for (const auto &s: samples) {
        const auto bucket = static_cast<size_t>(s.atMs / 10000.0);
        if (bucket >= bucketMax.size()) {
            bucketMax.resize(bucket + 1, 0.0);
        }
        bucketMax[bucket] = std::max({bucketMax[bucket], s.aToBMs, s.bToAMs});
    }
    std::string buckets;
    for (size_t i = 0; i < bucketMax.size(); ++i) {
        buckets += std::to_string(i * 10) + "s:" + std::to_string(bucketMax[i]).substr(0, 5) + "  ";
    }
    printf("[STAT]   每 10 秒最大延迟：%s\n", buckets.c_str());

    EXPECT_EQ(lost, 0u) << "长跑期间出现丢包";
    EXPECT_EQ(corrupted, 0u) << "长跑期间出现内容不符";
    EXPECT_LT(ab.maxMs, kMaxLimitMs) << "A→B 出现停顿";
    EXPECT_LT(ba.maxMs, kMaxLimitMs) << "B→A 出现停顿";
}
