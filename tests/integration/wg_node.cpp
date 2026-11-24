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
 * wg_node —— 把一个 WireGuard 节点接到真实 TUN 网卡上运行（集成测试 / 联调用）
 *
 * 用法：
 *   wg_node keygen                                   生成一对 base64 私钥/公钥
 *   wg_node run [--verbose] <conf> <tun名> [秒数]     读标准 WireGuard conf，建 TUN 并运行
 *
 * - TUN 网卡的地址、路由、MTU 由外部（ip 命令）配置，本工具只负责把 Device 接到 TUN 上；
 *   网卡创建完成后打印 "[NODE] started"，外部据此配置地址。
 * - 运行到超时或收到 SIGTERM/SIGINT 为止，期间每 5 秒打印一行统计（数据包/字节数与握手次数，
 *   经流日志回调统计）。秒数填 0 表示一直运行到收到信号。
 * - 默认关闭核心的逐包日志输出（--verbose 打开）：日志开销会污染吞吐测量。
 * - 退出时限时等待 close()：真实 TUN 上读线程要等一个包到来才会从 read 中醒来，
 *   没有流量时 close() 可能不返回，超时后直接结束进程并以退出码 3 标明。
 */

#include "crypto/crypto.h"
#include "device.h"
#include "logs.h"
#include "tools/conf_file.h"

#include <atomic>
#include <chrono>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <map>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>

#include <fcntl.h>
#include <linux/if.h>
#include <linux/if_tun.h>
#include <sys/ioctl.h>
#include <unistd.h>

namespace {
    std::atomic<bool> g_stop{false};

    void onSignal(int) { g_stop.store(true); }

    int usage() {
        fprintf(stderr, "用法：\n"
                        "  wg_node keygen                                   生成一对 base64 私钥/公钥\n"
                        "  wg_node run [--verbose] <conf> <tun名> [秒数]     读标准 WireGuard conf，建 TUN 并运行\n");
        return 2;
    }

    bool readFile(const std::string &path, std::string &out) {
        std::ifstream in(path, std::ios::binary);
        if (!in) {
            return false;
        }
        std::ostringstream ss;
        ss << in.rdbuf();
        out = ss.str();
        return true;
    }

    /** 创建 TUN 网卡（IFF_TUN | IFF_NO_PI：读写裸 IP 包），地址/路由/MTU 由外部配置 */
    int openTun(const char *name) {
        const int fd = open("/dev/net/tun", O_RDWR);
        if (fd < 0) {
            perror("open /dev/net/tun");
            return -1;
        }
        ifreq ifr{};
        memset(&ifr, 0, sizeof(ifr));
        ifr.ifr_flags = IFF_TUN | IFF_NO_PI;
        strncpy(ifr.ifr_name, name, IFNAMSIZ - 1);
        if (ioctl(fd, TUNSETIFF, &ifr) < 0) {
            perror("TUNSETIFF");
            close(fd);
            return -1;
        }
        return fd;
    }

    /** 按 Peer 统计经流日志回调看到的数据包与握手 */
    class Stats {
        struct PeerStats {
            std::atomic<uint64_t> dataSend{0}, dataRecv{0};
            std::atomic<uint64_t> bytesSend{0}, bytesRecv{0};
            std::atomic<uint64_t> initSent{0}, respRecv{0}, initRecv{0}, respSent{0};
        };

        std::mutex mutex_;
        std::map<std::string, PeerStats> peers_;

    public:
        void onMessage(const WireGuard::StreamLog::Message &m) {
            const std::lock_guard<std::mutex> lock(mutex_);
            const std::string label = WireGuard::crypto::bin32Array2Base64(m.publicKey).substr(0, 8);
            PeerStats &s = peers_[label]; // PeerStats 含 atomic 不可拷贝，用 map 下标就地构造
            using namespace WireGuard;
            switch (m.messageType) {
                case MessageType::DATA:
                    if (m.direction == StreamLog::SEND) {
                        s.dataSend.fetch_add(1);
                        s.bytesSend.fetch_add(m.sc.length);
                    } else {
                        s.dataRecv.fetch_add(1);
                        s.bytesRecv.fetch_add(m.sc.length);
                    }
                    break;
                case MessageType::HANDSHAKE_INITIATION:
                    if (m.direction == StreamLog::SEND) {
                        s.initSent.fetch_add(1);
                    } else {
                        s.initRecv.fetch_add(1);
                    }
                    break;
                case MessageType::HANDSHAKE_RESPONSE:
                    if (m.direction == StreamLog::SEND) {
                        s.respSent.fetch_add(1);
                    } else {
                        s.respRecv.fetch_add(1);
                    }
                    break;
                default:
                    break;
            }
        }

        void dump(const double elapsedSec) {
            const std::lock_guard<std::mutex> lock(mutex_);
            printf("[NODE] stats t=%.0fs peers=%zu", elapsedSec, peers_.size());
            for (const auto &it: peers_) {
                const PeerStats &s = it.second;
                printf(" | %s data tx=%lu rx=%lu bytes tx=%lu rx=%lu hs(initSent=%lu respRecv=%lu "
                       "initRecv=%lu respSent=%lu)",
                       it.first.c_str(), s.dataSend.load(), s.dataRecv.load(), s.bytesSend.load(), s.bytesRecv.load(),
                       s.initSent.load(), s.respRecv.load(), s.initRecv.load(), s.respSent.load());
            }
            printf("\n");
            fflush(stdout);
        }
    };

    int cmdKeygen() {
        WireGuard::PrivateKey sk{};
        WireGuard::PublicKey pk{};
        WireGuard::crypto::generatePrivateKey(sk);
        pk = WireGuard::crypto::generatePublicKey(sk);
        printf("PrivateKey = %s\n", WireGuard::crypto::bin32Array2Base64(sk).c_str());
        printf("PublicKey = %s\n", WireGuard::crypto::bin32Array2Base64(pk).c_str());
        return 0;
    }

    int runNode(const std::string &confText, const std::string &confPath, const char *tunName, int seconds,
                bool verbose);

    int cmdRun(const int argc, char **argv) {
        bool verbose = false;
        int i = 0;
        if (i < argc && strcmp(argv[i], "--verbose") == 0) {
            verbose = true;
            ++i;
        }
        if (argc - i < 2) {
            return usage();
        }
        const std::string confPath = argv[i];
        const char *tunName = argv[i + 1];
        const int seconds = argc - i >= 3 ? atoi(argv[i + 2]) : 0;

        std::string confText;
        if (!readFile(confPath, confText)) {
            fprintf(stderr, "读不到配置文件: %s\n", confPath.c_str());
            return 1;
        }
        // 配置错误（缺 Address/PrivateKey、密钥格式不对等）按错误退出，不让异常逃出 main
        try {
            return runNode(confText, confPath, tunName, seconds, verbose);
        } catch (const std::exception &e) {
            fprintf(stderr, "配置无法使用：%s\n", e.what());
            return 1;
        }
    }

    int runNode(const std::string &confText, const std::string &confPath, const char *tunName, const int seconds,
                const bool verbose) {
        const auto conf = WireGuard::Tools::readConfFileToEntity(confText);
        const auto drc = WireGuard::Tools::wgConfToDeviceRegisterConfig(conf);
        if (drc.peers.empty()) {
            fprintf(stderr, "配置里没有 Peer\n");
            return 1;
        }
        if (!verbose) {
            WireGuard::Logs::setLogHandler([](WireGuard::Logs::LogLevel, const char *, int, const std::string &) {});
        }

        const int tunFd = openTun(tunName);
        if (tunFd < 0) {
            return 1;
        }
        WireGuard::Device device(drc);
        Stats stats;
        device.setStreamLog([&stats](const WireGuard::StreamLog::Message &m) { stats.onMessage(m); });
        const auto sockFd = device.initSocketStart([](int &) {});
        device.start(static_cast<uint32_t>(tunFd));
        printf("[NODE] started conf=%s tun=%s socket=%u peers=%zu\n", confPath.c_str(), tunName, sockFd,
               drc.peers.size());
        fflush(stdout);

        signal(SIGTERM, onSignal);
        signal(SIGINT, onSignal);
        const auto t0 = std::chrono::steady_clock::now();
        auto nextStats = t0 + std::chrono::seconds(5);
        while (!g_stop.load() &&
               (seconds <= 0 ||
                std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now() - t0).count() <
                        seconds)) {
            std::this_thread::sleep_for(std::chrono::milliseconds(100));
            if (std::chrono::steady_clock::now() >= nextStats) {
                stats.dump(std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
                nextStats += std::chrono::seconds(5);
            }
        }

        // 收尾：限时等待 close()；没有流量时读线程不会从 read 醒来，close() 可能不返回
        std::atomic<bool> closed{false};
        const auto tc = std::chrono::steady_clock::now();
        const std::thread closer([&] {
            device.close();
            closed.store(true);
        });
        while (!closed.load() &&
               std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - tc).count() <
                       3000) {
            std::this_thread::sleep_for(std::chrono::milliseconds(20));
        }
        const double closeMs = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - tc).count();
        printf("[NODE] exit close_returned=%s close_ms=%.0f\n", closed.load() ? "yes" : "no", closeMs);
        fflush(stdout);
        // 不走析构：close() 未返回时析构会再次卡在 join
        std::_Exit(closed.load() ? 0 : 3);
    }
} // namespace

int main(const int argc, char **argv) {
    if (argc < 2) {
        return usage();
    }
    if (strcmp(argv[1], "keygen") == 0) {
        return cmdKeygen();
    }
    if (strcmp(argv[1], "run") == 0) {
        return cmdRun(argc - 2, argv + 2);
    }
    return usage();
}
