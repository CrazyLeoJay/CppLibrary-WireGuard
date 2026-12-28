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
//
// Created on 2026/3/29.
// @author leojay`fu
//
// Node APIs are not fully supported. To solve the compilation error of the interface cannot be found,
// please include "napi/native_api.h".

#include "device.h"

#include <algorithm>
#include <arpa/inet.h>

#include "WGException.h"
#include "pipwait.h"
#include "tools.h"
#include "tools/icmp_echo.h"
#include "tools/peer_stale.h"
#include <cerrno>
#include <cstddef>
#include <poll.h>
#include <utility>
#include <unistd.h>
#include <sys/socket.h>

#include "cookie.h"

namespace WireGuard {
    ContentKey::ContentKey(const PrivateKey &private_key) {
        local_private_key = private_key;
        crypto::generatePublicKey(local_public_key, private_key);
    }

    Device::Device(const DeviceRegisterConfig &config)
        : content_key_(config.client.private_key), config(config.client) {
        initPeers(config.peers);
    }

    Device::~Device() {
        LOG_INFO("析构 Device 关闭");
        close();
    }

    uint32_t Device::initSocketStart(const std::function<void(int &)> &onSocketFDChange) {
        LOG_INFO("初始化 socket");
        int fd = socket.initSocketStart(config.listener_port, config.bind_address);
        if (fd != -1) {
            // 实际绑定端口：未指定时由系统分配并记为首次连接端口；指定端口被占用时会退让到别的端口。
            // 之后换fd/重建都在这个端口上恢复
            LOG_INFO("监听端口：%{public}u", socket.port());
        }
        LOG_INFO("socket init config: %{public}d", fd);
        onSocketFDChange(fd);
        this->onSocketFDChange = onSocketFDChange;
        LOG_INFO("初始化 socket 完成");
        return fd;
    }

    void Device::start(const uint32_t &tunFd) {
        LOG_INFO("device start");
        this->tunFd = tunFd;
        isRunning.store(true, std::memory_order_release);
        isLoopTunRunning.store(true, std::memory_order_release);
        // 先置位防启动竞态：心跳守护（ensureSocketReadLoop）在读线程函数进入前
        // 探测到false会误判"读线程死亡"而join掉健康线程
        isSocketRunning.store(true, std::memory_order_release);
        // 启动心跳线程
        _loopSocketHeartbeatTask = std::thread(&Device::loopSocketHeartbeatTask, this);
        // 轮询读取远端 Socket 数据包
        _loopSocketTask = std::thread(&Device::loopReceiveForSocket, this);
        // 轮询读取本地 VPN 虚拟网卡数据包
        _loopTunFdTask = std::thread(&Device::loopReceiveForTun, this);
        // 域名端点重解析线程：DNS 是阻塞调用，独立于以上三个线程
        _loopDomainResolveTask = std::thread(&Device::loopDomainResolveTask, this);
        // 线程创建异常不在此捕获：向上抛出，由NAPI胶水层捕获转ArkTS走正常异常流程
        LOG_INFO("device start end");
    }

    void Device::setStreamLog(const StreamLog::StreamLogPrint &listener) {
        if (!listener) {
            LOG_WARN("setStreamLog: listener 为空可调用对象，保持默认");
            return;
        }
        streamLog = listener;
    }

    void Device::close() {
        LOG_INFO("device close 通知停止所有任务");
        isRunning.store(false, std::memory_order_release);
        isSocketRunning.store(false, std::memory_order_release);
        // 置位 tun 循环退出标记：close 原本不置位它，tun 读线程只能依赖
        // read 唤醒（真实 tun 由宿主拆网卡兜底，socketpair 等 fake fd 会永久阻塞）
        isLoopTunRunning.store(false, std::memory_order_release);
        pipWaitForHeartbeatTask.notify(); // 通知心跳任务停止阻塞
        socket.close(); // 关闭 socket

        // 丢弃待处理的域名重解析请求并唤醒解析线程（在途的 DNS 查询返回后才会退出）
        {
            std::lock_guard<std::mutex> lockDomain(_domainResolveMutex);
            _domainResolveQueue.clear();
        }
        _domainResolveCv.notify_all();

        // 等待网卡读取线程结束
        if (_loopTunFdTask.joinable()) {
            _loopTunFdTask.join();
        }
        LOG_INFO("Tun read task stoped");

        // 等待Socket读取线程结束
        // 加锁防止与心跳线程的读线程守护（ensureSocketReadLoop）并发 join/重建
        {
            std::lock_guard<std::mutex> lockReadLoop(_readLoopMutex);
            if (_loopSocketTask.joinable()) {
                _loopSocketTask.join();
            }
        }
        LOG_INFO("socket read task stoped");

        // 等待轮询任务结束
        if (_loopSocketHeartbeatTask.joinable()) {
            _loopSocketHeartbeatTask.join();
        }
        LOG_INFO("hearthbeat read task stoped");
        // 等待域名重解析线程结束
        if (_loopDomainResolveTask.joinable()) {
            _loopDomainResolveTask.join();
        }
        LOG_INFO("domain resolve task stoped");
        // 清理网卡配置
        this->tunFd.store(0, std::memory_order_release);
        LOG_INFO("配置和运行标记清除");
        std::lock_guard<std::mutex> lockIndex(_indexMutex);
        _keypairIndexPeers.clear();
        _receiverIndexPeers.clear();
        LOG_INFO("device 索引清除");
        // 清理所有 Peer
        std::lock_guard<std::mutex> guard(_peerMutex);
        _peers.clear();
        LOG_INFO("device 清除Peers");
        LOG_INFO("关闭设备通信并清除数据");
        // 异常不在此捕获：向上抛出，由NAPI胶水层捕获转ArkTS走正常异常流程
    }

    int Device::swapSocket() {
        const int fd = socket.swapSocketFd();
        LOG_SOCKET("swapSocket 新fd=%{public}d", fd);
        socketNewFd(fd);
        return fd;
    }

    bool Device::updatePeerEndpoint(const PublicKey &publicKey, const Endpoint &endpoint) {
        std::shared_ptr<Peer> peer;
        {
            // 与sendPacket等遍历路径同锁：查表期间Peer表不被并发修改
            std::lock_guard<std::mutex> lock(_peerMutex);
            const auto it = _peers.find(publicKey);
            if (it == _peers.end() || !it->second) {
                LOG_INFO("updatePeerEndpoint 未找到对应Peer，更新失败");
                return false;
            }
            peer = it->second;
        }
        // Peer内部handshakeMutex_保护端点写；会话与密钥不动，后续发送即走新端点
        peer->updateEndpoint(endpoint);
        LOG_INFO("updatePeerEndpoint Peer端点已热更新 port=%{public}d", endpoint.port);
        return true;
    }

    bool Device::resolvePeerEndpoint(const PublicKey &publicKey) {
        std::shared_ptr<Peer> peer;
        {
            std::lock_guard<std::mutex> lock(_peerMutex);
            const auto it = _peers.find(publicKey);
            if (it == _peers.end() || !it->second) {
                LOG_INFO("resolvePeerEndpoint 未找到对应Peer");
                return false;
            }
            peer = it->second;
        }
        if (!peer->hasDomain()) {
            LOG_INFO("resolvePeerEndpoint Peer(%{public}zu) 未配置域名，无可解析", peer->getIndex());
            return false;
        }
        // 宿主提醒不受限频限制（网络切换后需要立即重解析）；仍记下解析时刻，
        // 失联触发的限频由此重新计时
        peer->noteDomainResolveIssued();
        enqueueDomainResolve(publicKey, true);
        return true;
    }

    bool Device::handshakePeer(const PublicKey &publicKey) {
        std::shared_ptr<Peer> peer;
        {
            // 与sendPacket等遍历路径同锁查表；sendInitiation内部会加_indexMutex
            // （createNewIndex），必须在_peerMutex锁外调用防死锁（见handleResponse处注释）
            std::lock_guard<std::mutex> lock(_peerMutex);
            const auto it = _peers.find(publicKey);
            if (it == _peers.end() || !it->second) {
                LOG_INFO("handshakePeer 未找到对应Peer");
                return false;
            }
            peer = it->second;
        }
        try {
            // force=true：端点刚热切换，绕过重试退避立即发起新一轮握手
            sendInitiation(peer, true);
            return true;
        } catch (const std::exception &e) {
            // 一般是创建握手过于频繁，交由心跳线程按既有节奏自然重试
            LOG_WARN("handshakePeer 发送失败（心跳线程稍后自然重试）: %{public}s", e.what());
            return false;
        }
    }

    void Device::sendPacket(const uint8_t *data, const size_t len) const {
        std::lock_guard<std::mutex> lock(_peerMutex);
        for (const auto &pair: _peers) {
            auto peer = pair.second;
            if (peer->isCanSendData()) {
                encryptPacketAndSendSocket(peer, data, len);
            }
        }
    }

    void Device::initPeers(const std::vector<PeerConfig> &peers) {
        // 每次初始化先关闭清理资源
        //        close();
        std::lock_guard<std::mutex> lock(_peerMutex);
        this->_peers.clear();
        LOG_INFO("peers clear");
        // 添加新配置
        _peers.reserve(peers.size());
        size_t index = 0;
        for (const PeerConfig &pc: peers) {
            auto peer = std::make_shared<Peer>(index, content_key_, pc);
            peer->init();
            // 配置Ip树查询
            this->allowedIps.addPeer(peer);
            _peers[pc.public_key] = peer;
            ++index;
        }
        //        allowedIps.debugPrint();
        LOG_INFO("peers push finish : %{public}zu", peers.size());
    }

    void Device::loopSocketHeartbeatTask() {
        // 【线程不可逃逸】任何异常逃逸线程顶层都会std::terminate→进程崩溃(SIGABRT)，
        // 函数级catch(...)兜底，异常时上报后线程退出，由主进程健康守护走重启恢复
        try {
            LOG_INFO("开启心跳+清理任务");
            std::vector<std::shared_ptr<Peer> > peers{};
            while (isRunning.load(std::memory_order_acquire)) {
                // 迭代级兜底：守护/加锁/清理/等待中的未知异常不允许杀死线程
                try {
                    // 守护 socket 读线程：读线程因致命异常退出且自愈耗尽时，在此重新拉起
                    ensureSocketReadLoop();

                    // 睡眠等待任务由 Tools::PipeWait 实现，需要结束时由通道唤醒。
                    // 默认睡眠从25s收敛为5s：守护检查(ensureSocketReadLoop)随每轮迭代执行，
                    // 心跳/握手的实际发送时机由各peer的waitTime在每轮迭代中精确计算，
                    // 提高唤醒频率不影响发送时机，仅将读线程死亡的最坏发现时间从25s收敛到5s
                    // （读线程退出时还会主动notify唤醒本线程，5s只是兜底上限）
                    std::chrono::milliseconds nextSleepDuration = std::chrono::seconds(5);
                    {
                        std::lock_guard<std::mutex> lock(_peerMutex);
                        peers.clear();
                        if (_peers.size() > peers.capacity()) {
                            peers.reserve(_peers.size());
                        }
                        for (const auto &it: _peers) {
                            if (it.second) {
                                peers.push_back(it.second);
                            }
                        }
                    }

            for (const auto &peer: peers) {
                if (!peer) {
                    continue;
                }

                // 官方定时器轮询（内核 timers.c 五定时器的轮询等价，规则见 tools/peer_stale.h）：
                // 15s 无回包重握手、握手重传与放弃、被动心跳、540s 密钥清零，统一在这里裁决。
                // 不换socket、不拆VPN：端口保持稳定，对端可凭原端点被动连入
                applyOfficialTimers(peer);

                // 域名端点自愈：握手连续失联 / 握手包来源与端点不一致 → 重解析（见 tools/peer_domain.h）
                scheduleDomainResolve(peer);

                if (!peer->isCanSendData() && peer->hasNoSessionKeypair()) {
                    // 完全没有会话密钥（从未连接/官方 540s 清零后）：沿用既有行为每轮补发握手，
                    // 保证初始连接的及时性（端点稍后才可知、首发失败等场景不用等持久心跳窗口）。
                    // 注意与官方重传放弃的分工：有旧密钥的陈旧会话（重握手在途）不走这里，
                    // 由重传/放弃/keep_key_fresh 机器接管，放弃语义得以保留
                    try {
                        sendInitiation(peer);
                        peer->updateHeartbeatPacketSendTime();
                    } catch (const std::exception &e) {
                        // 一般是创建的太频繁，这里等2秒再循环 或者直接调用握手
                        LOG_WARN(
                            "发送握手初始化失败 peerIndex=%{public}zu err=%{public}s，2秒后重试",
                            peer->getIndex(),
                            e.what()
                        );
                    }
                    nextSleepDuration = std::chrono::seconds(2);
                    continue;
                }

                // 官方 device up 行为（device.c:54-58）：启动后给每个 Peer 发一次心跳；无会话时
                // 这次心跳在发送门（无会话/180s）处转为握手发起——keepalive=0 的隧道也靠它立即连接
                if (peer->consumeInitialProbe()) {
                    try {
                        sendKeepaliveGuarded(peer);
                    } catch (const std::exception &e) {
                        LOG_WARN("启动心跳探测失败 peerIndex=%{public}zu err=%{public}s，等待后续触发重试",
                                 peer->getIndex(), e.what());
                    }
                }

                // 判断发送心跳包还需要等待的时间
                auto waitTime = peer->heartbeatPacketSendWaitTime();

                if (waitTime == std::chrono::milliseconds(0)) {
                    if (peer->canSendHeartbeatPacket()) {
                        // 持久心跳：发送门(无会话/180s拒发→重握手) + keep_key_fresh(发起方120s→重握手)
                        try {
                            sendKeepaliveGuarded(peer);
                            peer->updateHeartbeatPacketSendTime();
                            // 成功后计算下一次时间
                            const auto keep = std::chrono::seconds(peer->getKeepaliveInterval());
                            const auto keep_ms = std::chrono::duration_cast<std::chrono::milliseconds>(keep);
                            nextSleepDuration = std::min(nextSleepDuration, keep_ms);
                        } catch (const std::exception &e) {
                            // 如果发送发生异常，就设置一个小的等待时间，再次尝试
                            LOG_WARN(
                                "心跳发送数据包失败 peerIndex=%{public}zu err=%{public}s，1秒后重试",
                                peer->getIndex(),
                                e.what()
                            );
                            nextSleepDuration = std::chrono::seconds(1);
                        }
                    }
                } else {
                    nextSleepDuration = std::min(nextSleepDuration, waitTime);
                }

                // 官方定时器到期推进：睡眠不超过最近的到期时刻（15s 规则/重传节奏贴近内核精度）
                const auto timerWait = peer->nextTimerWait();
                if (timerWait >= std::chrono::milliseconds(0)) {
                    nextSleepDuration = std::min(nextSleepDuration,
                                                 std::max(timerWait, std::chrono::milliseconds(1)));
                }
            }

                    // 执行清理任务
                    indexMapClear();

                    // 根据最短时间设置睡眠时间，否则就睡默认值s数
                    // 即使在退出心跳任务时，这个任务不需要等待结束，在后台默默退出即可
                    pipWaitForHeartbeatTask.wait(nextSleepDuration);
                    LOG_DEBUG("pip wait callback");
                } catch (const std::exception &e) {
                    LOG_ERROR("心跳轮询异常(线程继续运行)：%{public}s", e.what());
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                } catch (...) {
                    LOG_ERROR("心跳轮询未知异常(线程继续运行)");
                    std::this_thread::sleep_for(std::chrono::seconds(1));
                }
            }
            LOG_INFO("心跳任务结束");
        } catch (const std::exception &e) {
            LOG_ERROR("心跳任务异常退出：%{public}s", e.what());
            reportSocketEvent(std::string("心跳线程异常退出: ") + e.what());
        } catch (...) {
            LOG_ERROR("心跳任务未知异常退出");
            reportSocketEvent("心跳线程未知异常退出");
        }
    }

    void Device::loopReceiveForSocket() {
        // 【线程不可逃逸】函数级catch(...)兜底：异常时上报后退出，由心跳守护重新拉起
        try {
            LOG_INFO("开始Socket读取任务");

            std::vector<char> buffer(65536);
            Endpoint endpoint;
            isSocketRunning = true;
            int i = 0;
            int resetRetries = 0;
            while (isRunning.load(std::memory_order_acquire) && isSocketRunning.load(std::memory_order_acquire) &&
                   socket.isRunning()) {
                try {
                    LOG_INFO("socket read for count=%{public}d begin", ++i);
                    // 记录取开始时的fd：swap换fd后旧fd被close，读线程在旧fd上的EBADF
                    // 属预期瞬态——直接continue用新fd继续，不触发全量重建自愈
                    const int fdBefore = socket.fd();
                    const ssize_t received = socket.read(buffer.data(), buffer.size(), endpoint);
                    // 立即捕获errno，避免后续日志调用覆盖错误码
                    const int readErrno = errno;
                    LOG_INFO("socket read for count=%{public}d red end, received=%{public}zd", i, received);
                    if (received < 0) {
                        if (!isRunning.load(std::memory_order_acquire) ||
                            !isSocketRunning.load(std::memory_order_acquire)) {
                            break;
                        }
                        if (received == -2) {
                            // 多路复用层真实错误（关闭信号走SOCKET_CLOSE_SING异常路径，不会到这）：
                            // 线程将退出，按报错策略经回调通知（心跳守护会自动重新拉起，不算崩溃）
                            LOG_WARN("socket读循环多路复用层异常(-2)，线程退出等待守护重新拉起");
                            reportSocketEvent("Socket读线程因多路复用错误退出，等待守护重新拉起");
                            break;
                        }
                        if (readErrno == EAGAIN || readErrno == EWOULDBLOCK) {
                            std::this_thread::sleep_for(std::chrono::milliseconds(1));
                            continue;
                        }
                        if (readErrno == EBADF && socket.fd() != fdBefore) {
                            // 读取期间swapSocketFd已换fd并close旧fd：预期瞬态，直接继续用新fd
                            LOG_SOCKET("读取期间fd已被swap替换(%{public}d->%{public}d)，跳过重建继续",
                                       fdBefore, socket.fd());
                            continue;
                        }
                        LOG_SOCKET("Socket读错误 errno=%{public}d，尝试重建", readErrno);
                        if (!recoverSocketReadLoop(resetRetries)) {
                            break;
                        }
                        continue;
                    }
                    resetRetries = 0;
                    Logs::print_space([&]() {
                        LOG_SOCKET(
                            "数据流:Socket接收目标 %{public}s len: %{public}zd", endpoint.address.toIpStr().c_str(),
                            received
                        );
                    });
                    // 将读取的数据写出
                    processSocketPacket(buffer.data(), static_cast<size_t>(received), endpoint);
                    LOG_INFO("socket read for count=%{public}d finish", i);
                } catch (const WGException &e) {
                    if (e.type == WGErrType::SOCKET_CLOSE_SING) {
                        // 正常断开，无需打印日志
                        break;
                    }
                    LOG_ERROR("socket 异常中断： %{public}s", e.what());
                    if (!isRunning.load(std::memory_order_acquire) ||
                        !isSocketRunning.load(std::memory_order_acquire)) {
                        break;
                    }
                    // 致命异常不再直接退出线程：有限次重建fd自愈，耗尽才上报死亡事件并退出
                    if (!recoverSocketReadLoop(resetRetries)) {
                        break;
                    }
                } catch (const std::exception &e) {
                    LOG_ERROR("socket 异常中断： %{public}s", e.what());
                    if (!isRunning.load(std::memory_order_acquire) ||
                        !isSocketRunning.load(std::memory_order_acquire)) {
                        break;
                    }
                    if (!recoverSocketReadLoop(resetRetries)) {
                        break;
                    }
                } catch (...) {
                    // 非std异常不允许逃逸线程顶层：上报后退出，由心跳守护重新拉起
                    LOG_ERROR("socket 读循环未知异常，线程退出等待守护拉起");
                    reportSocketEvent("Socket读线程未知异常退出");
                    break;
                }
            }
        } catch (const std::exception &e) {
            LOG_ERROR("Socket读取任务异常退出：%{public}s", e.what());
            reportSocketEvent(std::string("Socket读线程异常退出: ") + e.what());
        } catch (...) {
            LOG_ERROR("Socket读取任务未知异常退出");
            reportSocketEvent("Socket读线程未知异常退出");
        }
        // 无条件复位运行标记：保证心跳守护能探测到线程退出并重新拉起
        isSocketRunning = false;
        LOG_INFO("Socket读取任务(%{public}d) 读取停止", socket.fd());
        // 唤醒心跳线程立即执行读线程守护检查（事件驱动重新拉起，
        // 否则最长要等一个睡眠周期5s才发现线程死亡）
        pipWaitForHeartbeatTask.notify();
    }

    bool Device::recoverSocketReadLoop(int &retries) {
        constexpr int MAX_RESET_RETRIES = 3;
        while (retries < MAX_RESET_RETRIES) {
            retries++;
            try {
                const int fd = socket.resetSocketFd();
                LOG_SOCKET("Socket重建成功 fd=%{public}d (第%{public}d次重试)", fd, retries);
                socketNewFd(fd);
                return true;
            } catch (const std::exception &e) {
                LOG_ERROR("Socket重建失败(第%{public}d次)：%{public}s", retries, e.what());
                std::this_thread::sleep_for(std::chrono::seconds(1));
            }
        }
        // 自愈耗尽：上报链路死亡事件，交由宿主（ArkTS）决定重连策略
        reportSocketEvent("Socket读线程自愈重试耗尽，链路已死亡");
        return false;
    }

    void Device::ensureSocketReadLoop() {
        if (!isRunning.load(std::memory_order_acquire) || isSocketRunning.load(std::memory_order_acquire)) {
            return;
        }
        // 【线程不可逃逸】锁/日志/线程创建全部纳入try，任何异常不允许逃逸心跳线程顶层
        try {
            std::lock_guard<std::mutex> lock(_readLoopMutex);
            // 双重检查：拿到锁后状态可能已被 close() 或上一轮守护改变
            if (!isRunning.load(std::memory_order_acquire) || isSocketRunning.load(std::memory_order_acquire)) {
                return;
            }
            LOG_WARN("检测到Socket读线程已退出，尝试重新拉起");
            // 先占住运行标记防止重复进入，拉起失败时回滚
            isSocketRunning.store(true, std::memory_order_release);
            try {
                if (_loopSocketTask.joinable()) {
                    _loopSocketTask.join();
                }
                _loopSocketTask = std::thread(&Device::loopReceiveForSocket, this);
            } catch (...) {
                // 线程资源耗尽(system_error)或分配失败(bad_alloc)等一律回滚等待下轮重试
                LOG_ERROR("Socket读线程重新拉起失败，等待下轮重试");
                isSocketRunning.store(false, std::memory_order_release);
            }
        } catch (...) {
            LOG_ERROR("Socket读线程守护执行异常");
        }
    }

    void Device::processSocketPacket(const char *data, size_t len, const Endpoint &endpoint) {
        if (len < sizeof(MessageHeader)) {
            return;
        }
        auto *header = reinterpret_cast<const MessageHeader *>(data);
        auto type = static_cast<MessageType>(header->type);
        try {
            socketListenerMessage(type, data, len, endpoint);
        } catch (const std::exception &e) {
            LOG_WARN(
                "socket 接收消息异常(%{public}u target:%{public}s)：%{public}s", static_cast<uint32_t>(type),
                endpoint.toIpStr().c_str(), e.what()
            );
        }
    }

    void WireGuard::Device::socketNewFd(int _socketFd) {
        if (onSocketFDChange) {
            this->onSocketFDChange(_socketFd);
        }
        // 通知去握手
    }

    void Device::loopReceiveForTun() {
        // 【线程不可逃逸】函数级catch(...)兜底：任何异常不允许逃逸线程顶层导致进程崩溃
        try {
            LOG_INFO("开始VPN Tun读取任务");
            std::vector<uint8_t> buffer(TUN_READ_BUFFER_SIZE);
            while (isRunning.load(std::memory_order_acquire) && isLoopTunRunning.load(std::memory_order_acquire) &&
                   tunFd.load(std::memory_order_acquire) > 0) {
                try {
                    // 读取网卡数据
                    ssize_t readLen = readFromLocal(buffer.data(), TUN_READ_BUFFER_SIZE);
                    if (readLen <= 0) {
                        if (errno != EAGAIN) {
                            if (tunFd < 0 || !isLoopTunRunning.load(std::memory_order_acquire)) {
                                break;
                            }
                        }
                        std::this_thread::sleep_for(std::chrono::milliseconds(1));
                        continue;
                    }
                    //                LOG_WARN("读取到数据：%{public}zd", readLen);
                    consumeTunData(buffer.data(), readLen);
                } catch (const std::exception &e) {
                    LOG_SOCKET("读取异常：%{public}s", e.what());
                    continue;
                } catch (...) {
                    // 非std异常不允许杀死线程：记录并继续（带退避防忙转）
                    LOG_ERROR("Tun读循环未知异常(线程继续运行)");
                    std::this_thread::sleep_for(std::chrono::milliseconds(100));
                }
            }
            LOG_INFO("Tun任务(%{public}d) 读取停止", tunFd.load());
        } catch (const std::exception &e) {
            LOG_ERROR("Tun读取任务异常退出：%{public}s", e.what());
            reportSocketEvent(std::string("Tun线程异常退出: ") + e.what());
        } catch (...) {
            LOG_ERROR("Tun读取任务未知异常退出");
            reportSocketEvent("Tun线程未知异常退出");
        }
        isLoopTunRunning = false;
    }

    void Device::consumeTunData(const uint8_t *data, const ssize_t &readLen) {
        // 解析读取的数据头
        Endpoint endpoint;
        try {
            const auto ph = Tools::readPacketEndpoint(data, readLen);
            endpoint = ph.dst; // 设置目标
            Logs::print_space([&]() {
                LOG_SOCKET("Tun接收 : %{public}s len: %{public}zd", ph.toIpLog().c_str(), readLen);
            });
        } catch (const std::exception &e) {
            LOG_WARN("获取包目标地址失败 %{public}s", e.what());
            return;
        }
        // 判断请求的端点是否存在，
        // 如果存在就获取相应的 peer
        std::shared_ptr<Peer> peer;
        try {
            peer = allowedIps.findPeer(endpoint.address);
            if (!peer) {
                LOG_WARN(
                    "Tun读取：ip:(%{public}s/%{public}s) 没有匹配到Peer", endpoint.address.toIpStr().c_str(),
                    endpoint.address.toIpHex().c_str()
                );
                return;
            }
        } catch (const std::exception &e) {
            LOG_WARN("获取 peer 异常：%{public}s", e.what());
            return;
        }

        if (!peer->isCanSendData()) {
            // 当前不可发送，则表示握手还未成功，加入消息队列 并去请求握手
            try {
                LOG_WARN("peer还未准备好，保存请求，并触发握手协议");
                cacheSendPacketAndPeerInit(peer, std::vector<uint8_t>(data, data + readLen));
            } catch (const std::exception &e2) {
                //                LOG_ERROR("发起握手失败 msg: %{public}s", e2.what());
            }
            return;
        }

        try {
            // 这里会去检查是否有密钥，并且判断密钥是否可用
            peer->needsReKey();
        } catch (const std::exception &e) {
            LOG_WARN("加密前异常: %{public}s", e.what());
            try {
                LOG_WARN("发起握手");
                cacheSendPacketAndPeerInit(peer, std::vector<uint8_t>(data, data + readLen));
            } catch (const std::exception &e2) {
                LOG_ERROR("发起握手失败 msg: %{public}s", e2.what());
            }
            return;
        }

        try {
            // 发送数据包到peer
            // 加密数据，并且通过 socket 发送
            encryptPacketAndSendSocket(peer, data, readLen);
        } catch (const std::exception &e) {
            LOG_WARN("加密数据包异常，msg：%{public}s", e.what());
            try {
                LOG_WARN("重新握手！");
                cacheSendPacketAndPeerInit(peer, std::vector<uint8_t>(data, data + readLen));
            } catch (const std::exception &e) {
                LOG_WARN("发起握手失败 e=%{public}s", e.what());
            }
            return;
        }
    }

    ssize_t Device::readFromLocal(uint8_t *buf, size_t len) const {
        // 先有界等待再读：读线程阻塞在 read 里时只有来包才会醒来，而真实 tun 无法从外部打断，
        // close() 置位退出标记后要等到下一个包才能 join。最多等 200ms 即以 EAGAIN 返回，
        // 循环得以重新检查运行标记，真实 tun 上也能在一至两个等待周期内干净退出
        const int fd = static_cast<int>(tunFd.load());
        pollfd pfd{fd, POLLIN, 0};
        if (poll(&pfd, 1, 200) <= 0) {
            errno = EAGAIN;
            return -1;
        }
        return read(fd, buf, len);
    }

    void Device::socketListenerMessage(
        const MessageType &type, const char *data, const size_t &len, const Endpoint &endpoint
    ) {
        switch (type) {
            case MessageType::HANDSHAKE_INITIATION:
                handleInitiation(data, len, endpoint);
                break;
            case MessageType::HANDSHAKE_RESPONSE:
                handleResponse(data, len, endpoint);
                break;
            case MessageType::HANDSHAKE_COOKIE:
                handleCookie(data, len, endpoint);
                break;
            case MessageType::DATA:
                handleData(data, len, endpoint);
                break;
            case MessageType::INVALID:
            default:
                LOG_WARN("接收到异常数据包类型：type=%{public}hhu", static_cast<uint8_t>(type));
                break;
        }
    }

    void Device::handleInitiation(const char *data, const size_t &len, const Endpoint &endpoint) {
        if (len < sizeof(MessageInitiation)) {
            return;
        }
        std::lock_guard<std::mutex> guard(_peerMutex);
        // 如果接收到握手请求，则表示当前设备为接收端
        // 如果发送握手协议，则需要设置为true
        auto *msg = reinterpret_cast<const MessageInitiation *>(data);

        // 特殊情况，当CPU使用率比较高时，接收端可以选择开启cookie挑战
        // 比如：疑似Dos攻击，需要强制执行判断
        if (enableCookie) {
            // 检查是否发起cookie或者检查mac2是否合规
            if (!checkCookieForMac2(endpoint, *msg)) {
                // 如果挑战失败，或者需要发起挑战，直接返回，不做任何处理
                return;
            }
        }

        // 查找对应的 Peer（需要解密静态公钥）
        const PublicKey pk = crypto::getPublicKey(*msg, config.private_key);
        if (_peers.find(pk) == _peers.end()) {
            Logs::print_space([&]() {
                LOG_WARN("地址（%{public}s）未找到注册设备", WireGuard::Tools::printStr(endpoint.address).c_str());
            });
            return;
        }
        const auto currentPeer = _peers[pk];
        currentPeer->addRxBytes(len);
        currentPeer->setIAmInitiator(false);
        printStreamLog(currentPeer, MessageType::HANDSHAKE_INITIATION, StreamLog::RECEIVE, len);

        try {
            currentPeer->handleHandshakeInitiation(*msg);
        } catch (const std::exception &e) {
            Logs::print_space([&]() {
                LOG_WARN(
                    "地址（%{public}s）握手失败: %{public}s", WireGuard::Tools::printStr(endpoint.address).c_str(),
                    e.what()
                );
            });
            return;
        }
        // 握手校验通过之后才处理来源地址（原先在校验之前：未认证/重放的握手包也能改写端点）。
        // 应答固定回到握手包的来源（下面的 endpoint），与此处的端点裁决无关
        adoptHandshakeSource(currentPeer, endpoint);
        if (currentPeer->hasDomain()) {
            currentPeer->noteHandshakeSucceeded();
        }
        // 官方 any_authenticated_packet_received（timers.c:176-179）：清 15s 新握手定时器
        currentPeer->onAnyAuthenticatedReceived();

        // 记录客户端索引（需要转换为本地字节序）
        _receiverIndexPeers[ntohl(msg->senderIndex)] = currentPeer;
        // 创建新索引
        const auto newIndex = createNewIndex(currentPeer);

        // 创建 Response
        MessageResponse response = currentPeer->createHandshakeResponse(newIndex);
        if (enableCookie) {
            cookieChecker.messageAddMac2(endpoint, response);
        }
        // 开始会话
        const auto keypair = currentPeer->beginSession(false);
        if (keypair) {
            _keypairIndexPeers[newIndex] = keypair;
            currentPeer->setCurrentKeypair(keypair);
            // 发送 Response
            const auto wl = socket.write(&response, sizeof(response), endpoint);
            if (wl < 0) {
                printStreamLogThrow(currentPeer, MessageType::HANDSHAKE_RESPONSE, StreamLog::SEND, sizeof(response));
                throw WGException("发送失败");
            }
            // 发送数据流日志
            printStreamLog(currentPeer, MessageType::HANDSHAKE_RESPONSE, StreamLog::SEND, sizeof(response));
            // 官方 any_authenticated_packet_sent（timers.c:168-171）：清被动心跳
            currentPeer->onKeepaliveSent();
            // 发送等待的数据包
            // 服务端在被攻击或者解密失败时，会等待客户端重新握手，或者cookie访问后，继续服务，所以也是有积压的数据的。
            sendStagedPackets(currentPeer);
            Logs::print_space([&]() { LOG_SOCKET("发送握手响应返回发起端，并释放缓存数据包"); });
        } else {
            Logs::print_space([&]() {
                LOG_WARN(
                    "握手响应失败：服务（%{public}s）：KeyPair 生成异常", Tools::printStr(endpoint.address).c_str()
                );
            });
        }
    }

    void Device::handleResponse(const char *data, size_t len, const Endpoint &endpoint) {
        if (len < sizeof(MessageResponse)) {
            return;
        }

        LOG_INFO("握手响应");
        auto *msg = reinterpret_cast<const MessageResponse *>(data);
        // 需要判断是否需要cookie验证

        // 【死锁修复】_indexMutex 只保护索引表查找与登记，后续处理（含握手确认心跳，
        // encryptPacketAndSendSocket 内部会再次加 _indexMutex）必须在锁外：同线程对非递归
        // mutex 双重加锁即自死锁（同 handleCookie 的修法）
        std::shared_ptr<Peer> currentPeer;
        uint32_t receiverIndex = 0;
        {
            std::lock_guard<std::mutex> guard(_indexMutex);
            // 根据 receiver_index 查找发起方 Peer（需要转换为本地字节序）
            receiverIndex = ntohl(msg->receiverIndex);
            const auto it = _receiverIndexPeers.find(receiverIndex);
            if (it == _receiverIndexPeers.end()) {
                throw WGException("未找到远端Peer");
            }
            currentPeer = it->second; // 拷出 shared_ptr，锁外使用期间 Peer 存活
        }
        currentPeer->addRxBytes(len);
        // 发送数据流日志
        printStreamLog(currentPeer, MessageType::HANDSHAKE_RESPONSE, StreamLog::RECEIVE, len);

        try {
            CookieChecker::verifyMac1(*msg, content_key_.local_public_key);
        } catch (const std::exception &e) {
            LOG_WARN("MAC1 验证失败： %{public}s", e.what());
            return;
        }

        try {
            currentPeer->verifyHandshakeInitiationResponse(*msg);
            LOG_INFO("握手验证： 验证通过 下一步，创建密钥");
        } catch (const std::exception &e) {
            LOG_WARN("握手异常： %{public}s", e.what());
            return;
        }
        // 官方 any_authenticated_packet_received（timers.c:176-179）：清 15s 新握手定时器
        currentPeer->onAnyAuthenticatedReceived();

        // 握手校验通过之后才处理来源地址（原先在校验之前：未认证的包也能改写端点）
        adoptHandshakeSource(currentPeer, endpoint);
        if (currentPeer->hasDomain()) {
            currentPeer->noteHandshakeSucceeded();
        }

        // 开始会话
        const auto keypair = currentPeer->beginSession(true);
        if (keypair) {
            {
                // keypair 建立索引
                std::lock_guard<std::mutex> guard(_indexMutex);
                _keypairIndexPeers[receiverIndex] = keypair;
            }
            // 官方 handshake_complete（timers.c:192-198）：停重传、清尝试计数
            currentPeer->onHandshakeComplete();
            // 官方（receive.c:178-186）：发起方收到响应建立会话后，队列有包就发队列，
            // 队列空则发一个心跳包作为新会话的即时确认（锁外发送，见函数头死锁说明）
            if (!sendStagedPackets(currentPeer)) {
                LOG_INFO("握手成功 队列为空，发送心跳包确认新会话");
                try {
                    encryptPacketAndSendSocket(currentPeer, nullptr, 0);
                } catch (const std::exception &e) {
                    LOG_WARN("握手确认心跳发送失败：%{public}s", e.what());
                }
            }
            LOG_INFO("握手成功 并存储密钥 remoteIndex=%{public}s", crypto::bin2Hex(msg->senderIndex).c_str());
        } else {
            LOG_WARN("握手异常：keypair 生成失败");
        }
    }

    void Device::handleCookie(const char *data, const size_t len, const Endpoint &endpoint) {
        // 发起端，接收cookie消息，解析cookie
        if (len < sizeof(MessageCookie)) {
            return;
        }
        auto *msg = reinterpret_cast<const MessageCookie *>(data);

        // 【死锁修复】_indexMutex 只保护索引表查找，cookie 处理与重发握手必须在锁外：
        // sendInitiation→createNewIndex 会再次加 _indexMutex，同线程对非递归 mutex 双重
        // 加锁即自死锁——读线程永久卡死并持有该锁，心跳线程的 indexMapClear 与 close()
        // 随之全部阻塞（隧道假死且关不掉）
        std::shared_ptr<Peer> currentPeer;
        {
            const std::lock_guard<std::mutex> guard(_indexMutex);
            // 根据 receiver_index 查找发起方 Peer（需要转换为本地字节序）
            const uint32_t receiverIndex = ntohl(msg->receiverIndex);
            const auto it = _receiverIndexPeers.find(receiverIndex);
            if (it == _receiverIndexPeers.end()) {
                throw WGException("未找到远端Peer");
            }
            currentPeer = it->second; // 拷出 shared_ptr，锁外使用期间 Peer 存活
        }
        currentPeer->addRxBytes(len);
        // 发送数据流日志
        printStreamLog(currentPeer, MessageType::HANDSHAKE_COOKIE, StreamLog::RECEIVE, len);
        // 处理cookie消息，并且保存cookie到peer中，再次发送握手时，会携带cookie加密后的mac2
        // 由于解密时用到了握手时的mac1，所以只有发送了握手消息才能获取到正确cookie
        currentPeer->handleCookie(*msg);
        // 官方 any_authenticated_packet_received（timers.c:176-179）：清 15s 新握手定时器
        currentPeer->onAnyAuthenticatedReceived();

        // 然后重新发送握手请求
        // 不需要检查间隔，直接再次握手
        sendInitiation(currentPeer, true);
    }

    void Device::handleData(const char *data, const size_t &len, const Endpoint &endpoint) {
        if (len < sizeof(MessageData)) {
            return;
        }
        LOG_SOCKET("接收到数据");
        const size_t cipherLen = len - sizeof(MessageData);
        //        if (cipherLen < 16 || cipherLen % 16 != 0) {
        //            throw WGException("接收到的加密消息长度不是16倍数len=%d", cipherLen);
        //        }
        auto *msg = reinterpret_cast<const MessageData *>(data);
        // 【死锁修复】锁内严禁调用会再次加 _indexMutex 的函数（sendInitiation→createNewIndex），
        // 同线程对非递归mutex双重加锁会自死锁：读线程永久卡死、隧道静默死亡
        // （触发条件：密钥过期后收到残留数据包，长寿命会话重握手期间高概率出现）
        std::shared_ptr<Peer> rehandshakePeer;
        std::shared_ptr<Peer> decryptedPeer; // 解密成功（认证通过）的 Peer：官方定时器钩子在锁外做
        bool decryptedRealData = false; // 解出真实数据（非 keepalive）
        std::vector<uint8_t> result;
        {
            std::lock_guard<std::mutex> guard(_indexMutex);
            // 简化处理：遍历所有 Peer
            const uint32_t keyIndex = ntohl(msg->keyIndex);
            if (_receiverIndexPeers.find(keyIndex) == _receiverIndexPeers.end()) {
                throw WGException("未找到远端Peer");
            }
            if (_keypairIndexPeers.find(keyIndex) == _keypairIndexPeers.end()) {
                throw WGException("未找到远端KeyPair index=0x%s", crypto::bin2Hex(msg->keyIndex).c_str());
            }
            //        // 获取到当前 peer
            const auto currentPeer = _receiverIndexPeers[keyIndex];
            // 记录接收的数据
            currentPeer->addRxBytes(cipherLen);
            // 发送数据流日志
            printStreamLog(currentPeer, MessageType::DATA, StreamLog::RECEIVE, len);
            //        // 解密数据流
            //        auto result = currentPeer->decryptPacket(msg, len);
            //        // 获取密钥对
            const auto kp = _keypairIndexPeers[keyIndex];
            if (kp.expired()) {
                // 锁外重握手（见函数头死锁说明）
                rehandshakePeer = currentPeer;
            } else {
                // 解密数据（bool 重载区分认证失败与 keepalive：官方对认证失败按丢弃，不做任何钩子）
                const auto kpLocked = kp.lock();
                std::vector<uint8_t> plain;
                if (kpLocked->decrypt(plain, msg->encryptedData, cipherLen, msg->counter)) {
                    result = std::move(plain);
                    decryptedPeer = currentPeer;
                    decryptedRealData = !result.empty();
                }
            }
        }
        if (decryptedPeer) {
            // 官方事件钩子（receive.c:201/353/365）：任何认证包清 15s 新握手定时器；真实数据另武装被动心跳
            if (decryptedRealData) {
                decryptedPeer->onRealDataReceived();
            } else {
                decryptedPeer->onAnyAuthenticatedReceived();
            }
        }
        if (rehandshakePeer != nullptr) {
            sendInitiation(rehandshakePeer); // 如果当前是接收端，这里便会转变角色变成发送端
            throw WGException("keyPair 不存在，需要重新握手");
        }
        // 官方收到数据侧"最后一分钟握手"（receive.c:224-247 keep_key_fresh）：发起方会话龄
        // 超 165s 且未发过 → 一次性重握手，避免会话在 REJECT_AFTER_TIME 处突然全断
        if (decryptedRealData && decryptedPeer && decryptedPeer->consumeLastminuteHandshake()) {
            LOG_INFO("Peer %{public}zu 会话临近 REJECT_AFTER_TIME，发送最后一分钟握手", decryptedPeer->getIndex());
            sendInitiation(decryptedPeer);
        }
        if (result.empty()) {
            LOG_SOCKET("接收到心跳包");
            return;
        }

        // 解析解密后数据包的 src/dst，与 consumeTunData 的 Tun接收 日志同款打印
        try {
            const auto ph = Tools::readPacketEndpoint(result.data(), result.size());
            Logs::print_space([&]() {
                LOG_SOCKET("隧道接收 : %{public}s len: %{public}zu", ph.toIpLog().c_str(), result.size());
            });
        } catch (const std::exception &e) {
            LOG_WARN("解析解密包端点失败：%{public}s", e.what());
        }

        // 根据IP头部提取真实数据长度（去掉加密时添加的零填充）
        size_t actualLen = result.size();
        if (result.size() >= 4) {
            if ((result[0] >> 4) == 4) {
                // IPv4: 总长度在第2-3字节（big-endian）
                actualLen = (static_cast<size_t>(result[2]) << 8) | result[3];
            } else if ((result[0] >> 4) == 6) {
                // IPv6: 有效载荷长度在第4-5字节（big-endian），不包含40字节头部
                size_t payloadLen = (static_cast<size_t>(result[4]) << 8) | result[5];
                actualLen = 40 + payloadLen;
            }
        }

        // 代答发往本端隧道地址的 ICMP/ICMPv6 echo request（命中后请求不再写入网卡）
        if (answerIcmpEcho(result.data(), result.size())) {
            return;
        }

        // 将解密的数据写入网卡进行返回
        sendToLocal(result.data(), actualLen);
    }

    bool Device::answerIcmpEcho(const uint8_t *data, const size_t len) {
        if (config.addresses.empty()) {
            return false; // 宿主未下发本端地址：不代答
        }
        std::vector<uint8_t> reply;
        if (!Tools::buildEchoReply(data, len, config.addresses, reply)) {
            return false; // 不是发往本端地址的 echo request：照旧交给网卡
        }
        // 请求已被核心消费（鸿蒙不会把内核生成的回包送回VPN网卡，交给网卡也不会有回包）。
        // 回包按目的地址（请求的源地址）经 AllowedIPs 选 Peer，与出站包同一路由
        std::shared_ptr<Peer> peer;
        try {
            const auto ph = Tools::readPacketEndpoint(reply.data(), reply.size());
            peer = allowedIps.findPeer(ph.dst.address);
            if (!peer) {
                LOG_WARN("ICMP echo 代答：目的 %{public}s 没有匹配到Peer，丢弃", ph.dst.address.toIpStr().c_str());
                return true;
            }
        } catch (const std::exception &e) {
            LOG_WARN("ICMP echo 代答：解析回包目的地址失败：%{public}s", e.what());
            return true;
        }
        if (!peer->isCanSendData()) {
            // 会话未就绪：与出站包一致，缓存回包并发起握手
            cacheSendPacketAndPeerInit(peer, reply);
            return true;
        }
        try {
            peer->needsReKey();
            encryptPacketAndSendSocket(peer, reply.data(), reply.size());
        } catch (const std::exception &) {
            // 密钥失效等加密异常：同样缓存回包并发起握手
            cacheSendPacketAndPeerInit(peer, reply);
        }
        return true;
    }

    void Device::indexMapClear() {
        std::lock_guard<std::mutex> guard(_indexMutex);

        // 对端失联才回收；刚发出的握手请求登记的索引要留给应答（见 Peer::isHandshakeIndexDroppable）
        for (auto it = _receiverIndexPeers.begin(); it != _receiverIndexPeers.end();) {
            if (it->second->isHandshakeIndexDroppable()) {
                it = _receiverIndexPeers.erase(it);
            } else {
                ++it;
            }
        }

        for (auto it = _keypairIndexPeers.begin(); it != _keypairIndexPeers.end();) {
            if (auto k = it->second.lock()) {
                if (!it->second.expired()) {
                    // 如果没有过期，就继续轮询
                    ++it;
                    continue;
                }
            }
            // 如果过期了，并且不不存在值引用了，就直接返回。
            it = _keypairIndexPeers.erase(it);
        }
    }

    void Device::sendInitiation(const std::shared_ptr<Peer> &peer, const bool &force, const bool &isRetry) {
        // 官方 send_queued_handshake_initiation（send.c:55-58）：非重传触发时清尝试计数，
        // 让重传放弃窗口重新开始（重传触发的重发不清，累计到放弃）
        if (!isRetry) {
            peer->resetHandshakeAttempts();
        }
        // 角色切换（setIAmInitiator）在 socket.write 成功之后才做，见函数末尾：
        // 限频、空端点、发送失败三条路径都没有真正发出握手包，不得改变对端角色
        // 配置 peer 索引
        const auto index = createNewIndex(peer);
        const auto msg = peer->createHandshakeInitiation(index, force);
        ssize_t result = -1;
        try {
            const auto endpoint = peer->getEndpoint();

            LOG_INFO("发送握手请求到：%{public}s:%{public}d  %{public}s, msg_size=%{public}zu",
                     endpoint.address.toIpStr().c_str(), endpoint.port, endpoint.address.toIpHex().c_str(),
                     sizeof(msg));

            if (endpoint.port == 0) {
                std::string str = "Peer(index=" + std::to_string(peer->getIndex()) + ") ";
                str += "端点为空（" + endpoint.address.toIpStr() + ":" + std::to_string(endpoint.port) +
                       "），跳过握手发送。";
                str += "请确认是否已收到对端握手包或是否配置了 Endpoint";
                printStreamLogThrow(peer, MessageType::HANDSHAKE_INITIATION, StreamLog::SEND, sizeof(msg), str);
                LOG_WARN("%{public}s", str.c_str());
                peer->markHandshakeNotSent(); // 握手包没有发出：解除在途拦截
                return;
            }

            LOG_INFO("握手消息内容 - header.type=%hhu, senderIndex=%u, msg_size=%zu", msg.header.type,
                     ntohl(msg.senderIndex), sizeof(msg));
            result = socket.write(&msg, sizeof(msg), endpoint);
            if (result < 0) {
                std::string error;
                error += "握手信息发送失败！目标=" + endpoint.address.toIpStr() + ":" + std::to_string(endpoint.port) +
                         ", ";
                error.append("errno=%d, err=%s", errno, *strerror(errno));
                printStreamLogThrow(peer, MessageType::HANDSHAKE_INITIATION, StreamLog::SEND, sizeof(msg), error);
                throw WGException(error);
            }
        } catch (...) {
            // 构造之后、发出之前失败（含 socket.write 抛出）：解除在途拦截后原样抛出，
            // 不占用限速窗口——旧会话保持可用
            peer->markHandshakeNotSent();
            throw;
        }
        // 发送成功才切换为发起端，并标记会话进入"等待握手响应"（角色/限速时刻/状态降级
        // 都在这一步）：失败路径不切换、不标记，旧会话保持可用——网络切换瞬断不再废掉
        // 健康会话。响应端一旦被误标为发起端，isCanSendData() 查的是没有会话的发送侧，
        // 出包会被判"未就绪"而进缓存
        peer->setIAmInitiator(true);
        peer->markHandshakeSent();
        peer->addTxBytes(sizeof(msg));
        if (peer->hasDomain()) {
            // 域名端点：统计"握手请求已发出却没有成功握手"的次数（见 tools/peer_domain.h）
            peer->noteHandshakeInitiationSent();
        }
        LOG_INFO("握手请求发送成功，result=%{public}zd", result);
        LOG_INFO(
            "socket fd=%{public}d, isRunning=%{public}s, isSocketRunning=%{public}s", socket.fd(),
            socket.isRunning() ? "true" : "false", isSocketRunning.load() ? "true" : "false"
        );
        // 发送数据流日志
        printStreamLog(peer, MessageType::HANDSHAKE_INITIATION, StreamLog::SEND, sizeof(msg));
    }

    bool Device::checkCookieForMac2(const Endpoint &endpoint, const MessageInitiation &msg) {
        // 处理 cookie 挑战
        // 判断 该站点的cookie是否生成过
        const auto cookie = cookieChecker.getCookieNoMake(endpoint);
        if (!cookie) {
            // 如果cookie还未生成，就发送cookie到端
            sendCookieReply(msg, endpoint);
            return false;
        }
        // 如果cookie为空、或者cookie失效，不验证mac2，直接cookie挑战。
        if (!cookieChecker.verifySecretValid()) {
            sendCookieReply(msg, endpoint);
            return false;
        }
        // 验证mac2
        if (cookie::isEmpty(msg.mac2)) {
            // mac2 没有，需要发送到客户端需要 cookie 挑战
            sendCookieReply(msg, endpoint);
            return false;
        }

        // 如果mac2 不为空，则验证mac2是否正确，抛出异常则直接返回false表示不合格
        try {
            CookieChecker::verifyMac2(msg, *cookie);
        } catch (const std::exception &e) {
            return false;
        }
        return true;
    }

    void Device::sendCookieReply(const MessageInitiation &msg, const Endpoint &endpoint) {
        // 接收端行为，使用本地公钥
        const auto cookieMsg = cookieChecker.createCookieReply(msg, endpoint, content_key_.local_public_key);
        const auto let = socket.write(&cookieMsg, sizeof(cookieMsg), endpoint);
        if (let < 0) {
            throw WGException("发送cookie挑战失败");
        }
        // 发送数据流日志
        auto it = _receiverIndexPeers.find(ntohl(msg.senderIndex));
        const std::shared_ptr<Peer> peer = (it != _receiverIndexPeers.end()) ? it->second : nullptr;
        printStreamLog(peer, MessageType::HANDSHAKE_COOKIE, StreamLog::SEND, sizeof(cookieMsg));
    }

    void
    Device::encryptPacketAndSendSocket(const std::shared_ptr<Peer> &peer, const uint8_t *data, const size_t len) const {
        std::lock_guard<std::mutex> lock(_indexMutex);
        // 发送消息到 Peer 使用Peer的ip和端口，接收端会解密包，然后按照实际请求发出
        const Endpoint &endpoint = peer->getEndpoint();
        // 发送数据包到peer
        std::vector<uint8_t> message = peer->encryptPacketToMessageData(data, len);
        try {
            Logs::print_space([&]() {
                LOG_SOCKET(
                    "数据流:写出到Socket(address:%{public}s:%{public}d) size=%{public}zu",
                    endpoint.address.toIpStr().c_str(), endpoint.port, message.size()
                );
            });
            // 加密数据，并且通过 socket 发送
            socket.write(message.data(), message.size(), endpoint);
            peer->addTxBytes(message.size());
            _consecutiveSendFailures.store(0, std::memory_order_release);
            // 官方事件钩子（timers.c data_sent/any_sent）：真实数据武装 15s 新握手定时器，心跳清被动心跳
            if (len > 0) {
                peer->onRealDataSent();
            } else {
                peer->onKeepaliveSent();
            }
            // 发送数据流日志
            printStreamLog(peer, MessageType::DATA, StreamLog::SEND, message.size());
        } catch (const std::exception &e) {
            // 发送失败通常意味着底层链路问题（网络切换/接口失效/对端不可达），
            // 累计连续失败并在达到阈值时上报 SOCKET_ERROR，由宿主决定重连策略
            noteSendFailure(e);
        }
    }


    bool Device::sendStagedPackets(const std::shared_ptr<Peer> &peer) const {
        bool sentAny = false;
        try {
            // 消费所有 待发送的数据包
            auto packets = peer->consumeStagedPackets();
            while (!packets.empty()) {
                auto &packet = packets.front();
                // 将数据加密并生成 MessageData
                auto msg = peer->encryptPacketToMessageData(packet.data(), packet.size());
                // 写到远端
                socket.write(msg.data(), msg.size(), peer->getEndpoint());
                // 发送数据流日志
                printStreamLog(peer, MessageType::DATA, StreamLog::SEND, msg.size());
                // 官方 create_data_done（send.c:245-260）：真实数据发出 → 武装 15s 新握手定时器
                peer->onRealDataSent();
                sentAny = true;
                packets.pop();
            }
        } catch (const std::exception &e) {
            // 这里就不重复握手了，如果异常表示之前握手逻辑还是有问题
            noteSendFailure(e);
        }
        return sentAny;
    }


    void Device::cacheSendPacketAndPeerInit(const std::shared_ptr<Peer> &peer, const std::vector<uint8_t> &data) {
        // 保存数据到队列
        peer->queuePacket(data);
        // 子端其他处理
        // if (peer->getIAmInitiator()) {
        sendInitiation(peer);
        // }
    }

    uint32_t Device::createNewIndex(std::shared_ptr<Peer> peer) {
        std::lock_guard<std::mutex> guard(_indexMutex);
        // 随机数分布（均匀的 32 位整数）
        std::uniform_int_distribution<uint32_t> dist;

        uint32_t index;
        int attempts = 0;
        constexpr int MAX_ATTEMPTS = 100;
        // 尝试找到一个未使用的索引
        do {
            index = dist(_rng);
            // 确保索引不为 0（保留值）
            if (index == 0)
                continue;
            // 检查是否已存在
            if (_receiverIndexPeers.find(index) == _receiverIndexPeers.end()) {
                break;
            }
            attempts++;
        } while (attempts < MAX_ATTEMPTS);

        if (attempts >= MAX_ATTEMPTS) {
            // 理论上几乎不可能发生（2^32 的空间）
            throw std::runtime_error("Failed to generate unique index");
        }
        _receiverIndexPeers[index] = std::move(peer);
        return index;
    }

    void Device::removeIndex(const uint32_t index) {
        std::lock_guard<std::mutex> guard(_indexMutex);
        _receiverIndexPeers.erase(index);
        _keypairIndexPeers.erase(index);
    }


    void Device::sendToLocal(const uint8_t *data, const size_t len) const {
        Logs::print_space([&]() { LOG_SOCKET("写入网卡数据 len=%{public}zu", len); });
        write(tunFd, data, len);
    }

    void Device::printStreamLog(
        const std::shared_ptr<Peer> &peer, const MessageType type, const StreamLog::StreamDirection direction,
        const size_t len
    ) const {
        if (!peer) {
            LOG_WARN("printStreamLog: peer 为空，跳过日志");
            return;
        }
        if (!streamLog) {
            return;
        }
        const auto rx = peer->getRxBytes(); // 接收总量
        const auto tx = peer->getTxBytes(); // 发送总量
        const auto now = std::chrono::system_clock::now();
        try {
            streamLog({
                now, peer->getPublicKey(), peer->getIndex(), type, direction, {len, rx, tx},
                true, "成功发送"
            });
        } catch (...) {
            LOG_WARN("[%s] 日志输出异常（已吞掉，日志回调不允许抛出）", LOG_TAG);
        }
    }

    void Device::printStreamLogThrow(
        const std::shared_ptr<Peer> &peer, const MessageType type, const StreamLog::StreamDirection direction,
        const uint64_t len, const std::string &message
    ) const {
        if (!peer) {
            LOG_WARN("printStreamLogThrow: peer 为空，跳过日志");
            return;
        }
        const auto rx = peer->getRxBytes(); // 接收总量
        const auto tx = peer->getTxBytes(); // 发送总量
        const auto now = std::chrono::system_clock::now();
        try {
            streamLog({
                now, peer->getPublicKey(), peer->getIndex(), type, direction, {len, rx, tx},
                false, message
            });
        } catch (...) {
            LOG_WARN("[%s] 日志输出异常（已吞掉，日志回调不允许抛出）", LOG_TAG);
        }
    }

    void Device::reportSocketEvent(const std::string &message) const {
        if (!streamLog) {
            return;
        }
        try {
            streamLog({
                std::chrono::system_clock::now(), PublicKey{}, 0, MessageType::SOCKET_ERROR, StreamLog::SEND,
                {0, 0, 0}, false, message
            });
        } catch (...) {
            LOG_WARN("[%s] Socket事件上报异常（已吞掉）", LOG_TAG);
        }
    }

    void Device::noteSendFailure(const std::exception &e) const {
        const int failures = ++_consecutiveSendFailures;
        LOG_WARN("socket 发送失败(连续%{public}d次)：%{public}s", failures, e.what());
        if (failures >= SEND_FAILURE_REPORT_THRESHOLD) {
            _consecutiveSendFailures.store(0, std::memory_order_release);
            reportSocketEvent(std::string("Socket连续发送失败: ") + e.what());
        }
    }

    // ===== 域名端点重解析（核心自愈，见 tools/peer_domain.h） =====

    void Device::adoptHandshakeSource(const std::shared_ptr<Peer> &peer, const Endpoint &source) {
        const Endpoint current = peer->getEndpoint();
        if (current == source) {
            return;
        }
        // WireGuard 漫游：对端换了来源地址（NAT 映射变化/网络切换）就跟过去。
        // 域名端点同样漫游——在家时路由器经 NAT 回流应答，来源是它的内网地址，数据只有发往
        // 内网地址才通；离开家后内网地址不可达，由重解析把端点恢复为解析结果（见 tools/peer_domain.h）
        peer->updateEndpoint(source);
        LOG_INFO("Peer %{public}zu 端点漫游到握手包来源 %{public}s（原 %{public}s）", peer->getIndex(),
                 source.toIpStr().c_str(), current.toIpStr().c_str());
    }

    void Device::scheduleDomainResolve(const std::shared_ptr<Peer> &peer) {
        if (!peer->hasDomain() || !peer->shouldResolveDomainForStaleHandshake()) {
            return;
        }
        peer->noteDomainResolveIssued();
        LOG_WARN("Peer %{public}zu 握手连续失联，重新解析域名端点 %{public}s", peer->getIndex(),
                 peer->getDomain().c_str());
        enqueueDomainResolve(peer->getPublicKey(), false);
    }

    void Device::enqueueDomainResolve(const PublicKey &publicKey, const bool forceHandshake) {
        {
            std::lock_guard<std::mutex> lock(_domainResolveMutex);
            const auto it = std::find_if(
                _domainResolveQueue.begin(), _domainResolveQueue.end(),
                [&publicKey](const Tools::DomainResolveRequest &request) { return request.key == publicKey; });
            if (it != _domainResolveQueue.end()) {
                it->forceHandshake = it->forceHandshake || forceHandshake;
            } else {
                Tools::DomainResolveRequest request{};
                request.key = publicKey;
                request.forceHandshake = forceHandshake;
                _domainResolveQueue.push_back(request);
            }
        }
        _domainResolveCv.notify_all();
    }

    void Device::loopDomainResolveTask() {
        // 【线程不可逃逸】函数级 catch(...) 兜底：异常时记日志后线程退出，
        // 域名端点退回不自愈的状态（握手仍由心跳线程维持），不影响隧道收发
        try {
            LOG_INFO("开启域名重解析任务");
            while (isRunning.load(std::memory_order_acquire)) {
                Tools::DomainResolveRequest request{};
                {
                    std::unique_lock<std::mutex> lock(_domainResolveMutex);
                    _domainResolveCv.wait(lock, [this] {
                        return !isRunning.load(std::memory_order_acquire) || !_domainResolveQueue.empty();
                    });
                    if (!isRunning.load(std::memory_order_acquire)) {
                        break;
                    }
                    request = _domainResolveQueue.front();
                    _domainResolveQueue.erase(_domainResolveQueue.begin());
                }
                resolvePeerDomain(request.key, request.forceHandshake);
            }
            LOG_INFO("域名重解析任务结束");
        } catch (const std::exception &e) {
            LOG_ERROR("域名重解析任务异常退出：%{public}s", e.what());
        } catch (...) {
            LOG_ERROR("域名重解析任务未知异常退出");
        }
    }

    bool Device::resolvePeerDomain(const PublicKey &publicKey, const bool forceHandshake) {
        std::shared_ptr<Peer> peer;
        {
            std::lock_guard<std::mutex> lock(_peerMutex);
            const auto it = _peers.find(publicKey);
            if (it == _peers.end() || !it->second) {
                return false;
            }
            peer = it->second;
        }
        if (!peer->hasDomain()) {
            return false;
        }
        const Endpoint current = peer->getEndpoint();
        bool changed = false;
        try {
            // 解析 DNS 是每个端点各自配置的：在共享解析器的基础上带上这个端点的配置
            Tools::DomainResolver resolver = domainResolver;
            resolver.dnsServers = peer->getDnsServers();
            Tools::DomainResolveReport report;
            const IPAddress address = Tools::resolvePeerDomain(peer->getDomain(), peer->getDnsPrefer(),
                                                               peer->getDnsScope(), resolver, report);
            // 端点恢复为"解析地址 + 配置的端口"：漫游可能同时换掉地址和端口，
            // 所以端口不能沿用当前端点
            const Endpoint next{address, peer->getConfiguredPort()};
            changed = !(next == current);
            LOG_INFO("Peer %{public}zu 域名 %{public}s 解析为 %{public}s（来源 %{public}s；当前端点 %{public}s）",
                     peer->getIndex(), peer->getDomain().c_str(), next.toIpStr().c_str(), report.source.c_str(),
                     current.toIpStr().c_str());
            for (const auto &other: report.others) {
                // 其余来源给出了不同的地址：多半是系统解析器（或填写的 DNS）的缓存还停在旧地址
                LOG_WARN("Peer %{public}zu 域名 %{public}s 另有来源给出不同地址：%{public}s", peer->getIndex(),
                         peer->getDomain().c_str(), other.c_str());
            }
            for (const auto &failure: report.failures) {
                LOG_INFO("Peer %{public}zu 域名 %{public}s 没有结果的来源：%{public}s", peer->getIndex(),
                         peer->getDomain().c_str(), failure.c_str());
            }
            if (!report.note.empty()) {
                LOG_WARN("Peer %{public}zu 域名 %{public}s：%{public}s", peer->getIndex(), peer->getDomain().c_str(),
                         report.note.c_str());
            }
            if (changed) {
                peer->updateEndpoint(next);
            }
        } catch (const std::exception &e) {
            LOG_WARN("Peer %{public}zu 域名 %{public}s 解析失败：%{public}s", peer->getIndex(),
                     peer->getDomain().c_str(), e.what());
            // 解析失败时端点保持不变（多半仍可用）；宿主提醒要求握手就照样对当前端点握手，
            // 让对端学到当前网络的源地址，不必等握手失联后的判死重握手
            if (forceHandshake) {
                handshakePeer(publicKey);
            }
            return false;
        }
        if (changed || forceHandshake) {
            // 地址变了：立即握手验证新端点；宿主提醒：地址没变也握手，让对端学到新网络的源地址
            handshakePeer(publicKey);
        }
        return changed;
    }

    void Device::applyOfficialTimers(const std::shared_ptr<Peer> &peer) {
        // 官方 zero_key_material（timers.c:105-133）：540s 无新密钥交换 → 清零密钥材料。
        // 清零后 isCanSendData()==false，由持久心跳发送门/下一次数据/启动探测发起新握手
        if (peer->zeroKeyDueReached()) {
            peer->zeroKeyMaterial();
            LOG_WARN("Peer %{public}zu 会话密钥超过 540s 未更新，按官方规则清零（等待新握手）", peer->getIndex());
        }

        const auto outcome = Tools::advanceOfficialTimers(peer->timersSnapshot(), Clock::now());
        if (outcome.actions == Tools::OT_NONE) {
            return;
        }
        peer->applyTimersState(outcome.next);

        if (outcome.actions & Tools::OT_GIVE_UP) {
            // 官方 give-up（timers.c:46-62）：停止重传、清排队包、武装 540s 清零。
            // 重试由下一次非重传触发重新开始（新数据/持久心跳 keep_key_fresh/15s 规则）
            LOG_WARN("Peer %{public}zu 握手重传超过官方上限仍无应答，放弃本轮（清排队包，等待新外发重新触发）",
                     peer->getIndex());
            peer->onRetransmitGiveUp();
        }
        if (outcome.actions & Tools::OT_RETRANSMIT) {
            // 官方 retransmit（timers.c:63-76）：重传握手（重传触发，不清尝试计数）
            try {
                sendInitiation(peer, false, true);
            } catch (const std::exception &e) {
                LOG_WARN("Peer %{public}zu 握手重传未发出（稍后重试）：%{public}s", peer->getIndex(), e.what());
            }
        }
        if (outcome.actions & Tools::OT_NEW_HANDSHAKE) {
            // 官方 new_handshake（timers.c:91-103）：发出数据后 15s 无任何认证回包 → 新握手
            LOG_WARN("Peer %{public}zu 已发出数据但超过 15s 无回包，按官方规则重新握手", peer->getIndex());
            try {
                sendInitiation(peer);
            } catch (const std::exception &e) {
                LOG_WARN("Peer %{public}zu 15s 规则握手未发出（稍后重试）：%{public}s", peer->getIndex(), e.what());
            }
        }
        if (outcome.actions & Tools::OT_PASSIVE_KEEPALIVE) {
            // 官方 passive keepalive（timers.c:79-89）：收到数据 10s 未回包 → 发空包（含 180s 发送门）
            try {
                sendKeepaliveGuarded(peer);
            } catch (const std::exception &e) {
                LOG_WARN("Peer %{public}zu 被动心跳发送失败：%{public}s", peer->getIndex(), e.what());
            }
        }
    }

    void Device::sendKeepaliveGuarded(const std::shared_ptr<Peer> &peer) {
        // 官方 staged 发送门（send.c:386-391）：无会话/发送失效/会话龄超 REJECT_AFTER_TIME(180s)
        // → 不再发心跳，直接重握手（启动探测/持久心跳驱动的无会话连接也走这条）
        if (peer->keepaliveSendRejected()) {
            sendInitiation(peer);
            return;
        }
        encryptPacketAndSendSocket(peer, nullptr, 0); // 心跳包（成功后内部清被动心跳计时）
        // 官方 keep_key_fresh（send.c:130-143）：发出心跳后，计数超限或发起方会话龄超
        // REKEY_AFTER_TIME(120s) → 重握手。keepalive>0 的空闲隧道在服务端重启后靠这条
        // 自动重连——官方 Android 客户端同款机制
        if (peer->keepaliveKeepFreshDue()) {
            sendInitiation(peer);
        }
    }

    uint32_t Device::localPort() const {
        return socket.port();
    }
}; // namespace WireGuard
