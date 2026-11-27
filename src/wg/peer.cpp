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
// Created on 2026/4/6.
// @author leojay`fu
//
// Node APIs are not fully supported. To solve the compilation error of the interface cannot be found,
// please include "napi/native_api.h".

#include "peer.h"
#include <algorithm>
#include "WGException.h"
#include "tools/peer_stale.h"

namespace WireGuard {
    // C++14：类内 static constexpr 成员被按引用使用时需要类外定义
    constexpr size_t Peer::kMaxStagedPackets;

    Peer::Peer(size_t index, const ContentKey &content_key, const PeerConfig &config)
        : index(index), content_key(content_key), config(config), endpoint(config.endpoint) {
    }


    Peer::~Peer() = default;

    Endpoint Peer::getEndpoint() const {
        std::lock_guard<std::mutex> guard(handshakeMutex_);
        return endpoint;
    }

    void Peer::updateEndpoint(Endpoint ep) {
        std::lock_guard<std::mutex> lock(handshakeMutex_);
        endpoint = ep;
    }

    bool Peer::isCanSendData() {
        if (iAmInitiator.load(std::memory_order_acquire)) {
            return noiseSend.canSendData();
        } else {
            return noiseReceive.canSendData();
        }
    }

    bool Peer::canSendHeartbeatPacket() const {
        return config.keepaliveInterval > 0;
    }

    void Peer::updateHeartbeatPacketSendTime() { this->lastKeepaliveSent_ = Clock::now(); }

    std::chrono::milliseconds Peer::heartbeatPacketSendWaitTime() const {
        // 计算等待时间
        const auto wait = std::chrono::seconds(config.keepaliveInterval) - (Clock::now() - lastKeepaliveSent_);
        const auto wait_ms = std::chrono::duration_cast<std::chrono::milliseconds>(wait);
        return std::max(wait_ms, std::chrono::milliseconds(0));
    }

    std::vector<uint8_t> Peer::encryptPacketToMessageData(const uint8_t *data, const size_t &len) {
        std::lock_guard<std::mutex> guard(mutex_);
        auto kp = keyPairs_.getCurrent();
        if (!kp || !kp->sending.isValid) {
            throw WGException("密钥失效"); // 无有效密钥或发送方向失效
        }

        // 构造 加密Data 消息
        auto msg = kp->encryptToMessageBytes(data, len);

        addTxBytes(len);
        return msg;
    }

    std::vector<uint8_t> Peer::decryptPacket(const MessageData *msg, const size_t &len) const {
        std::lock_guard<std::mutex> guard(mutex_);
        const auto kp = keyPairs_.getCurrent();
        if (!kp || !kp->sending.isValid) {
            throw WGException("密钥失效"); // 无有效密钥或发送方向失效
        }

        const size_t cipherLen = len - sizeof(MessageData);
        const uint8_t *data = msg->encryptedData;
        const auto nonce = msg->counter;
        std::vector<uint8_t> plaintext;
        kp->decrypt(plaintext, data, cipherLen, nonce);
        return plaintext;
    }

    std::shared_ptr<KeyPair> Peer::beginSession(const bool &iAmInitiator) {
        std::lock_guard<std::mutex> guard(handshakeMutex_);
        // 创建 keyPair
        auto keyPair = iAmInitiator ? noiseSend.makeKeyPair(true) : noiseReceive.makeKeyPair(false);
        // 设置当前Peer的 keyPair
        const auto currentKp = keyPairs_.getCurrent();
        if (currentKp) {
            keyPairs_.setPrevious(currentKp);
        }
        setCurrentKeypair(keyPair);
        return keyPair; // 从握手状态机派生密钥
    }

    void Peer::setCurrentKeypair(std::shared_ptr<KeyPair> kp) {
        std::lock_guard<std::mutex> lock(mutex_);
        LOG_DEBUG("peer 更新KeyPairs");
        keyPairs_.setCurrent(kp);
    }

    void Peer::addRxBytes(uint64_t bytes) {
        rxBytes_ += bytes; // 累加接收字节数
        lastDataReceived_ = Clock::now(); // 更新最后接收时间
    }

    void Peer::addTxBytes(uint64_t bytes) {
        txBytes_ += bytes; // 累加发送字节数
        lastDataSent_ = Clock::now(); // 更新最后发送时间
    }

    void Peer::needsReKey() const {
        std::lock_guard<std::mutex> guard(mutex_);

        const auto kp = keyPairs_.getCurrent();
        if (!kp) {
            throw WGException("当前没有密钥");
        }
        kp->needsReKey(); // 检查密钥对是否过期
    }

    std::shared_ptr<KeyPair> Peer::getCurrentKeypair() const {
        std::lock_guard<std::mutex> guard(mutex_);
        return keyPairs_.getCurrent(); // 从密钥对管理器获取当前密钥
    }

    void Peer::queuePacket(std::vector<uint8_t> packet) {
        std::lock_guard<std::mutex> guard(mutex_);
        // 超出上限丢最旧：对端不可达时握手迟迟不完成，出站包会一直堆在这里，
        // 没有上限则内存随流量无界增长
        while (stagedPackets_.size() >= kMaxStagedPackets) {
            stagedPackets_.pop();
        }
        stagedPackets_.push(std::move(packet)); // 加入等待队列
    }

    std::queue<std::vector<uint8_t> > Peer::consumeStagedPackets() {
        std::lock_guard<std::mutex> guard(mutex_);
        std::queue<std::vector<uint8_t> > result;
        std::swap(stagedPackets_, result); // 交换队列，清空 stagedPackets_
        return result;
    }

    bool Peer::isActive() const {
        return Clock::now() - lastDataReceived_ <= Tools::PEER_STALE_WINDOW;
    }

    TimePoint Peer::lastInboundActivity() const {
        return lastDataReceived_;
    }

    TimePoint Peer::lastOutboundActivity() const {
        const auto latest1 = std::max(lastDataSent_, lastSentHandshake_);
        return std::max(latest1, lastKeepaliveSent_);
    }


    void Peer::init() {
        if (std::all_of(content_key.local_private_key.begin(), content_key.local_private_key.end(), [](uint8_t it) {
            return it == 0;
        })) {
            throw WGException(
                "无效的本地私钥：不能为全零: key=%s",
                crypto::bin32Array2Base64(content_key.local_private_key).c_str()
            );
        }
        if (std::all_of(config.public_key.begin(), config.public_key.end(), [](uint8_t it) { return it == 0; })) {
            throw WGException(
                "无效的Peer公钥：不能为全零: key=%s",
                crypto::bin32Array2Base64(config.public_key).c_str()
            );
        }

        noiseSend.init(content_key.local_private_key, config.public_key);
        noiseReceive.init(content_key.local_private_key);
        if (config.pre_share_key) {
            std::memcpy(noiseSend.pre_shared_key.data(), config.pre_share_key->data(), SYMMETRIC_KEY_LEN);
            std::memcpy(noiseReceive.pre_shared_key.data(), config.pre_share_key->data(), SYMMETRIC_KEY_LEN);
        }
        initialized = true;
    }

    MessageInitiation Peer::createHandshakeInitiation(const uint32_t &senderIndex, const bool &force) {
        std::lock_guard<std::mutex> lock(handshakeMutex_);

        const auto now = Clock::now();
        if (!force) {
            // 如果不是强制，就需要检查间隔时间，防止发送太多
            const auto elapsed = std::chrono::duration_cast<std::chrono::nanoseconds>(now - lastSentHandshake_).count();

            if (elapsed < REKEY_TIMEOUT) {
                throw WGException("创建太频繁"); // 速率限制：防止频繁发送握手（最小间隔 5 秒）
            }
        }

        // 在途拦截：上一个握手请求已构造、但还没确认是否发出，不重复发起。
        // 限速时刻在"发送成功后"才更新（见下），构造与发出之间存在窗口——心跳线程与
        // tun 线程（缓存包触发握手）会同时各发出一个握手请求，对端的两个响应在本端
        // 都无法通过校验，首个握手整体作废。带超时上限：即使某条路径漏掉回执，
        // 最迟一个限频窗口后也能重试。发出成功（markHandshakeSent）或确认没有发出
        // （markHandshakeNotSent）时清除。
        if (isHandshakeInitiationInFlightUnlocked()) {
            throw WGException("握手请求正在发出");
        }
        lastCreatedHandshake_ = now;

        const auto msg = noiseSend.encodeHandshakeInitiation(senderIndex);

        // lastSentHandshake_ 不在此更新：构造≠发出，发送失败不应消耗REKEY限速窗口
        // （否则蜂窝未收敛期失败后还要白等5s才能重试）。发送成功后由 markHandshakeSent 更新。
        ++handshakeAttempts_; // 增加尝试次数
        return msg;
    }

    bool Peer::isHandshakeInitiationInFlightUnlocked() const {
        return Clock::now() - lastCreatedHandshake_ < std::chrono::nanoseconds(REKEY_TIMEOUT);
    }

    bool Peer::awaitHandshakeInitiationOutcome() const {
        std::unique_lock<std::mutex> lock(handshakeMutex_);
        return handshakeOutcomeCv_.wait_for(lock, std::chrono::milliseconds(200),
                                            [this] { return !isHandshakeInitiationInFlightUnlocked(); });
    }

    void Peer::markHandshakeSent() {
        {
            std::lock_guard<std::mutex> lock(handshakeMutex_);
            lastSentHandshake_ = Clock::now();
            lastCreatedHandshake_ = Clock::time_point(); // 已确认发出：之后由 lastSentHandshake_ 限频
            // 会话状态此刻才降级为"等待握手响应"——write 失败路径不会调用本方法，
            // 旧会话（若仍有效）保持可发数据，网络切换瞬断不再废掉健康会话
            noiseSend.markHandshakeInitiationSent();
        }
        handshakeOutcomeCv_.notify_all(); // 锁外通知：等待中的读线程醒来即可拿到锁
    }

    void Peer::markHandshakeNotSent() {
        {
            const std::lock_guard<std::mutex> lock(handshakeMutex_);
            // 握手包没有发出：解除在途拦截；不占用限频窗口（旧会话保持可用）
            lastCreatedHandshake_ = Clock::time_point();
        }
        handshakeOutcomeCv_.notify_all();
    }

    void Peer::verifyHandshakeInitiationResponse(const MessageResponse &msg) {
        // 应答可能先于发送线程的状态标记到达：先等在途的握手请求落地，再按状态校验
        awaitHandshakeInitiationOutcome();
        std::lock_guard<std::mutex> lock(handshakeMutex_);
        noiseSend.verifyHandshakeInitiationResponse(msg);
        lastReceivedHandshake_ = Clock::now();
    }

    uint32_t Peer::getKeepaliveInterval() const {
        return config.keepaliveInterval;
    }

    bool Peer::handleHandshakeInitiation(const MessageInitiation &msg) {
        std::lock_guard<std::mutex> guard(handshakeMutex_);
        noiseReceive.decodeCheckHandshakeInitiation(msg);
        lastReceivedHandshake_ = Clock::now();
        return true;
    }

    MessageResponse Peer::createHandshakeResponse(const uint32_t &senderIndex) {
        std::lock_guard<std::mutex> guard(handshakeMutex_);
        const auto msg = noiseReceive.createHandshakeResponse(senderIndex);
        lastSentHandshake_ = Clock::now(); // 更新最后发送时间
        return msg;
    }

    void Peer::handleCookie(const MessageCookie &msg) const {
        // Cookie 应答同样可能先于发送线程的状态标记到达：先等在途的握手请求落地
        awaitHandshakeInitiationOutcome();
        std::lock_guard<std::mutex> guard(handshakeMutex_);
        noiseSend.decryptCookie(msg);
    }

    // ===== 域名端点重解析（核心自愈，见 tools/peer_domain.h） =====

    void Peer::noteHandshakeInitiationSent() {
        std::lock_guard<std::mutex> lock(domainMutex_);
        domainResolvePolicy_.noteHandshakeSent();
    }

    void Peer::noteHandshakeSucceeded() {
        std::lock_guard<std::mutex> lock(domainMutex_);
        domainResolvePolicy_.noteHandshakeOk();
    }

    bool Peer::shouldResolveDomainForStaleHandshake() const {
        std::lock_guard<std::mutex> lock(domainMutex_);
        return domainResolvePolicy_.shouldResolveForStaleHandshake(Clock::now());
    }

    bool Peer::takeDomainResolveRequest() {
        if (!domainResolveRequested_.exchange(false, std::memory_order_acq_rel)) {
            return false;
        }
        std::lock_guard<std::mutex> lock(domainMutex_);
        return domainResolvePolicy_.shouldResolveForEndpointMismatch(Clock::now());
    }

    void Peer::noteDomainResolveIssued() {
        std::lock_guard<std::mutex> lock(domainMutex_);
        domainResolvePolicy_.noteResolveIssued(Clock::now());
    }
}; // namespace WireGuard
