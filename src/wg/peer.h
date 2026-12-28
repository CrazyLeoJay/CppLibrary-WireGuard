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
// Created on 2026/3/18.
// @author leojay`fu
//
// Node APIs are not fully supported. To solve the compilation error of the interface cannot be found,
// please include "napi/native_api.h".

#ifndef WIREGUARD_PEER_H
#define WIREGUARD_PEER_H

#include "WGException.h"
#include "crypto/nonce.h"
#include "keypair.h"
#include "entity.h"
#include "tools/peer_domain.h"
#include "tools/peer_stale.h"
#include <condition_variable>
#include <queue>
#include <random>
#include <stdint.h>
#include "version.h"

namespace WireGuard {
    /**
     * @brief Peer 类 - 管理单个 WireGuard 对等体的所有状态和操作
     *
     * Peer 是 WireGuard 协议的核心组件，每个 Peer 代表一个远程的 WireGuard 节点。
     * 主要职责：
     * 1. 维护与远程节点的握手状态
     * 2. 管理多个密钥对（当前、下一个、历史）
     * 3. 加密和解密数据包
     * 4. 维护连接状态（端点、保活、超时）
     * 5. 管理待发送的数据包队列
     */
    class Peer final {
    public:
        Peer(size_t index, const ContentKey &content_key, const PeerConfig &config);

        ~Peer();

    protected:
        const size_t index;
        const ContentKey &content_key;
        // 按值持有：Device 不保存 DeviceRegisterConfig.peers，引用会在调用方的配置对象
        // 销毁后悬空（public_key、keepaliveInterval、pre_shared_key 等一直在被读取）
        const PeerConfig config;

        bool initialized = false;
        mutable std::mutex handshakeMutex_;
        // 握手请求发出结果（已发出/未发出）的通知：读线程处理握手响应、Cookie 应答前等待在途握手请求落地
        mutable std::condition_variable handshakeOutcomeCv_;
        mutable std::mutex mutex_;
        Endpoint endpoint;
        std::atomic<bool> iAmInitiator{true};

        // ========== 握手和密钥管理 ==========
        // T noise;        // 当前握手状态机
        Noise::NOISESend noiseSend{}; // 发送端 noise协议
        Noise::NOISEReceive noiseReceive{}; // 接收端 Noise

        KeyPairs keyPairs_; // 密钥对管理器（当前、下一个、历史密钥对）


        // ========== 时间戳（用于超时和保活检测） ==========
        // 这里会给一些时间的初始值减去一些时间，防止因为时间戳，导致初始信息无法发出
        TimePoint lastSentHandshake_{Clock::now() - std::chrono::seconds(30)}; // 最后一次发送握手消息的时间
        // 最近一次"握手请求已构造"的时刻；time_point() 表示没有在途的握手构造。
        // 只用于拦截并发重复发起（见 createHandshakeInitiation），不参与发送限频
        TimePoint lastCreatedHandshake_{}; // 最后一次构造握手消息的时间（在途拦截）

        /** 是否有握手请求在途（已构造、尚未确认是否发出）。调用方须持有 handshakeMutex_ */
        bool isHandshakeInitiationInFlightUnlocked() const;
        TimePoint lastReceivedHandshake_{Clock::now() - std::chrono::seconds(30)}; // 最后一次接收握手消息的时间
        TimePoint lastDataSent_{Clock::now()}; // 最后一次发送数据的时间
        TimePoint lastDataReceived_{Clock::now()}; // 最后一次接收数据的时间
        TimePoint lastKeepaliveSent_{Clock::now() - std::chrono::seconds(100)}; // 最后一次发送 Keepalive 的时间

        // ========== 官方握手维护定时器（内核 timers.c 的轮询等价，规则见 tools/peer_stale.h） ==========
        // 到期时刻由事件钩子武装（onXxx），心跳线程每轮 timersSnapshot → advanceOfficialTimers 裁决。
        // 全部转移在 timersMutex_ 下成对读写
        mutable std::mutex timersMutex_;
        TimePoint retransmitDue_{TimePoint{}}; // 重传定时器到期；epoch0=未武装
        TimePoint newHandshakeDue_{TimePoint{}}; // 15s 新握手定时器到期；epoch0=未武装
        TimePoint passiveKeepaliveDue_{TimePoint{}}; // 被动心跳定时器到期；epoch0=未武装
        TimePoint zeroKeyDue_{TimePoint{}}; // 540s 密钥清零定时器到期；epoch0=未武装
        bool needAnotherKeepalive_{false}; // 被动心跳期间又收到数据：发完顺延一轮
        bool sentLastminuteHandshake_{false}; // 收到数据侧"最后一分钟握手"（165s，一次性）
        bool initialProbeDone_{false}; // 官方 device up 探测（启动心跳）只做一次
        std::mt19937 jitterRng_{}; // 官方握手定时器 0~333ms 抖动（构造时以随机设备播种）

        // ========== 状态标志 ==========
        std::atomic<int> handshakeAttempts_{0}; // 握手尝试次数（原子操作）

        // ========== 统计信息 ==========
        uint64_t txBytes_ = 0; // 累计发送字节数
        uint64_t rxBytes_ = 0; // 累计接收字节数

        // ========== 数据包队列 ==========
        std::queue<std::vector<uint8_t> > stagedPackets_; // 等待握手完成后发送的数据包队列

        // ========== 域名端点重解析（核心自愈，见 tools/peer_domain.h） ==========
        mutable std::mutex domainMutex_;
        Tools::DomainResolvePolicy domainResolvePolicy_{};

    public:
        /**
         * 初始化参数
         */
        void init();

        // 发送端
        /**
         * @brief 创建握手 Initiation 消息（主动发起连接）
         *
         * 用途：作为发起方时，创建第一个握手消息发送给远程 Peer
         * 这是 WireGuard 握手的第一个消息（类型 1）
         *
         * 使用clientConfig 获取本地公钥和私钥
         * 上一个握手请求尚在发出过程中（已构造、未确认是否发出）时同样抛出异常，
         * 避免并发重复发起。
         * @return bool 成功返回 true，失败返回 false
         */
        MessageInitiation createHandshakeInitiation(const uint32_t &senderIndex, const bool &force = false);

        /**
         * 标记握手发起包"已成功发出"：更新限速时刻并将会话状态置为等待握手响应。
         * 必须在 socket.write 成功后调用；失败路径不调用，旧会话保持可用。
         */
        void markHandshakeSent();

        /**
         * 标记握手发起包"最终没有发出"（空端点被跳过 / socket.write 失败）：
         * 解除在途拦截，下一次发起不必等待，也不占用限速窗口。
         */
        void markHandshakeNotSent();

        /**
         * 等待在途的握手请求落地（已发出或确认没有发出），读线程在处理握手响应/Cookie 应答前调用。
         * 握手包从 socket.write 发出到 markHandshakeSent 之间，对端的应答可能已经到达读线程
         * （sendto 唤醒对端后发送线程常被抢占）；此时直接按状态校验会把应答丢弃，只能再等一个
         * 限频窗口重试。最多等待 200ms。
         * @return true = 已无在途握手请求；false = 等待超时（调用方按原状态处理）
         */
        bool awaitHandshakeInitiationOutcome() const;

        /**
         * 验证握手响应是否合法 不合法会抛出异常需要处理
         *
         * @param msg 握手消息
         * @Throw
         */
        void verifyHandshakeInitiationResponse(const MessageResponse &msg);

        uint32_t getKeepaliveInterval() const;

    public:
        // 接收端
        /**
         * 作为服务端时，远程客户端发来握手请求进行处理。
         * 验证并解密 Initiation 消息，提取远程节点的静态公钥
         *
         * @param msg 握手信息
         * @return 是否匹配
         */
        bool handleHandshakeInitiation(const MessageInitiation &msg);

        /**
         * @brief 创建握手 Response 消息（响应远程节点）
         *
         * @param senderIndex 消息的 senderIndex
         * @return bool 成功返回 true，失败返回 false
         */
        MessageResponse createHandshakeResponse(const uint32_t &senderIndex);

        /**
         * @param msg cookie 消息
         */
        void handleCookie(const MessageCookie &msg) const;

    public:
        PublicKey getPublicKey() const { return config.public_key; }
        size_t getIndex() const { return index; }
        bool getIAmInitiator() const { return iAmInitiator.load(std::memory_order_acquire); }
        void setIAmInitiator(bool value) { iAmInitiator.store(value, std::memory_order_release); }

        std::vector<IpAddressArea> getAllowedIps() const { return config.allowedIps; }

        /**
         * @brief 获取 Peer 的网络端点
         *
         * @return Endpoint 当前端点
         */
        Endpoint getEndpoint() const;

        void updateEndpoint(Endpoint ep);

        /**
         * 是否可以发送数据
         * @return 是否可以发送数据
         */
        bool isCanSendData();

        /**
         * 当间隔时间获取为0时，不发送心跳包
         *
         * @return 是否可以发送心跳包
         */
        bool canSendHeartbeatPacket() const;

        /**
         * 更新发送心跳包的时间为当前时间
         */
        void updateHeartbeatPacketSendTime();

        /**
         * @return  返回还需要等待的心跳时间
         */
        std::chrono::milliseconds heartbeatPacketSendWaitTime() const;

        // ===== 官方定时器事件钩子（对齐内核 timers.c 各事件；详见 tools/peer_stale.h） =====

        /** 握手请求已发出（markHandshakeSent 内部调用）：武装重传定时器 REKEY_TIMEOUT+jitter，清被动心跳 */
        void onHandshakeSent();

        /** 握手完成（收到响应并建立会话）：停重传、尝试计数清零、复位"最后一分钟握手" */
        void onHandshakeComplete();

        /** 真实数据已发出（不含心跳/握手）：武装 15s 新握手定时器（未武装时），清被动心跳 */
        void onRealDataSent();

        /** 心跳包已发出：清被动心跳 */
        void onKeepaliveSent();

        /** 收到任何认证包（握手/心跳/数据）：清 15s 新握手定时器，刷新持久心跳计时基准 */
        void onAnyAuthenticatedReceived();

        /** 收到真实数据（不含心跳）：武装被动心跳 10s（已在途则记顺延标记），并清 15s 定时器 */
        void onRealDataReceived();

        /** 新会话已派生（beginSession）：武装 540s 密钥清零定时器 */
        void onSessionDerived();

        /** 握手重传放弃（官方 give-up）：停重传与被动心跳，武装 540s 清零，清排队包 */
        void onRetransmitGiveUp();

        /** 官方 zero_key_material：清握手状态机与全部密钥材料（540s 到期） */
        void zeroKeyMaterial();

        /** @return 540s 密钥清零定时器是否已到期（已武装且到时） */
        bool zeroKeyDueReached() const;

        // ===== 官方 keepalive 发送门（内核 send.c：staged 发送门 + keep_key_fresh） =====

        /** 无会话/发送失效/会话龄超 REJECT_AFTER_TIME：不再发心跳，直接重握手 */
        bool keepaliveSendRejected() const;

        /** 当前没有任何会话密钥（从未连接/官方 540s 清零后）：心跳线程据此自由补发握手 */
        bool hasNoSessionKeypair() const;

        /** 官方 keep_key_fresh：计数超限，或发起方会话龄超 REKEY_AFTER_TIME → 发出心跳后重握手 */
        bool keepaliveKeepFreshDue() const;

        /** 官方收到数据侧"最后一分钟握手"（165s，一次性；onHandshakeComplete 复位）。命中返回 true 并置位 */
        bool consumeLastminuteHandshake();

        /** 非重传触发的握手发起（官方 send_queued_handshake_initiation(!is_retry)）：尝试计数清零 */
        void resetHandshakeAttempts();

        /** 官方 give-up 时清空排队包（wg_packet_purge_staged_packets） */
        void purgeStagedPackets();

        // ===== 官方定时器快照（心跳线程轮询用，见 tools/peer_stale.h） =====

        Tools::OfficialTimerState timersSnapshot() const;

        void applyTimersState(const Tools::OfficialTimerState &state);

        /** @return 最近一个已武装定时器的剩余等待；无武装定时器返回 -1 */
        std::chrono::milliseconds nextTimerWait() const;

        /** 官方 device up 探测（device.c:54-58 启动心跳）：仅首次返回 true */
        bool consumeInitialProbe();

        /** @return 官方握手定时器抖动：0~REKEY_TIMEOUT_JITTER_MAX_MS 随机毫秒 */
        std::chrono::milliseconds rekeyJitterMs();

        /**
         * 加密数据包为要发送的数据 并且打包为 MessageData 格式
         *
         * @param data 数据
         * @param len 长度
         */
        std::vector<uint8_t> encryptPacketToMessageData(const uint8_t *data, const size_t &len);

        /**
         * @brief 解密数据包
         *
         * 用途：使用当前或历史密钥对解密接收到的 IP 数据包
         * 这是 WireGuard 数据平面（Data Plane）的核心操作
         *
         * 变化时机和条件：
         * - 每次接收数据时调用
         * - 验证认证标签（Poly1305 MAC）
         * - 检查重放攻击（counter 必须递增）
         * - 更新 lastDataReceived_ 时间戳
         * - 如果使用"下一个"密钥成功解密，触发 promoteNextKeypair()
         *
         * 失败场景：
         * - 无有效密钥对
         * - 密钥对接收方向失效
         * - 认证标签验证失败（数据被篡改）
         * - Counter 重复或过期（重放攻击）
         */
        std::vector<uint8_t> decryptPacket(const MessageData *msg, const size_t &len) const;

        /**
         * @brief 开始会话（生成密钥对）
         *
         * 用途：握手完成后，从握手状态机派生出会话密钥对
         * 这是 WireGuard 协议的核心输出，用于后续的数据加密/解密
         *
         * @param iAmInitiator true 表示己方是发起方，false 表示响应方
         * @return std::shared_ptr<Keypair> 生成的密钥对
         *
         * 变化时机和条件：
         * - 握手成功完成后（收到 Response 或发送 Response 后）
         * - 根据角色（发起方/响应方）确定密钥的发送/接收方向
         * - 密钥对包含：发送密钥、接收密钥、密钥索引、创建时间
         */
        std::shared_ptr<KeyPair> beginSession(const bool &iAmInitiator);

        /**
         * @brief 设置新的当前密钥对
         *
         * 用途：将握手生成的新密钥对设置为当前使用密钥
         *
         * @param kp 新的密钥对
         *
         * 变化时机和条件：
         * - 握手完成后立即调用
         * - 替换旧的当前密钥对（但不删除，保留用于解密旧数据）
         * - 开始使用新密钥加密发送数据
         */
        void setCurrentKeypair(std::shared_ptr<KeyPair> kp);


        /**
         * @brief 更新接收统计
         *
         * 用途：累加接收字节数，更新最后接收时间
         * 用于流量统计和超时检测
         *
         * @param bytes 接收的字节数
         *
         * 变化时机和条件：
         * - 每次成功接收并解密数据包后调用
         * - rxBytes_ 累加
         * - lastDataReceived_ 更新时间戳
         */
        void addRxBytes(uint64_t bytes);

        /**
         * @brief 更新发送统计
         *
         * 用途：累加发送字节数，更新最后发送时间
         * 用于流量统计和超时检测
         *
         * @param bytes 发送的字节数
         *
         * 变化时机和条件：
         * - 每次成功发送数据包后调用
         * - txBytes_ 累加
         * - lastDataSent_ 更新时间戳
         */
        void addTxBytes(uint64_t bytes);

        uint64_t getTxBytes() const { return txBytes_; } // 获取累计发送字节数
        uint64_t getRxBytes() const { return rxBytes_; } // 获取累计接收字节数


        /**
         * @brief 检查是否需要重新握手
         *
         * 用途：判断当前密钥对是否过期，需要发起新的握手
         *
         * 变化时机和条件（满足任一即返回 true）：
         * - 无当前密钥对（kp == nullptr）
         * - 密钥对发送方向失效（!kp->sending.isValid）
         * - 发送数据量超过阈值（REKEY_AFTER_MESSAGES = 2^60）
         * - 密钥对创建时间超过阈值（REKEY_AFTER_TIME = 120 秒）
         * 
         *  @throw 需要重新握手，没有抛出则不需要
         */
        void needsReKey() const;

        /**
         * @brief 获取当前使用的密钥对
         *
         * 用途：获取用于当前数据加密/解密的密钥对
         * WireGuard 支持多个密钥对同时存在（平滑切换）
         *
         * @return std::shared_ptr<Keypair> 当前密钥对，如果无有效密钥返回 nullptr
         *
         * 变化时机：
         * - 会话建立后返回新生成的密钥对
         * - 密钥对过期后可能返回 nullptr 或历史密钥对
         */
        std::shared_ptr<KeyPair> getCurrentKeypair() const;

        /**
         * 握手完成前缓存包的队列上限（每个 Peer 各自计算）：对端长期不可达时出站包只保留
         * 最近的这些，超出丢最旧，防止内存无界增长
         */
        static constexpr size_t kMaxStagedPackets = 256;

        /**
         * @brief 添加待发送的数据包（握手未完成时的缓存）
         *
         * 用途：在握手完成前缓存需要发送的数据包
         * 避免数据丢失，等待握手完成后批量发送
         *
         * @param packet 要缓存的数据包
         *
         * 变化时机和条件：
         * - 需要发送数据但无有效密钥对时
         * - 正在握手过程中
         * - 数据包进入 stagedPackets_ 队列等待
         */
        void queuePacket(std::vector<uint8_t> packet);

        /**
         * @brief 获取并清空待发送的数据包
         *
         * 用途：握手完成后，取出所有缓存的数据包发送
         *
         * @return std::queue<std::vector<uint8_t>> 所有待发送的数据包
         *
         * 变化时机和条件：
         * - 握手成功完成后立即调用
         * - 清空 stagedPackets_ 队列
         * - 返回的队列包含所有等待的数据包
         */
        std::queue<std::vector<uint8_t> > consumeStagedPackets();

        /**
         * 判断当前Peer是否活跃
         * 如果长达2分钟没有收到对端消息，就判定为不活跃。可能已经中断连接
         *
         * @return 是否活跃
         */
        bool isActive() const;

        /**
         * @return 最近一次入站活动（数据/Keepalive/握手收到）的时间，isActive() 的判定依据
         */
        TimePoint lastInboundActivity() const;

        /**
         * @return 最近一次外发活动（数据/握手/Keepalive发出）的时间
         */
        TimePoint lastOutboundActivity() const;

        // ===== 域名端点重解析（核心自愈，见 tools/peer_domain.h） =====

        /** 对端端点由域名解析得到：核心按域名维护端点 */
        bool hasDomain() const { return !config.domain.empty(); }

        const std::string &getDomain() const { return config.domain; }

        DnsPrefer getDnsPrefer() const { return config.dnsPrefer; }

        DnsScope getDnsScope() const { return config.dnsScope; }

        /** 用户为这个域名填写的解析 DNS（按填写顺序）；没有填写时为空 */
        const std::vector<std::string> &getDnsServers() const { return config.dnsServers; }

        /** 配置的端口：重解析恢复端点时与解析地址组合（漫游可能已把端口的值改掉） */
        uint16_t getConfiguredPort() const { return config.endpoint.port; }

        /** 握手请求已成功发出：计入失配统计 */
        void noteHandshakeInitiationSent();

        /** 收到通过校验的握手包：失配清零、重解析退避复位 */
        void noteHandshakeSucceeded();

        /** 握手请求连续失配达到阈值且已过重解析间隔 */
        bool shouldResolveDomainForStaleHandshake() const;

        /** 重解析已发起：记录时刻并退避 */
        void noteDomainResolveIssued();

        /**
         * 为本端握手请求登记的接收索引能否回收（Device::indexMapClear 用）
         *
         * 对端失联时回收其接收索引，但刚发出的握手请求所登记的索引要留给应答：
         * 失联状态下隧道能否恢复，靠的正是这次握手。
         */
        bool isHandshakeIndexDroppable() const;
    };


    /**
     * @brief Trie 树节点 - 用于 AllowedIPs 路由表
     *
     * 设置默认的根节点 cidr =255 特殊标记
     * 由于 0.0.0.0/0(00000000 0 0 0 ）
     *  和 128.0.0.0 (10000000 0 0 0）
     * 会冲突，这两个节点应该是评级，所以设置要给虚拟点，为父节点，但不参与查询
     *  和 192.0.0.0 (11000000 0 0 0）
     *
     *
     * 实现前缀树（Trie）结构，支持高效的最长前缀匹配查找
     * 每个节点代表一个 IP 前缀，叶子节点或中间节点可以关联到 Peer
     */
    struct TrieNode {
        std::weak_ptr<Peer> peer; ///< 关联的 Peer 弱引用（避免循环引用）
        mutable std::unique_ptr<TrieNode> child[2]; ///< 左右子节点（0 和 1）
        uint32_t cidr = 0; ///< 前缀长度（CIDR 值，如 /24, /32）
        std::vector<uint8_t> bits{}; ///< IP 地址的二进制表示

        /**
         * @brief 默认构造函数
         */
        TrieNode() {
            child[0] = nullptr;
            child[1] = nullptr;
        }

        /**
         * @brief 获取指定 IP 在当前节点的位值（0 或 1）
         *
         * 实际计算的是 当前节点的 child未知， 计算下一位
         * 例如：当前是 192.168.1.1/24
         *      那么根据cird = 24
         *      bitAtByte = 24/8 = 3
         *      bitAtShift = 7 - 24%8 = 7
         *      此方法计算的值为ip的第 3 位（第四个）字节的 第一个（右移动7位，则取左边第1位），即第25位（下标24）的值
         *
         *
         * @param ip IP 地址二进制数组
         * @return uint8_t 位值（0 或 1）
         */
        uint8_t chooseBit(const uint8_t *ip, const size_t len) const {
            if (isRoot()) {
                return 0;
            }
            uint8_t bitAtByte = cidr / 8; ///< 当前位所在的字节索引（0-15）
            uint8_t bitAtShift = 7 - (cidr % 8); ///< 位在字节中的偏移（0-7）
            if (bitAtByte > len) {
                throw WGException("掩码过大！cidr=%d ipLen=%d", cidr, len);
            }
            if (bitAtByte == len)
                return 0;
            return (ip[bitAtByte] >> bitAtShift) & 1;
        }

        /**
         * 判断是否为根节点
         */
        bool isRoot() const { return cidr == 255; }

        /**
         * 设置当前节点为根节点
         * @param family
         */
        void setRoot(IPAddress::Family family) {
            peer = {};
            child[0] = nullptr;
            child[1] = nullptr;
            cidr = 255;

            if (family == IPAddress::IPv4) {
                bits.reserve(4);
                bits.assign(4, 0);
            } else {
                bits.reserve(16);
                bits.assign(16, 0);
            }
        }
    };
} // namespace WireGuard

#endif // WIREGUARD_PEER_H
