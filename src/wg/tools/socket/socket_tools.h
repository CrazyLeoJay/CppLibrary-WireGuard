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
 * Created by Leojay on 2026/7/5.
 *
 * @author leojay`fu
 * @email crazyleojay@163.com
 * @url https://github.com/CrazyLeoJay
 */

#ifndef WG_MAIN_SOCKET_TOOLS_H
#define WG_MAIN_SOCKET_TOOLS_H
#define MAX_WAKEUP_PIP_COUNT 2
#define MAX_EVENTS           2

#include <atomic>
#include <mutex>
#include <sys/socket.h>
#include <sys/epoll.h>

#include "tools/wg_dns.h"

namespace WireGuard {
    class UDPSocket {
    public:
        explicit UDPSocket(const DNS::IPType &type);

        ~UDPSocket();

    private:
        const DNS::IPType type;
        std::shared_ptr<uint32_t> _port{nullptr};
        std::shared_ptr<IPAddress> _bind_address{nullptr};
        mutable std::atomic<int> _fd{-1};
        mutable std::atomic<bool> _initialized{false};
        mutable std::atomic<bool> _isFinish{false};

        int wakeup_pipe_[MAX_WAKEUP_PIP_COUNT]{-1, -1};
        int epoll_fd_ = -1; // epoll 文件描述符

        // epoll 事件数组，这里只监听两个 fd，所以大小为 2 足够
        // 实际应用中可根据需要调整
        epoll_event events[MAX_EVENTS]{};

        /** fd 操作互斥：swapSocketFd（外部换fd）与 resetSocketFd（读线程自愈全量重建，
         *  内部递归调用 initSocketStart）互斥，防止并发操作同一 epoll 实例互相失效；
         *  _port 的读写（bindStablePort/port）也统一在这把锁内 */
        mutable std::recursive_mutex fdOpMutex_{};

    public:
        /**
         * 初始化  UDPSocket 参数和状态，并且创建一个socket
         * 使用参数创建一个 socket
         *
         * 端口稳定策略：始终显式 bind，并记住绑定结果。
         * - port 为空或 0：bind(0) 由系统分配端口，记为首次连接端口
         * - port 指定且可用：绑定该端口并记录
         * - port 指定但被占用（EADDRINUSE）：退让到系统分配端口并改记录
         * 之后的换fd（swapSocketFd）与完整重建（resetSocketFd）都在已记录端口上恢复，
         * 保证本端 UDP 端口稳定——对端凭上次端点即可被动发起握手。
         *
         * @param port 期望绑定的端口（空或0=系统分配）
         * @param bindAddress 指定绑定的地址
         * @return socket fd，创建失败返回 -1
         * @throws WGException bind 失败（EADDRINUSE 以外）或 epoll/唤醒管道初始化失败
         */
        int initSocketStart(const std::shared_ptr<uint32_t> &port = nullptr,
                       const std::shared_ptr<IPAddress> &bindAddress = nullptr);

        /**
         * @return 重置Socket的套接字（完整重建：关闭旧 fd/epoll/唤醒管道后全部新建）
         *
         * 仅允许在 socket 读线程内调用（读线程自愈场景）；
         * 外部线程触发换 fd 请使用 swapSocketFd()，避免关闭正被 epoll_wait 阻塞的实例。
         * 重建后在已记录端口上恢复。
         */
        int resetSocketFd();

        /**
         * 仅替换 UDP socket fd 并重新挂载到现有 epoll（唤醒管道与 epoll 实例保持不变）
         *
         * 供外部线程（如 NAPI 调用方）在进程冻结恢复时换 fd，读线程无感知；
         * epoll/select 退化模式或未初始化时自动降级为 resetSocketFd() 完整重建。
         * 新 fd 绑定到已记录端口（先 bind 新 fd 再关旧 fd，SO_REUSEADDR 允许新旧并存，
         * 报文转给后 bind 的新 fd），端口不因换 fd 而变化。
         *
         * @return 新的 socket fd
         * @throws WGException 创建新 socket 或挂载 epoll 失败
         */
        int swapSocketFd();

        int fd() const { return _fd.load(); }

        /** 当前已绑定并记录的本端端口（尚未初始化返回 0） */
        uint32_t port() const;

        /**
         * 从套接字中读取数据
         *
         * @param buf 缓存区
         * @param len 缓冲区大小
         * @param endpoint 从socket 读取时，记录对端 ip 端口 等信息
         * @return
         */
        ssize_t read(char *buf, size_t len, Endpoint &endpoint);

        /**
         * 通过socket 写入
         *
         * @param buf 写入数据的缓存区
         * @param len 缓冲区长度
         * @param endpoint 写入的节点
         */
        ssize_t write(const void *buf, size_t len, const Endpoint &endpoint) const;

        /**
         * @return socket 是否在运行
         */
        bool isRunning() const;

        void close();

    private:
        /**
         * 按当前 IP 类型创建 UDP socket fd（IPv6 模式下关闭 V6ONLY 以双栈收发）
         *
         * @return 新的 socket fd，失败返回 -1
         */
        int createUdpSocketFd() const;

        /**
         * 把 fd 绑定到指定端口（未指定绑定地址时绑到通配地址）
         *
         * @param fd socket 描述符
         * @param bindHost 绑定地址（空=通配地址）
         * @param port 端口，0=由系统分配
         * @return 0=成功，否则为 bind 失败的 errno
         */
        int bindPort(int fd, const std::shared_ptr<IPAddress> &bindHost, uint32_t port) const;

        /**
         * 绑定到期望端口并记录结果（端口稳定策略，见 initSocketStart）
         *
         * @param preferred 期望端口（空或0=系统分配）
         * @return 实际绑定的端口；之后换fd/重建都在这个端口上恢复
         * @throws WGException bind 失败且不是端口被占用，或取不到系统分配的端口
         */
        std::shared_ptr<uint32_t> bindStablePort(int fd, const std::shared_ptr<uint32_t> &preferred);

        /** 读取 fd 实际绑定的本端端口（按当前 IP 类型解析地址族） */
        uint32_t localPort(int fd) const;

        /**
         * 初始化 epoll 多路复用
         * - 创建 wakeup_pipe_ 通道
         * - 创建 epoll_fd 套接字
         * - 配置通道
         *
         * 主要用于结束阻塞，防止socket read时一直等待。
         */
        void initEpollFd();

        /**
        * select 多路复用方式
        * @param buf
        * @param len
        * @param endpoint
        * @return
        */
        ssize_t read_select(char *buf, size_t len, Endpoint &endpoint) const;

        /**
         * epoll多路复用方式(Linux 支持，更加高效！)
         *
         * @param buf
         * @param len
         * @param endpoint
         * @return
         */
        ssize_t read_epoll(char *buf, size_t len, Endpoint &endpoint);

        /**
         * 唤醒操作退出操作
         */
        void pip_read_wake() const;

        /**
         * 从管道里读取数据
         * @param buf
         * @param len
         * @param endpoint
         * @return
         */
        ssize_t pip_read_socket(char *buf, size_t len, Endpoint &endpoint) const;
    };
} // WireGuard

#endif //WG_MAIN_SOCKET_TOOLS_H
