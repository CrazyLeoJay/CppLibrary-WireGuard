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

#include "socket_tools.h"

#include <cerrno>
#include <unistd.h>
#include <netinet/in.h>

#include "WGException.h"

namespace WireGuard {
    UDPSocket::UDPSocket(const DNS::IPType &type) : type(type) {
    }

    UDPSocket::~UDPSocket() {
        close();
    }

    int UDPSocket::initSocketStart(const std::shared_ptr<uint32_t> &port,
                                   const std::shared_ptr<IPAddress> &bindAddress) {
        // 与 swapSocketFd/resetSocketFd 互斥（递归锁）：resetSocketFd 持锁调用本函数，
        // _port 的读写统一在 fdOpMutex_ 内
        std::lock_guard<std::recursive_mutex> lock(fdOpMutex_);
        _bind_address = bindAddress;
        // 由于存在socket 被迫中断重新创建的情况，这里要先close 关闭一下之前开启的fd
        close();
        _isFinish.store(false);

        const int newFd = createUdpSocketFd();
        if (newFd == -1) {
            return -1;
        }
        _fd.store(newFd);

        try {
            // 端口稳定策略：始终显式 bind 并记录（未指定端口时由系统分配，记为首次连接端口；
            // 指定端口被占用时退让并改记录）。此前未指定端口则不 bind，端口由内核在首次
            // 发包时临时分配——换一次 fd 就换一个端口，对端记录的本端端点随之失效
            _port = bindStablePort(newFd, port);
        } catch (...) {
            // 绑定失败时清理已创建的fd，防止泄漏（close 会将 _fd 等全部复位）
            close();
            throw;
        }

        // 处理唤醒通道和多路复用实现
        initEpollFd();

        _initialized = true;
        return _fd.load();
    }

    int UDPSocket::createUdpSocketFd() const {
        int socketDomain;
        if (type == DNS::IPV4) {
            socketDomain = AF_INET;
        } else {
            socketDomain = AF_INET6;
        }
        // int socket(int domain, int type, int protocol);
        //  domain：地址族（Address Family）
        //  AF_INET：IPv4
        //  AF_INET6：IPv6
        //  AF_UNIX：本地通信（Unix Domain Socket）
        //  type：套接字类型
        //  SOCK_STREAM：面向连接（TCP）
        //  SOCK_DGRAM：无连接（UDP）
        //  SOCK_RAW：原始套接字
        //  protocol：协议（通常设为 0，由系统根据 type 自动选择）
        //  如 IPPROTO_TCP、IPPROTO_UDP
        const int newFd = socket(socketDomain, SOCK_DGRAM, 0);
        if (newFd == -1) {
            return -1;
        }
        // SO_REUSEADDR：swapSocketFd 在 close 旧 fd 前先 bind 新 fd 到同一端口，
        // 无 REUSEADDR 时配置了监听端口的场景必 EADDRINUSE（新旧并存期）。
        // 所有 socket（初始+换fd）统一设置，Linux UDP 要求两端都设置才能共存。
        {
            int opt = 1;
            if (setsockopt(newFd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
                perror("setsockopt SO_REUSEADDR");
                ::close(newFd);
                return -1;
            }
        }
        if (type == DNS::IPV6) {
            // 2. 允许该 socket 同时接收 IPv4 流量（关闭 IPV6_V6ONLY）
            //    使得 bind 到 :: 后，IPv4 包会被自动映射为 ::ffff:xxx.xxx.xxx.xxx 并接收
            int opt = 0;
            if (setsockopt(newFd, IPPROTO_IPV6, IPV6_V6ONLY, &opt, sizeof(opt)) < 0) {
                perror("setsockopt IPV6_V6ONLY");
                ::close(newFd);
                return -1;
            }
        }
        return newFd;
    }

    int UDPSocket::resetSocketFd() {
        // 与 swapSocketFd 互斥：读线程自愈的全量重建与外部swap并发时，
        // epoll 实例会被重建/关闭替换，swap 的 epoll_ctl 将操作失效实例而误判失败
        std::lock_guard<std::recursive_mutex> lock(fdOpMutex_);
        return initSocketStart(_port, _bind_address);
    }

    int UDPSocket::swapSocketFd() {
        std::lock_guard<std::recursive_mutex> lock(fdOpMutex_);
        if (!_initialized.load() || epoll_fd_ == -1 || _fd.load() == -1) {
            // 未初始化或处于 select 退化模式，无法原地换 fd，走完整重建
            // （递归锁：降级路径复用本函数已持有的互斥）
            return resetSocketFd();
        }
        const int newFd = createUdpSocketFd();
        if (newFd == -1) {
            throw WGException("swapSocketFd: 创建新Socket失败");
        }
        try {
            // 端口稳定：新 fd 绑定到已记录端口（旧 fd 仍持有该端口，SO_REUSEADDR 允许新旧
            // 并存，报文转给后 bind 的新 fd）；已记录端口意外不可用时退让并改记录
            _port = bindStablePort(newFd, _port);
            // 从 epoll 移除旧 fd，挂载新 fd；epoll 实例与唤醒管道保持不变，阻塞中的读线程无感知
            epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, _fd.load(), nullptr);
            epoll_event ev{};
            ev.events = EPOLLIN;
            ev.data.fd = newFd;
            if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, newFd, &ev) == -1) {
                throw WGException("swapSocketFd: 将新Socket挂载epoll失败");
            }
        } catch (...) {
            ::close(newFd);
            throw;
        }
        const int oldFd = _fd.exchange(newFd);
        if (oldFd != -1) {
            ::close(oldFd);
        }
        LOG_SOCKET("swapSocketFd: %d -> %d port=%u", oldFd, newFd, *_port);
        return newFd;
    }

    uint32_t UDPSocket::port() const {
        std::lock_guard<std::recursive_mutex> lock(fdOpMutex_);
        return _port ? *_port : 0;
    }

    ssize_t UDPSocket::read(char *buf, size_t len, Endpoint &endpoint) {
        if (!_initialized) {
            LOG_WARN("socket 未初始化");
            throw WGException(WGErrType::SOCKET_CLOSE_SING);
        }
        if (!isRunning()) {
            throw WGException(WGErrType::SOCKET_CLOSE_SING);
        }
        if (_fd.load() == -1) {
            throw WGException(WGErrType::SOCKET_CLOSE_SING);
        }
        if (epoll_fd_ != -1) {
            return read_epoll(buf, len, endpoint);
        } else {
            return read_select(buf, len, endpoint);
        }
    }

    ssize_t UDPSocket::write(const void *buf, const size_t len, const Endpoint &endpoint) const {
        if (!_initialized) {
            throw WGException("还未初始化");
        }
        if (_fd < 0) {
            throw WGException("套接字还未创建");
        }
        if (!buf) {
            throw WGException("数据不存在");
        }
        // 0 端口保留，不能用于通信（sendto 使用端口 0 通常会报 EINVAL）
        if (endpoint.port <= 0 || endpoint.port > 65535) {
            throw WGException("端口号不合法：port=%d", endpoint.port);
        }

        ssize_t ret;
        if (type == DNS::IPV4) {
            sockaddr_in addr{};
            memset(&addr, 0, sizeof(addr)); // 清零
            addr.sin_family = AF_INET;
            addr.sin_port = htons(endpoint.port);
            addr.sin_addr.s_addr = endpoint.address.ip.ipv4;
            ret = sendto(_fd.load(), buf, len, 0, reinterpret_cast<sockaddr *>(&addr), sizeof(sockaddr_in));
        } else {
            sockaddr_in6 addr{};
            memset(&addr, 0, sizeof(addr)); // 清零
            addr.sin6_family = AF_INET6;
            addr.sin6_port = htons(endpoint.port);
            
            if (endpoint.address.family == IPAddress::IPv4) {
                addr.sin6_addr.s6_addr[0] = 0;
                addr.sin6_addr.s6_addr[1] = 0;
                addr.sin6_addr.s6_addr[2] = 0;
                addr.sin6_addr.s6_addr[3] = 0;
                addr.sin6_addr.s6_addr[4] = 0;
                addr.sin6_addr.s6_addr[5] = 0;
                addr.sin6_addr.s6_addr[6] = 0;
                addr.sin6_addr.s6_addr[7] = 0;
                addr.sin6_addr.s6_addr[8] = 0;
                addr.sin6_addr.s6_addr[9] = 0;
                addr.sin6_addr.s6_addr[10] = 0xFF;
                addr.sin6_addr.s6_addr[11] = 0xFF;
                std::memcpy(addr.sin6_addr.s6_addr + 12, &endpoint.address.ip.ipv4, 4);
            } else {
                std::memcpy(&addr.sin6_addr, endpoint.address.ip.ipv6, 16);
            }
            ret = sendto(_fd.load(), buf, len, 0, reinterpret_cast<sockaddr *>(&addr), sizeof(sockaddr_in6));
        }
        if (ret != len) {
            std::string error;
            error += std::to_string(errno);
            throw WGException(
                "Socket发送异常：ret=%d len=%d sendto failed: %s(%s)", ret, len, strerror(errno), error.c_str()
            );
        }
        return ret;
    }

    bool UDPSocket::isRunning() const {
        return !_isFinish.load();
    }

    void UDPSocket::close() {
        if (_isFinish.load() == true) {
            LOG_INFO("Socket早已关闭 %{public}s", _isFinish.load()?"true":"false");
            return;
        }
        LOG_INFO("Socket关闭 ");
        if (wakeup_pipe_[1] != -1) {
            // 管道写入唤醒包
            LOG_DEBUG("socket wakeUp write");
            char wake = 1;
            ::write(wakeup_pipe_[1], &wake, 1);
        }

        if (_fd != -1) {
            ::close(_fd.load());
            _fd.store(-1);
        }

        if (epoll_fd_ != -1) {
            ::close(epoll_fd_);
            epoll_fd_ = -1;
        }
        // 关闭唤醒通道
        for (int &i: wakeup_pipe_) {
            if (i != -1) {
                ::close(i);
                i = -1;
            }
        }
        _initialized = false;
        _isFinish = true;
        LOG_DEBUG("socket close finish");
    }

    int UDPSocket::bindPort(const int fd, const std::shared_ptr<IPAddress> &bindHost, const uint32_t port) const {
        if (type == DNS::IPV4) {
            sockaddr_in addr{};
            addr.sin_family = AF_INET;
            addr.sin_port = htons(static_cast<uint16_t>(port));

            if (bindHost && bindHost->family == IPAddress::IPv4) {
                addr.sin_addr.s_addr = bindHost->ip.ipv4;
            } else {
                addr.sin_addr.s_addr = htonl(INADDR_ANY);
            }
            if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
                return errno;
            }
            return 0;
        }
        sockaddr_in6 addr{};
        addr.sin6_family = AF_INET6;
        addr.sin6_port = htons(static_cast<uint16_t>(port));

        if (bindHost && bindHost->family == IPAddress::IPv6) {
            memcpy(&addr.sin6_addr, bindHost->ip.ipv6, sizeof(bindHost->ip.ipv6));
        } else {
            addr.sin6_addr = in6addr_any;
        }
        if (::bind(fd, reinterpret_cast<sockaddr *>(&addr), sizeof(addr)) < 0) {
            return errno;
        }
        return 0;
    }

    std::shared_ptr<uint32_t> UDPSocket::bindStablePort(const int fd, const std::shared_ptr<uint32_t> &preferred) {
        const bool hasPreferred = preferred && *preferred > 0 && *preferred <= 65535;
        if (hasPreferred) {
            const int err = bindPort(fd, _bind_address, *preferred);
            if (err == 0) {
                return preferred;
            }
            // 只有端口被占用才退让；其它绑定错误（绑定地址不可用、无权限等）照旧抛出
            if (err != EADDRINUSE) {
                throw WGException("绑定到端口异常: %d", *preferred);
            }
        }
        // 未指定端口，或指定端口被占用：由系统分配端口，并记为新的稳定端口
        const int err = bindPort(fd, _bind_address, 0);
        if (err != 0) {
            throw WGException("绑定到端口异常: errno=%d", err);
        }
        const auto actual = std::make_shared<uint32_t>(localPort(fd));
        if (hasPreferred) {
            LOG_WARN("监听端口 %{public}u 被占用，切换到 %{public}u 并记录", *preferred, *actual);
        }
        return actual;
    }

    uint32_t UDPSocket::localPort(const int fd) const {
        if (type == DNS::IPV4) {
            sockaddr_in addr{};
            socklen_t len = sizeof(addr);
            if (::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) < 0) {
                throw WGException("获取绑定端口异常: errno=%d", errno);
            }
            return ntohs(addr.sin_port);
        }
        sockaddr_in6 addr{};
        socklen_t len = sizeof(addr);
        if (::getsockname(fd, reinterpret_cast<sockaddr *>(&addr), &len) < 0) {
            throw WGException("获取绑定端口异常: errno=%d", errno);
        }
        return ntohs(addr.sin6_port);
    }

    void UDPSocket::initEpollFd() {
        // 通过 pipe(int fd[2]) 创建一个单向通信通道：
        // fd[0]：读端
        // fd[1]：写端
        if (pipe(wakeup_pipe_) != 0) {
            close();
            throw WGException("创建唤醒管道异常");
        }

        // 增加 epoll 多路复用方式获取数据
        epoll_fd_ = epoll_create1(EPOLL_CLOEXEC);
        if (epoll_fd_ == -1) {
            // 如果 epoll_fd 创建失败，使用 select 方式多路复用
            return;
        }

        epoll_event ev{};
        ev.events = EPOLLIN;
        ev.data.fd = _fd.load();
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, _fd.load(), &ev) == -1) {
            close();
            throw WGException("将 socketFd 添加入 epoll 失败");
        }

        // 将唤醒管道添加入 epoll
        ev.data.fd = wakeup_pipe_[0];
        if (epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, wakeup_pipe_[0], &ev) == -1) {
            close();
            throw WGException("将 wakeup_pip 添加入 epoll 失败");
        }
    }

    ssize_t UDPSocket::read_select(char *buf, size_t len, Endpoint &endpoint) const {
        const int fd = _fd.load();
        const int wakeup_fd = wakeup_pipe_[0];

        if (fd == -1) {
            return -2;
        }

        while (true) {
            // 使用 IO 多路复用，防止
            fd_set read_fds;
            // 清空 fd_set 集合（必须初始化；select会修改集合，EINTR重试时须重新填充）
            FD_ZERO(&read_fds);

            // 获取最大的fd
            int max_fd = fd;
            // 将 UDP socket 文件描述符加入监听集合
            FD_SET(fd, &read_fds);

            if (wakeup_fd != -1) {
                if (max_fd < wakeup_fd) {
                    max_fd = wakeup_fd;
                }
                // 将自管道的读端（wakeup_pipe_[0]）也加入监听集合，
                // 这样当有停止信号写入管道时，select 会立即返回
                FD_SET(wakeup_fd, &read_fds);
            }

            // 调用 select 阻塞等待，直到以下任 一 情况发生：
            //   - UDP socket 有数据可读
            //   - 自管道有数据可读（即收到停止信号）
            //   - 发生错误
            //   - 500ms 超时（唤醒丢失时的兜底自查，见 read_epoll 同款处理）
            timeval waitTv{};
            waitTv.tv_sec = 0;
            waitTv.tv_usec = 500000;
            const int activeFd = ::select(max_fd + 1, &read_fds, nullptr, nullptr, &waitTv);
            // 如果 select 返回负值，说明发生错误（如被信号中断等）
            if (activeFd < 0) {
                if (errno == EINTR) {
                    // 被信号打断不属于错误，重试等待（此前误返回-2导致读线程被当成正常关闭退出）
                    continue;
                }
                return -2;
            }
            if (activeFd == 0) {
                // 超时无事件：唤醒字节丢失时在此自查 socket 关闭标记（见 read_epoll 同款处理）
                if (!isRunning()) {
                    return -2;
                }
                continue;
            }

            // 检查是否是自管道可读（即收到了停止信号）
            if (wakeup_fd != -1 && FD_ISSET(wakeup_fd, &read_fds)) {
                pip_read_wake();
                return -2;
            }

            // 如果不是停止信号，那么应该是 socket 数据
            if (_fd.load() != -1 && FD_ISSET(fd, &read_fds)) {
                return pip_read_socket(buf, len, endpoint);
            }
            return -2;
        }
    }

    ssize_t UDPSocket::read_epoll(char *buf, size_t len, Endpoint &endpoint) {
        while (true) {
            // 500ms 有界等待：唤醒字节仍负责即时退出。若唤醒丢失（自愈重建 socket 与
            // close 并发的窗口），最迟 500ms 后在此自查 socket 关闭标记——已 close 则
            // 返回 -2 退出，close() 的 join 不会永久挂死
            const int nfds = epoll_wait(epoll_fd_, events, MAX_EVENTS, 500);
            if (nfds == 0) {
                if (!isRunning()) {
                    return -2;
                }
                continue; // 超时无事件：继续等待
            }
            if (nfds == -1) {
                if (errno == EINTR) {
                    // 被信号打断不属于错误，重试等待（此前误返回-2导致读线程被当成正常关闭退出）
                    continue;
                }
                return -2;
            }
            for (int i = 0; i < nfds; ++i) {
                const int fd = events[i].data.fd;
                if (fd == _fd.load()) {
                    return pip_read_socket(buf, len, endpoint);
                } else if (fd == wakeup_pipe_[0]) {
                    pip_read_wake();
                    return -2;
                }
            }
            return -2;
        }
    }

    void UDPSocket::pip_read_wake() const {
        // 从管道读取一个字节（必须读走，否则下次 select 仍会触发）
        char dummy[64]; // 一次多读，减少系统调用
        ::read(wakeup_pipe_[0], &dummy, sizeof(dummy));
        // 抛出异常，表示管道正常关闭
        throw WGException(WGErrType::SOCKET_CLOSE_SING);
    }

    ssize_t UDPSocket::pip_read_socket(char *buf, size_t len, Endpoint &endpoint) const {
            ssize_t ret;
            if (type == DNS::IPV4) {
                sockaddr_in addr{};
                socklen_t addrLen = sizeof(addr);
                ret = recvfrom(_fd.load(), buf, len, 0, reinterpret_cast<struct sockaddr *>(&addr), &addrLen);
                if (ret < 0) {
                    return -1;
                }
                endpoint.port = ntohs(addr.sin_port);
                endpoint.address.family = IPAddress::IPv4;
                endpoint.address.ip.ipv4 = addr.sin_addr.s_addr;
            } else {
                sockaddr_in6 addr{};
                socklen_t addrLen = sizeof(addr);
                ret = recvfrom(_fd.load(), buf, len, 0, reinterpret_cast<struct sockaddr *>(&addr), &addrLen);
                if (ret < 0) {
                    return -1;
                }
                endpoint.port = ntohs(addr.sin6_port);
                
                if (IN6_IS_ADDR_V4MAPPED(&addr.sin6_addr)) {
                    endpoint.address.family = IPAddress::IPv4;
                    endpoint.address.ip.ipv4 = *reinterpret_cast<const uint32_t *>(addr.sin6_addr.s6_addr + 12);
                } else {
                    endpoint.address.family = IPAddress::IPv6;
                    memcpy(endpoint.address.ip.ipv6, &addr.sin6_addr, sizeof(addr.sin6_addr));
                }
            }
            return ret;
        }
} // WireGuard
