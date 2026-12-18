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
 * Created by Leojay on 2026/4/22.
 *
 * @author leojay`fu
 * @email crazyleojay@163.com
 * @url https://github.com/CrazyLeoJay
 */

#ifndef WG_MAIN_WG_DNS_H
#define WG_MAIN_WG_DNS_H
#include "conf_file.h"
#include "entity.h"

namespace WireGuard {
    namespace DNS {
        enum IPType {
            IPV4 = 4,
            IPV6 = 6,
        };

        /**
         * @return 将域名解析成ip地址，优先解析IPv4，如果IPv4解析失败则尝试IPv6
         */
        IPAddress readDomainToIp(const std::string &domain, const IPType &type = IPV4);

        /**
         * @return 将域名解析成所有可用的ip地址（包括IPv4和IPv6）
         */
        std::vector<IPAddress> readDomainToIpAll(const std::string &domain);

        /**
         * @return 将域名优先解析为IPv4，如果失败则解析为IPv6
         */
        IPAddress readDomainToIpPreferIpv4(const std::string &domain);

        /** 记录类型：A=1、NS=2、CNAME=5、AAAA=28 */
        enum class RecordType : uint8_t {
            A = 1,
            NS = 2,
            CNAME = 5,
            AAAA = 28,
        };

        /**
         * DNS 资源记录（应答、授权、附加段中的一条）
         */
        struct DnsRecord {
            std::string name; // 属主名：小写、不带结尾点
            uint16_t type = 0;
            uint16_t klass = 0;
            uint32_t ttl = 0;
            IPAddress address; // A/AAAA 记录的地址
            bool hasAddress = false; // 该记录是长度合法的 A/AAAA 记录
            std::string target; // CNAME/NS 记录的目标名：小写、不带结尾点；读不出来时为空
        };

        /**
         * 解析后的 DNS 应答
         */
        struct DnsMessage {
            bool isResponse = false; // QR
            bool authoritativeAnswer = false; // AA：应答来自权威服务器（它管这个域名所在的 zone）
            bool recursionAvailable = false; // RA：对方支持递归，是台可以替别人查域名的解析器
            bool truncation = false; // TC：报文被截断
            uint8_t rcode = 0; // 0=成功，3=域名不存在
            std::vector<DnsRecord> answers;
            std::vector<DnsRecord> authority;
            std::vector<DnsRecord> additional;
        };

        /**
         * 构建标准UDP DNS查询报文（RFC1035）
         *
         * @param queryId 事务ID
         * @param domain 待解析域名
         * @param qtype 查询类型：1=A(IPv4) 2=NS 28=AAAA(IPv6)
         * @param recursionDesired 是否请求对方递归（RD）；向权威服务器查询时传 false
         */
        std::vector<uint8_t> buildDnsQuery(uint16_t queryId, const std::string &domain, uint16_t qtype,
                                           bool recursionDesired = true);

        /**
         * 解析DNS响应报文的全部三段记录（支持名称压缩）
         *
         * @param response 响应报文
         * @param queryId 期望的事务ID（不匹配返回false）
         * @param out 解析结果；应答里读不出的目标名（畸形CNAME/NS）留空，不因此判失败
         * @return true=是该查询的响应且报文结构完整
         */
        bool parseDnsMessage(const std::vector<uint8_t> &response, uint16_t queryId, DnsMessage &out);

        /**
         * 解析DNS响应报文，提取第一条匹配qtype的A/AAAA记录
         *
         * @param response 响应报文
         * @param queryId 期望的事务ID（不匹配返回false）
         * @param qtype 期望的记录类型
         * @param out 解析出的地址（网络字节序）
         * @return true=解析成功
         */
        bool parseDnsResponse(const std::vector<uint8_t> &response, uint16_t queryId, uint16_t qtype, IPAddress &out);

        /**
         * 向一台DNS服务器发一次UDP查询并返回应答（不经过系统解析器与系统DNS缓存）
         *
         * 查询用的socket绑定到物理网络：VPN已起时默认路由指向隧道，不绑定的话隧道不通时查询发不出去。
         * 超时窗口内重发一次，防单包丢失。
         *
         * @param name 待查询的域名
         * @param qtype 查询类型：1=A 2=NS 28=AAAA
         * @param server DNS 服务器：IPv4/IPv6 地址或域名。域名由系统解析器转成地址，可能得到多个，
         *              逐个尝试（时间预算按个数均分）
         * @param recursionDesired 是否请求对方递归
         * @param timeoutMs 总等待时间（毫秒）
         * @throws 地址无效、全部地址都不应答、发送失败、应答被截断抛出异常
         */
        DnsMessage queryDnsServer(const std::string &name, uint16_t qtype, const std::string &server,
                                  bool recursionDesired, int timeoutMs);

        /**
         * 直接向指定DNS服务器发起查询（不经过系统解析器）
         *
         * 场景：部分路由器DNS会对自家DDNS域名返回NAT硬回流的内网IP，
         * 系统解析器随之拿到内网地址。此函数直接向公网DNS查询A/AAAA记录获取公网解析结果。
         *
         * @param domain 待解析域名
         * @param type IPV4/IPV6
         * @param dnsServer DNS服务器地址（如 223.5.5.5，可以是IPv6，也可以是域名如 dns.alidns.com）
         * @throws 解析失败或网络超时抛出异常
         */
        IPAddress readDomainToIpFromDnsServer(const std::string &domain, const IPType &type,
                                              const std::string &dnsServer);
    }
} // WireGuardTools

#endif //WG_MAIN_WG_DNS_H
