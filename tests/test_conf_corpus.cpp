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
 * conf 官方格式全场景配置库回归测试
 *
 * 用例文件：tests/resources/configs/（ok_*.conf / fail_*.conf 命名约定）
 * 覆盖矩阵与官方差异说明：tests/resources/configs/README.md
 *
 * 断言规则：
 * - ok_*  ：解析成功 + 官方格式导出成功 + 导出串再解析再导出与首次导出完全一致（round-trip 幂等）
 * - fail_*：解析必须抛 WGException（不允许 std 异常逃逸）
 *
 * 新增用例流程：configs/ 加文件 → 本文件对应清单加一行 → README.md 矩阵加一行 → Docker 全量测试
 */

#include "WGException.h"
#include "gtest/gtest.h"
#include "tools/conf_file.h"

#include <fstream>
#include <iterator>
#include <stdexcept>
#include <string>

namespace {
    // C++14 无 std::filesystem，采用编译期清单（与 configs/ 目录一一对应，README 有对照矩阵）
    const char *const kOkConfigs[] = {
        "ok_minimal_v4.conf",
        "ok_address_v4_no_cidr.conf",
        "ok_address_v6_single.conf",
        "ok_address_dual_stack.conf",
        "ok_address_multi_lines.conf",
        "ok_dns_v4_v6.conf",
        "ok_dns_multi_line.conf",
        "ok_dns_with_domain.conf",
        "ok_dns_empty.conf",
        "ok_listen_mtu.conf",
        "ok_endpoint_domain.conf",
        "ok_endpoint_v6_bracket.conf",
        "ok_endpoint_no_port.conf",
        "ok_allowedips_all_routes.conf",
        "ok_allowedips_bare_ip.conf",
        "ok_allowedips_multi_lines.conf",
        "ok_keepalive_off.conf",
        "ok_keepalive_zero.conf",
        "ok_keepalive_max.conf",
        "ok_presharedkey_official.conf",
        "ok_presharedkey_variant.conf",
        "ok_case_insensitive.conf",
        "ok_comments_crlf.conf",
        "ok_excluded_applications.conf",
        "ok_included_applications.conf",
        "ok_legacy_brackets.conf",
        "ok_multiple_peers.conf",
        "ok_duplicate_keys_last_wins.conf",
        "ok_wgquick_extra_keys.conf",
        "ok_duplicate_peer_dedup.conf",
        "ok_privatekey_leading_zero_byte.conf",
        "ok_publickey_leading_zero_byte.conf",
        "ok_single_line.conf",
        "ok_single_line_comment.conf",
    };

    const char *const kFailConfigs[] = {
        "fail_no_private_key.conf",
        "fail_no_address.conf",
        "fail_no_peer.conf",
        "fail_peer_no_publickey.conf",
        "fail_peer_no_allowedips.conf",
        "fail_peer_no_endpoint.conf",
        "fail_bad_base64_key.conf",
        "fail_cidr_v4_over32.conf",
        "fail_cidr_v6_over128.conf",
        "fail_endpoint_invalid.conf",
        "fail_endpoint_port_over.conf",
        "fail_keepalive_over65535.conf",
        "fail_allowedips_invalid_addr.conf",
        "fail_mtu_not_number.conf",
        "fail_listenport_not_number.conf",
        "fail_address_invalid.conf",
        "fail_privatekey_all_zero.conf",
        "fail_publickey_all_zero.conf",
    };

    std::string readConfigFile(const std::string &name) {
        std::string path = TEST_DATA_DIR;
        path += "/configs/";
        path += name;
        std::ifstream file(path);
        if (!file.is_open()) {
            throw std::runtime_error("配置文件打开失败: " + path);
        }
        std::string content((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
        return content;
    }
}

// ===== ok 组：解析 + 官方格式导出 + round-trip 幂等 =====
TEST(conf_corpus, ok_configs_parse_export_roundtrip) {
    for (const auto name: kOkConfigs) {
        SCOPED_TRACE(name);
        const auto content = readConfigFile(name);
        const auto first = WireGuard::Tools::readConfFileToEntity(content);
        const auto exported = WireGuard::Tools::wgConfToOfficialConfigStr(first);
        ASSERT_FALSE(exported.empty()) << "导出内容为空";
        // 导出串必须仍是合法 conf（自导自入 round-trip），且再导出与首次完全一致
        const auto second = WireGuard::Tools::readConfFileToEntity(exported);
        const auto exported2 = WireGuard::Tools::wgConfToOfficialConfigStr(second);
        EXPECT_EQ(exported, exported2);
    }
}

// ===== fail 组：必须以 WGException 拒绝（不允许 std 异常逃逸） =====
TEST(conf_corpus, fail_configs_rejected) {
    for (const auto name: kFailConfigs) {
        SCOPED_TRACE(name);
        const auto content = readConfigFile(name);
        EXPECT_THROW(WireGuard::Tools::readConfFileToEntity(content), WireGuard::WGException);
    }
}

// ===== 字段级专项断言（防通用断言过弱，锁死修复项语义） =====

// 修复项：PersistentKeepalive = off 官方语义等同 0（不发心跳）
TEST(conf_corpus, keepalive_off_equals_zero) {
    const auto conf = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_keepalive_off.conf"));
    ASSERT_EQ(conf.peers.size(), 1u);
    EXPECT_EQ(conf.peers[0].persistentKeepalive, 0u);
}

// 修复项：AllowedIPs 裸 IP 隐含主机路由（v4=/32、v6=/128，官方语义）
TEST(conf_corpus, allowedips_bare_ip_implies_host_mask) {
    const auto conf = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_allowedips_bare_ip.conf"));
    ASSERT_EQ(conf.peers.size(), 1u);
    const auto &ips = conf.peers[0].allowedIPs;
    ASSERT_EQ(ips.size(), 2u);
    EXPECT_EQ(ips[0].cidr, 32);
    EXPECT_EQ(ips[1].cidr, 128);
    EXPECT_EQ(ips[1].address.family, WireGuard::IPAddress::IPv6);
}

// 修复项：键名/节名大小写不敏感（官方 strcasecmp 语义）
TEST(conf_corpus, case_insensitive_keys_parsed) {
    const auto conf = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_case_insensitive.conf"));
    EXPECT_EQ(conf.inter.privateKey[0] != 0, true);
    ASSERT_EQ(conf.inter.ipAreas.size(), 1u);
    ASSERT_EQ(conf.inter.dns.size(), 1u);
    ASSERT_TRUE(conf.inter.ListenPort != nullptr);
    EXPECT_EQ(*conf.inter.ListenPort, 51820u);
    ASSERT_EQ(conf.peers.size(), 1u);
    EXPECT_EQ(conf.peers[0].persistentKeepalive, 25u);
    ASSERT_EQ(conf.peers[0].allowedIPs.size(), 1u);
}

// 修复项：DNS 行的非 IP 条目（官方 wg-quick 搜索域语义）跳过而非整包失败，IP 条目保留
TEST(conf_corpus, dns_domain_entries_skipped) {
    const auto conf = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_dns_with_domain.conf"));
    ASSERT_EQ(conf.inter.dns.size(), 2u);
    EXPECT_EQ(WireGuard::Tools::ipToStr(conf.inter.dns[0]), "10.0.0.1");
    EXPECT_EQ(WireGuard::Tools::ipToStr(conf.inter.dns[1]), "fd00::53");
}

// 数值字段非法值必须抛 WGException（防 std 异常经 NAPI 逃逸）
TEST(conf_corpus, numeric_fields_invalid_throw_wgexception) {
    EXPECT_THROW(WireGuard::Tools::readConfFileToEntity(readConfigFile("fail_mtu_not_number.conf")),
                 WireGuard::WGException);
    EXPECT_THROW(WireGuard::Tools::readConfFileToEntity(readConfigFile("fail_listenport_not_number.conf")),
                 WireGuard::WGException);
}

// 修复项：密钥首字节为 0 不是空密钥（合法密钥约 1/256 首字节为 0），全 0 才算空。
// 首字节为 0 的 Peer 公钥同样保留——修复前单 Peer 报「必须至少配置一个 Peer」，多 Peer 时被静默丢弃
TEST(conf_corpus, leading_zero_key_byte_is_not_empty) {
    const auto conf = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_privatekey_leading_zero_byte.conf"));
    EXPECT_EQ(conf.inter.privateKey[0], 0);
    EXPECT_NE(conf.inter.privateKey[1], 0);
    ASSERT_EQ(conf.peers.size(), 1u);
    EXPECT_EQ(conf.peers[0].publicKey[0], 0);

    const auto multi = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_publickey_leading_zero_byte.conf"));
    ASSERT_EQ(multi.peers.size(), 2u);
    EXPECT_NE(multi.peers[0].publicKey[0], 0);
    EXPECT_EQ(multi.peers[1].publicKey[0], 0);
}

// 修复项：没有换行的单行配置（从二维码/聊天窗口复制时换行被替换成空格）还原后解析，
// 结果与多行原文一致；结尾带不带换行符、带 LF 还是 CRLF 都一样。
// 密钥特意取不含 + 和 / 的：这种密钥值整个是「字母数字加 =」，见「词 =」就切会把私钥切没
TEST(conf_corpus, single_line_conf_parses_same_as_multiline) {
    const std::string multiLine =
        "[Interface]\n"
        "PrivateKey = CKvZGm8S0HoQUwvUIsZ8wd39Bqt55Z5vaJNuKX4LHGI=\n"
        "Address = 10.0.0.2/24, fd00::2/64\n"
        "MTU = 1420\n"
        "Table = off\n"
        "\n"
        "[Peer]\n"
        "PublicKey = sMDHZrFHvyZKaYe1NYCy9xr2iR2DSQlcIFVFpeAh32A=\n"
        "PresharedKey = tLkx9Qw3mR7pZ2vN8bY4cJ6hD0fS5aGeuXoEiWrMKsQ=\n"
        "AllowedIPs = 0.0.0.0/0, ::/0\n"
        "Endpoint = [2001:db8::1]:51820\n"
        "PersistentKeepalive = 25\n";
    const std::string singleLine =
        "[Interface] PrivateKey = CKvZGm8S0HoQUwvUIsZ8wd39Bqt55Z5vaJNuKX4LHGI= "
        "Address = 10.0.0.2/24, fd00::2/64 MTU = 1420 Table = off "
        "[Peer] PublicKey = sMDHZrFHvyZKaYe1NYCy9xr2iR2DSQlcIFVFpeAh32A= "
        "PresharedKey = tLkx9Qw3mR7pZ2vN8bY4cJ6hD0fS5aGeuXoEiWrMKsQ= "
        "AllowedIPs = 0.0.0.0/0, ::/0 "
        "Endpoint = [2001:db8::1]:51820 PersistentKeepalive = 25";
    const auto expected = WireGuard::Tools::wgConfToOfficialConfigStr(
        WireGuard::Tools::readConfFileToEntity(multiLine));
    for (const auto &lineEnd: {"", "\n", "\r\n"}) {
        SCOPED_TRACE(std::string("lineEnd=[") + lineEnd + "]");
        const auto actual = WireGuard::Tools::wgConfToOfficialConfigStr(
            WireGuard::Tools::readConfFileToEntity(singleLine + lineEnd));
        EXPECT_EQ(actual, expected);
    }

    // 语料里的单行配置带注释：注释延伸到下一个补换行的位置，不能吞掉后面的键
    const auto commented = WireGuard::Tools::readConfFileToEntity(readConfigFile("ok_single_line_comment.conf"));
    ASSERT_EQ(commented.peers.size(), 1u);
    EXPECT_EQ(commented.peers[0].persistentKeepalive, 25u);
    EXPECT_EQ(commented.inter.dns.size(), 1u);
}
