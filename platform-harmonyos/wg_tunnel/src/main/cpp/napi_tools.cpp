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
// Created on 2026/4/9.
// @author leojay`fu
//
// Node APIs are not fully supported. To solve the compilation error of the interface cannot be found,
// please include "napi/native_api.h".

#include "napi_tools.h"
#include "WGException.h"
#include "crypto/crypto.h"
#include <cstdint>
#include <vector>
#include <napi/native_api.h>

/**
 * Napi 实现工具类
 */
namespace NapiTools {
    std::string napiGetString(napi_env &env, napi_value obj);

    namespace {
        napi_value napiString(napi_env &env, std::string str) {
            napi_value nvStr;
            napi_status ns = napi_create_string_utf8(env, str.c_str(), str.length(), &nvStr);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiString方法：创建UTF-8字符串失败，napi_create_string_utf8返回错误码=%d", ns
                );
            }
            return nvStr;
        }

        std::string getPropString(napi_env &env, napi_value obj, const std::string &propertyName) {
            napi_status ns;
            napi_value nvProp;
            ns = napi_get_named_property(env, obj, propertyName.c_str(), &nvProp);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "getPropString方法：获取属性%s失败，napi_get_named_property返回错误码=%d", propertyName.c_str(), ns
                );
            }
            try {
                return napiGetString(env, nvProp, propertyName);
            } catch (std::exception &e) {
                return "";
            }
        }

        WireGuard::IPAddress readIpAddress(napi_env &env, napi_value obj) {
            auto ipStr = getPropString(env, obj, "ip");
            napi_value nvIsIpv4;
            napi_status ns = napi_get_named_property(env, obj, "isIpv4", &nvIsIpv4);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readIpAddress方法：获取属性isIpv4失败，napi_get_named_property返回错误码=%d", ns);
            }
            bool isIpv4;
            ns = napi_get_value_bool(env, nvIsIpv4, &isIpv4);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readIpAddress方法：获取isIpv4布尔值失败，napi_get_value_bool返回错误码=%d", ns);
            }
            // 防御性处理：去除 IPv6 地址两端的方括号（历史导入数据可能存有 [fd00::2] 格式）
            if (ipStr.size() >= 2 && ipStr.front() == '[' && ipStr.back() == ']') {
                ipStr = ipStr.substr(1, ipStr.size() - 2);
            }
            if (isIpv4) {
                return WireGuard::Tools::ipAddressForIpv4(ipStr);
            } else {
                return WireGuard::Tools::ipAddressForIpv6(ipStr);
            }
        }

        WireGuard::IpAddressArea readIpAddressArea(napi_env &env, napi_value obj) {
            WireGuard::IpAddressArea ipArea{};
            napi_value nvAddress;
            napi_status ns = napi_get_named_property(env, obj, "address", &nvAddress);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readIpAddressArea方法：获取属性address失败，napi_get_named_property返回错误码=%d", ns
                );
            }
            ipArea.address = readIpAddress(env, nvAddress);

            napi_value nvCidr;
            ns = napi_get_named_property(env, obj, "cidr", &nvCidr);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readIpAddressArea方法：获取属性cidr失败，napi_get_named_property返回错误码=%d", ns);
            }
            int32_t cidr;
            ns = napi_get_value_int32(env, nvCidr, &cidr);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readIpAddressArea方法：获取cidr整数值失败，napi_get_value_int32返回错误码=%d", ns);
            }
            // cidr 为 int（-1 表示无掩码）；越界值原 uint8_t 截断会变 255，改为范围外一律按无掩码处理
            ipArea.cidr = (cidr >= 0 && cidr <= 128) ? cidr : -1;
            return ipArea;
        }

        WireGuard::Tools::WebSitePoint readWebSitePoint(napi_env &env, napi_value obj) {
            WireGuard::Tools::WebSitePoint wsp{};
            wsp.ipStrOrDomain = getPropString(env, obj, "ipStrOrDomain");

            napi_value nvPort;
            napi_status ns = napi_get_named_property(env, obj, "port", &nvPort);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readWebSitePoint方法：获取属性port失败，napi_get_named_property返回错误码=%d", ns);
            }
            int64_t port;
            ns = napi_get_value_int64(env, nvPort, &port);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readWebSitePoint方法：获取port整数值失败，napi_get_value_int64返回错误码=%d", ns);
            }
            wsp.port = static_cast<uint32_t>(port);

            napi_value nvType;
            ns = napi_get_named_property(env, obj, "type", &nvType);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readWebSitePoint方法：获取属性type失败，napi_get_named_property返回错误码=%d", ns);
            }
            int32_t type;
            ns = napi_get_value_int32(env, nvType, &type);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readWebSitePoint方法：获取type整数值失败，napi_get_value_int32返回错误码=%d", ns);
            }
            wsp.type = static_cast<WireGuard::Tools::SiteUrlType>(type);
            return wsp;
        }

        WireGuard::Tools::WGConfInterface readWGConfInterface(napi_env &env, napi_value obj) {
            WireGuard::Tools::WGConfInterface inter{};
            inter.configName = getPropString(env, obj, "deviceName");

            auto privateKeyStr = getPropString(env, obj, "privateKey");
            inter.privateKey = WireGuard::crypto::base642Bin32Array(privateKeyStr);

            // 接口地址：新格式 ipAreas 数组（v4/v6 多地址双栈）；旧格式单 ipArea 兼容
            napi_value nvIpAreas;
            napi_status ns = napi_get_named_property(env, obj, "ipAreas", &nvIpAreas);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfInterface方法：获取属性ipAreas失败，napi_get_named_property返回错误码=%d", ns
                );
            }
            napi_valuetype ipAreasType;
            ns = napi_typeof(env, nvIpAreas, &ipAreasType);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("readWGConfInterface方法：获取ipAreas类型失败，napi_typeof返回错误码=%d", ns);
            }
            if (ipAreasType == napi_object) {
                bool ipAreasIsArray = false;
                ns = napi_is_array(env, nvIpAreas, &ipAreasIsArray);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：判定ipAreas是否数组失败，napi_is_array返回错误码=%d", ns
                    );
                }
                if (ipAreasIsArray) {
                    uint32_t ipAreasLen;
                    ns = napi_get_array_length(env, nvIpAreas, &ipAreasLen);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "readWGConfInterface方法：获取ipAreas数组长度失败，napi_get_array_length返回错误码=%d", ns
                        );
                    }
                    for (uint32_t i = 0; i < ipAreasLen; ++i) {
                        napi_value nvItem;
                        ns = napi_get_element(env, nvIpAreas, i, &nvItem);
                        if (ns != napi_ok) {
                            THROW_WG_EXCEPTION(
                                "readWGConfInterface方法：获取ipAreas数组元素失败，索引=%d，napi_get_element返回错误码=%d",
                                i, ns
                            );
                        }
                        inter.ipAreas.push_back(readIpAddressArea(env, nvItem));
                    }
                }
            }
            if (inter.ipAreas.empty()) {
                napi_value nvIpArea;
                ns = napi_get_named_property(env, obj, "ipArea", &nvIpArea);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：获取属性ipArea失败，napi_get_named_property返回错误码=%d", ns
                    );
                }
                inter.ipAreas.push_back(readIpAddressArea(env, nvIpArea));
            }

            napi_value nvDns;
            ns = napi_get_named_property(env, obj, "dns", &nvDns);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfInterface方法：获取属性dns失败，napi_get_named_property返回错误码=%d", ns
                );
            }
            uint32_t dnsLen;
            ns = napi_get_array_length(env, nvDns, &dnsLen);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfInterface方法：获取dns数组长度失败，napi_get_array_length返回错误码=%d", ns
                );
            }
            for (uint32_t i = 0; i < dnsLen; ++i) {
                napi_value nvItem;
                ns = napi_get_element(env, nvDns, i, &nvItem);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：获取dns数组元素失败，索引=%d，napi_get_element返回错误码=%d", i, ns
                    );
                }
                inter.dns.push_back(readIpAddress(env, nvItem));
            }

            bool hasListenerPort;
            ns = napi_has_named_property(env, obj, "listenerPort", &hasListenerPort);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfInterface方法：检查属性listenerPort失败，napi_has_named_property返回错误码=%d", ns
                );
            }
            if (hasListenerPort) {
                napi_value nvListenerPort;
                ns = napi_get_named_property(env, obj, "listenerPort", &nvListenerPort);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：获取属性listenerPort失败，napi_get_named_property返回错误码=%d", ns
                    );
                }
                napi_valuetype type;
                ns = napi_typeof(env, nvListenerPort, &type);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：获取listenerPort类型失败，napi_typeof返回错误码=%d", ns
                    );
                }
                if (type != napi_undefined && type != napi_null) {
                    uint32_t listenerPort;
                    ns = napi_get_value_uint32(env, nvListenerPort, &listenerPort);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "readWGConfInterface方法：获取listenerPort整数值失败，napi_get_value_uint32返回错误码=%d",
                            ns
                        );
                    }
                    inter.ListenPort = std::make_shared<uint32_t>(listenerPort);
                }
            }

            // 读取 mtu（可选 uint32；曾整体漏读导致导出链路 MTU 丢失，ohosTest round-trip 抓出）
            bool hasMtu;
            ns = napi_has_named_property(env, obj, "mtu", &hasMtu);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfInterface方法：检查属性mtu失败，napi_has_named_property返回错误码=%d", ns
                );
            }
            if (hasMtu) {
                napi_value nvMtu;
                ns = napi_get_named_property(env, obj, "mtu", &nvMtu);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：获取属性mtu失败，napi_get_named_property返回错误码=%d", ns
                    );
                }
                napi_valuetype mtuType;
                ns = napi_typeof(env, nvMtu, &mtuType);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfInterface方法：获取mtu类型失败，napi_typeof返回错误码=%d", ns
                    );
                }
                if (mtuType != napi_undefined && mtuType != napi_null) {
                    uint32_t mtu;
                    ns = napi_get_value_uint32(env, nvMtu, &mtu);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "readWGConfInterface方法：获取mtu整数值失败，napi_get_value_uint32返回错误码=%d", ns
                        );
                    }
                    inter.mtu = std::make_shared<uint32_t>(mtu);
                }
            }

            // 读取 excludedApplications（可选 string 数组）
            bool hasExcludedApps;
            ns = napi_has_named_property(env, obj, "excludedApplications", &hasExcludedApps);
            if (ns == napi_ok && hasExcludedApps) {
                napi_value nvExcludedApps;
                ns = napi_get_named_property(env, obj, "excludedApplications", &nvExcludedApps);
                if (ns == napi_ok) {
                    bool isArray;
                    ns = napi_is_array(env, nvExcludedApps, &isArray);
                    if (ns == napi_ok && isArray) {
                        uint32_t arrLen;
                        ns = napi_get_array_length(env, nvExcludedApps, &arrLen);
                        if (ns == napi_ok) {
                            for (uint32_t i = 0; i < arrLen; ++i) {
                                napi_value nvItem;
                                ns = napi_get_element(env, nvExcludedApps, i, &nvItem);
                                if (ns == napi_ok) {
                                    inter.excludedApplications.push_back(napiGetString(env, nvItem, "excludedApplications"));
                                }
                            }
                        }
                    }
                }
            }

            // 读取 includedApplications（可选 string 数组）
            bool hasIncludedApps;
            ns = napi_has_named_property(env, obj, "includedApplications", &hasIncludedApps);
            if (ns == napi_ok && hasIncludedApps) {
                napi_value nvIncludedApps;
                ns = napi_get_named_property(env, obj, "includedApplications", &nvIncludedApps);
                if (ns == napi_ok) {
                    bool isArray;
                    ns = napi_is_array(env, nvIncludedApps, &isArray);
                    if (ns == napi_ok && isArray) {
                        uint32_t arrLen;
                        ns = napi_get_array_length(env, nvIncludedApps, &arrLen);
                        if (ns == napi_ok) {
                            for (uint32_t i = 0; i < arrLen; ++i) {
                                napi_value nvItem;
                                ns = napi_get_element(env, nvIncludedApps, i, &nvItem);
                                if (ns == napi_ok) {
                                    inter.includedApplications.push_back(napiGetString(env, nvItem, "includedApplications"));
                                }
                            }
                        }
                    }
                }
            }

            return inter;
        }

        WireGuard::Tools::WGConfPeer readWGConfPeer(napi_env &env, napi_value obj) {
            WireGuard::Tools::WGConfPeer peer{};

            auto publicKeyStr = getPropString(env, obj, "publicKey");
            peer.publicKey = WireGuard::crypto::base642Bin32Array(publicKeyStr);

            napi_value nvEndpoint;
            napi_status ns = napi_get_named_property(env, obj, "endpoint", &nvEndpoint);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfPeer方法：获取属性endpoint失败，napi_get_named_property返回错误码=%d", ns
                );
            }
            peer.endpoint = readWebSitePoint(env, nvEndpoint);

            napi_value nvAllowedIPs;
            ns = napi_get_named_property(env, obj, "allowedIPs", &nvAllowedIPs);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfPeer方法：获取属性allowedIPs失败，napi_get_named_property返回错误码=%d", ns
                );
            }
            uint32_t allowedIPsLen;
            ns = napi_get_array_length(env, nvAllowedIPs, &allowedIPsLen);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfPeer方法：获取allowedIPs数组长度失败，napi_get_array_length返回错误码=%d", ns
                );
            }
            for (uint32_t i = 0; i < allowedIPsLen; ++i) {
                napi_value nvItem;
                ns = napi_get_element(env, nvAllowedIPs, i, &nvItem);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfPeer方法：获取allowedIPs数组元素失败，索引=%d，napi_get_element返回错误码=%d", i, ns
                    );
                }
                peer.allowedIPs.push_back(readIpAddressArea(env, nvItem));
            }

            napi_value nvKeepalive;
            ns = napi_get_named_property(env, obj, "keepaliveInterval", &nvKeepalive);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfPeer方法：获取属性keepaliveInterval失败，napi_get_named_property返回错误码=%d", ns
                );
            }
            int64_t keepalive;
            ns = napi_get_value_int64(env, nvKeepalive, &keepalive);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfPeer方法：获取keepaliveInterval整数值失败，napi_get_value_int64返回错误码=%d", ns
                );
            }
            peer.persistentKeepalive = static_cast<uint32_t>(keepalive);

            bool hasPreSharedKey;
            ns = napi_has_named_property(env, obj, "preSharedKey", &hasPreSharedKey);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "readWGConfPeer方法：检查属性preSharedKey失败，napi_has_named_property返回错误码=%d", ns
                );
            }
            if (hasPreSharedKey) {
                napi_value nvPreSharedKey;
                ns = napi_get_named_property(env, obj, "preSharedKey", &nvPreSharedKey);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "readWGConfPeer方法：获取属性preSharedKey失败，napi_get_named_property返回错误码=%d", ns
                    );
                }
                napi_valuetype type;
                ns = napi_typeof(env, nvPreSharedKey, &type);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION("readWGConfPeer方法：获取preSharedKey类型失败，napi_typeof返回错误码=%d", ns);
                }
                if (type != napi_undefined && type != napi_null) {
                    auto pskStr = napiGetString(env, nvPreSharedKey, "preSharedKey");
                    auto psk = WireGuard::crypto::base642Bin32Array(pskStr);
                    peer.preSharedKey = std::make_shared<WireGuard::Tools::WGKey>(psk);
                }
            }

            return peer;
        }

        napi_value createIpAddress(napi_env &env, WireGuard::IPAddress &ipAddress) {
            napi_status ns;
            napi_value result;
            ns = napi_create_object(env, &result);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createIpAddress方法：创建IP地址对象失败，napi_create_object返回错误码=%d", ns);
            }

            napi_value nvIp;
            // 官方 conf 语义：Address/DNS/AllowedIPs 的 IPv6 为无方括号裸地址
            // （IPAddress::toIpStr 的方括号仅用于端点展示，本函数不服务端点链路）
            auto ipStr = WireGuard::Tools::ipToStr(ipAddress);
            ns = napi_create_string_utf8(env, ipStr.c_str(), ipStr.length(), &nvIp);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createIpAddress方法：创建IP字符串失败，napi_create_string_utf8返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "ip", nvIp);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createIpAddress方法：设置ip属性失败，napi_set_named_property返回错误码=%d", ns);
            }

            napi_value nvIsIpv4;
            auto isIpv4 = ipAddress.family == WireGuard::IPAddress::IPv4;
            ns = napi_get_boolean(env, isIpv4, &nvIsIpv4);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createIpAddress方法：创建isIpv4布尔值失败，napi_get_boolean返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "isIpv4", nvIsIpv4);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createIpAddress方法：设置isIpv4属性失败，napi_set_named_property返回错误码=%d", ns);
            }
            return result;
        }

        napi_value createIpAddressArea(napi_env &env, WireGuard::IpAddressArea &ipArea) {
            napi_status ns;
            napi_value result;
            ns = napi_create_object(env, &result);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createIpAddressArea方法：创建IP地址段对象失败，napi_create_object返回错误码=%d", ns
                );
            }
            napi_value ipAddress = createIpAddress(env, ipArea.address);
            ns = napi_set_named_property(env, result, "address", ipAddress);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createIpAddressArea方法：设置address属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            napi_value nvCidr;
            ns = napi_create_int32(env, ipArea.cidr, &nvCidr);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createIpAddressArea方法：创建cidr整数值失败，napi_create_int32返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "cidr", nvCidr);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createIpAddressArea方法：设置cidr属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }
            return result;
        }

        napi_value createWGConfInterface(napi_env &env, WireGuard::Tools::WGConfInterface &inter) {
            napi_status ns;
            napi_value result;
            ns = napi_create_object(env, &result);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：创建配置接口对象失败，napi_create_object返回错误码=%d", ns
                );
            }

            auto deviceName = inter.configName;
            napi_value nvDeviceName;
            ns = napi_create_string_utf8(env, deviceName.c_str(), deviceName.length(), &nvDeviceName);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：创建设备名称字符串失败，napi_create_string_utf8返回错误码=%d", ns
                );
            }
            ns = napi_set_named_property(env, result, "deviceName", nvDeviceName);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：设置deviceName属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            napi_value nvPrivateKey;
            auto privateKey = WireGuard::crypto::bin32Array2Base64(inter.privateKey);
            ns = napi_create_string_utf8(env, privateKey.c_str(), privateKey.length(), &nvPrivateKey);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：创建私钥字符串失败，napi_create_string_utf8返回错误码=%d", ns
                );
            }
            ns = napi_set_named_property(env, result, "privateKey", nvPrivateKey);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：设置privateKey属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            // 接口地址数组（v4/v6 多地址双栈）
            napi_value nvIpAreas;
            ns = napi_create_array(env, &nvIpAreas);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：创建ipAreas数组失败，napi_create_array返回错误码=%d", ns
                );
            }
            uint32_t ipAreasLen = static_cast<uint32_t>(inter.ipAreas.size());
            for (uint32_t i = 0; i < ipAreasLen; ++i) {
                napi_value nvItem = createIpAddressArea(env, inter.ipAreas[i]);
                ns = napi_set_element(env, nvIpAreas, i, nvItem);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：设置ipAreas数组元素失败，索引=%d，napi_set_element返回错误码=%d", i, ns
                    );
                }
            }
            ns = napi_set_named_property(env, result, "ipAreas", nvIpAreas);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：设置ipAreas属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }
            // 兼容旧版 App：单 ipArea 输出首个地址（v4 优先在保存侧保证，这里取数组首元素）
            if (!inter.ipAreas.empty()) {
                napi_value nvIpArea = createIpAddressArea(env, inter.ipAreas[0]);
                ns = napi_set_named_property(env, result, "ipArea", nvIpArea);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：设置ipArea属性失败，napi_set_named_property返回错误码=%d", ns
                    );
                }
            }

            napi_value nvDnses;
            ns = napi_create_array(env, &nvDnses);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGConfInterface方法：创建DNS数组失败，napi_create_array返回错误码=%d", ns);
            }

            uint32_t index = 0;
            for (auto dns : inter.dns) {
                napi_value nvItem = createIpAddress(env, dns);
                napi_set_element(env, nvDnses, index, nvItem);
                index++;
            }
            ns = napi_set_named_property(env, result, "dns", nvDnses);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGConfInterface方法：设置dns属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            if (inter.ListenPort) {
                napi_value nvListenPort;
                ns = napi_create_uint32(env, *inter.ListenPort, &nvListenPort);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：创建监听端口整数值失败，napi_create_uint32返回错误码=%d", ns
                    );
                }
                ns = napi_set_named_property(env, result, "listenerPort", nvListenPort);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：设置listenerPort属性失败，napi_set_named_property返回错误码=%d", ns
                    );
                }
            }

            if (inter.mtu) {
                napi_value nvMtu;
                ns = napi_create_uint32(env, *inter.mtu, &nvMtu);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：创建MTU整数值失败，napi_create_uint32返回错误码=%d", ns
                    );
                }
                ns = napi_set_named_property(env, result, "mtu", nvMtu);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：设置mtu属性失败，napi_set_named_property返回错误码=%d", ns
                    );
                }
            }

            // 写入 excludedApplications（非空时写入 string 数组）
            if (!inter.excludedApplications.empty()) {
                napi_value nvExcludedApps;
                ns = napi_create_array(env, &nvExcludedApps);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：创建excludedApplications数组失败，napi_create_array返回错误码=%d", ns
                    );
                }
                uint32_t idx = 0;
                for (const auto &app : inter.excludedApplications) {
                    napi_value nvItem;
                    ns = napi_create_string_utf8(env, app.c_str(), app.length(), &nvItem);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "createWGConfInterface方法：创建excludedApplications字符串失败，napi_create_string_utf8返回错误码=%d", ns
                        );
                    }
                    ns = napi_set_element(env, nvExcludedApps, idx, nvItem);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "createWGConfInterface方法：设置excludedApplications数组元素失败，索引=%d，napi_set_element返回错误码=%d", idx, ns
                        );
                    }
                    idx++;
                }
                ns = napi_set_named_property(env, result, "excludedApplications", nvExcludedApps);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：设置excludedApplications属性失败，napi_set_named_property返回错误码=%d", ns
                    );
                }
            }

            // 写入 includedApplications（非空时写入 string 数组）
            if (!inter.includedApplications.empty()) {
                napi_value nvIncludedApps;
                ns = napi_create_array(env, &nvIncludedApps);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：创建includedApplications数组失败，napi_create_array返回错误码=%d", ns
                    );
                }
                uint32_t idx = 0;
                for (const auto &app : inter.includedApplications) {
                    napi_value nvItem;
                    ns = napi_create_string_utf8(env, app.c_str(), app.length(), &nvItem);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "createWGConfInterface方法：创建includedApplications字符串失败，napi_create_string_utf8返回错误码=%d", ns
                        );
                    }
                    ns = napi_set_element(env, nvIncludedApps, idx, nvItem);
                    if (ns != napi_ok) {
                        THROW_WG_EXCEPTION(
                            "createWGConfInterface方法：设置includedApplications数组元素失败，索引=%d，napi_set_element返回错误码=%d", idx, ns
                        );
                    }
                    idx++;
                }
                ns = napi_set_named_property(env, result, "includedApplications", nvIncludedApps);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGConfInterface方法：设置includedApplications属性失败，napi_set_named_property返回错误码=%d", ns
                    );
                }
            }

            return result;
        }

        napi_value createWebSitePoint(napi_env &env, WireGuard::Tools::WebSitePoint wsp) {
            napi_status ns;
            napi_value result;
            ns = napi_create_object(env, &result);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWebSitePoint方法：创建网站端点对象失败，napi_create_object返回错误码=%d", ns);
            }

            // 设置域名或者ip的Str
            napi_value nvIpDomain;
            auto ipStr = wsp.ipStrOrDomain;
            ns = napi_create_string_utf8(env, ipStr.c_str(), ipStr.length(), &nvIpDomain);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWebSitePoint方法：创建IP/域名字符串失败，napi_create_string_utf8返回错误码=%d", ns
                );
            }
            ns = napi_set_named_property(env, result, "ipStrOrDomain", nvIpDomain);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWebSitePoint方法：设置ipStrOrDomain属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            // 设置端口
            napi_value nvPort;
            auto port = wsp.port;
            ns = napi_create_int64(env, port, &nvPort);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWebSitePoint方法：创建端口整数值失败，napi_create_int64返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "port", nvPort);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWebSitePoint方法：设置port属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            // 设置类型 type
            napi_value nvType;
            auto type = static_cast<uint32_t>(wsp.type);
            ns = napi_create_int32(env, type, &nvType);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWebSitePoint方法：创建类型整数值失败，napi_create_int32返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "type", nvType);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWebSitePoint方法：设置type属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }
            return result;
        }

        napi_value createWGPeer(napi_env &env, WireGuard::Tools::WGConfPeer &peer) {
            napi_status ns;
            napi_value result;
            ns = napi_create_object(env, &result);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGPeer方法：创建Peer对象失败，napi_create_object返回错误码=%d", ns);
            }

            napi_value nvPubKey;
            auto publicKey = WireGuard::crypto::bin32Array2Base64(peer.publicKey);
            ns = napi_create_string_utf8(env, publicKey.c_str(), publicKey.length(), &nvPubKey);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGPeer方法：创建公钥字符串失败，napi_create_string_utf8返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "publicKey", nvPubKey);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGPeer方法：设置publicKey属性失败，napi_set_named_property返回错误码=%d", ns);
            }


            napi_value nvWsp = createWebSitePoint(env, peer.endpoint);
            ns = napi_set_named_property(env, result, "endpoint", nvWsp);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGPeer方法：设置endpoint属性失败，napi_set_named_property返回错误码=%d", ns);
            }


            napi_value nvIps;
            ns = napi_create_array(env, &nvIps);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGPeer方法：创建allowedIPs数组失败，napi_create_array返回错误码=%d", ns);
            }
            uint32_t index = 0;
            for (auto ip : peer.allowedIPs) {
                napi_value ipArea = createIpAddressArea(env, ip);
                ns = napi_set_element(env, nvIps, index, ipArea);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGPeer方法：设置allowedIPs数组元素失败，索引=%d，napi_set_element返回错误码=%d", index,
                        ns
                    );
                }
                index++;
            }
            ns = napi_set_named_property(env, result, "allowedIPs", nvIps);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGPeer方法：设置allowedIPs属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            napi_value nvKeepalive;
            auto keepalive = peer.persistentKeepalive;
            ns = napi_create_int64(env, keepalive, &nvKeepalive);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION("createWGPeer方法：创建保活间隔整数值失败，napi_create_int64返回错误码=%d", ns);
            }
            ns = napi_set_named_property(env, result, "keepaliveInterval", nvKeepalive);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createWGPeer方法：设置keepaliveInterval属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }


            if (peer.preSharedKey) {
                napi_value nvPsk;
                auto psk = WireGuard::crypto::bin32Array2Base64(*peer.preSharedKey);
                ns = napi_create_string_utf8(env, psk.c_str(), psk.length(), &nvPsk);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGPeer方法：创建预共享密钥字符串失败，napi_create_string_utf8返回错误码=%d", ns
                    );
                }
                ns = napi_set_named_property(env, result, "preSharedKey", nvPsk);
                if (ns != napi_ok) {
                    THROW_WG_EXCEPTION(
                        "createWGPeer方法：设置preSharedKey属性失败，napi_set_named_property返回错误码=%d", ns
                    );
                }
            }
            return result;
        }
    } // namespace

    napi_value createNvForWGConf(napi_env &env, WireGuard::Tools::WGConf &conf) {
        napi_status ns;
        napi_value result;
        ns = napi_create_object(env, &result);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::createNvForWGConf方法：创建WireGuard配置对象失败，napi_create_object返回错误码=%d", ns
            );
        }

        napi_value inter = createWGConfInterface(env, conf.inter);
        ns = napi_set_named_property(env, result, "inter", inter);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::createNvForWGConf方法：设置inter属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvPeers;
        ns = napi_create_array(env, &nvPeers);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::createNvForWGConf方法：创建peers数组失败，napi_create_array返回错误码=%d", ns
            );
        }
        uint32_t index = 0;
        for (auto peer : conf.peers) {
            napi_value item = createWGPeer(env, peer);
            ns = napi_set_element(env, nvPeers, index, item);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "NapiTools::createNvForWGConf方法：设置peers数组元素失败，索引=%d，napi_set_element返回错误码=%d",
                    index, ns
                );
            }
            index++;
        }
        ns = napi_set_named_property(env, result, "peers", nvPeers);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::createNvForWGConf方法：设置peers属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        return result;
    }


    std::string napiGetString(napi_env &env, napi_value obj, const std::string &msg) {
        napi_status ns;
        size_t len;
        ns = napi_get_value_string_utf8(env, obj, nullptr, 0, &len);
        if (ns != napi_ok) {
            if (msg.empty()) {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiGetString 方法：获取字符串长度失败，\n\tnapi_get_value_string_utf8 返回错误码=%d",
                    ns
                );
            } else {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiGetString 方法：获取字符串长度失败，\n\t参数=%s，napi_get_value_string_utf8 "
                    "返回错误码=%d",
                    msg.c_str(), ns
                );
            }
        }
        std::vector<char> buf(len + 1);
        ns = napi_get_value_string_utf8(env, obj, buf.data(), len + 1, &len);
        if (ns != napi_ok) {
            if (msg.empty()) {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiGetString方法：获取字符串内容失败，napi_get_value_string_utf8 返回错误码=%d", ns
                );
            } else {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiGetString方法：获取字符串内容失败，参数=%s，napi_get_value_string_utf8 "
                    "返回错误码=%d",
                    msg.c_str(), ns
                );
            }
        }
        return std::string{buf.data(), len};
    }

    std::vector<std::string> napiGetStringArray(napi_env &env, napi_value array, const std::string &msg) {
        bool isArray = false;
        napi_status ns = napi_is_array(env, array, &isArray);
        if (ns != napi_ok || !isArray) {
            THROW_WG_EXCEPTION("NapiTools::napiGetStringArray方法：参数不是数组，参数=%s", msg.c_str());
        }
        uint32_t length = 0;
        ns = napi_get_array_length(env, array, &length);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::napiGetStringArray方法：获取数组长度失败，参数=%s，napi_get_array_length返回错误码=%d",
                msg.c_str(), ns
            );
        }
        std::vector<std::string> values;
        for (uint32_t i = 0; i < length; ++i) {
            napi_value item;
            ns = napi_get_element(env, array, i, &item);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiGetStringArray方法：读取数组元素失败，参数=%s，索引=%d，napi_get_element返回错误码=%d",
                    msg.c_str(), i, ns
                );
            }
            values.push_back(napiGetString(env, item, msg));
        }
        return values;
    }

    napi_value makeNapiBool(napi_env &env, const bool &value) {
        napi_value nvBool;
        auto ns = napi_get_boolean(env, value, &nvBool);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION("NapiTools::makeNapiBool方法：创建布尔值失败，napi_get_boolean返回错误码=%d", ns);
        }
        return nvBool;
    }

    napi_value makeNapiString(napi_env &env, const std::string &value) {
        napi_value nvValue;
        auto ns = napi_create_string_utf8(env, value.c_str(), value.length(), &nvValue);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeNapiString方法：创建UTF-8字符串失败，napi_create_string_utf8返回错误码=%d", ns
            );
        }
        return nvValue;
    }

    namespace {
        napi_value createStreamCalculate(napi_env &env, const WireGuard::StreamLog::StreamCalculate &sc) {
            napi_status ns;
            napi_value result;
            ns = napi_create_object(env, &result);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：创建流统计对象失败，napi_create_object返回错误码=%d", ns
                );
            }

            napi_value nvLength;
            ns = napi_create_int64(env, static_cast<int64_t>(sc.length), &nvLength);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：创建length整数值失败，napi_create_int64返回错误码=%d", ns
                );
            }
            ns = napi_set_named_property(env, result, "length", nvLength);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：设置length属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            napi_value nvReceiveTotal;
            ns = napi_create_int64(env, static_cast<int64_t>(sc.receive_total), &nvReceiveTotal);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：创建receiveTotal整数值失败，napi_create_int64返回错误码=%d", ns
                );
            }
            ns = napi_set_named_property(env, result, "receiveTotal", nvReceiveTotal);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：设置receiveTotal属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            napi_value nvSendTotal;
            ns = napi_create_int64(env, static_cast<int64_t>(sc.send_total), &nvSendTotal);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：创建sendTotal整数值失败，napi_create_int64返回错误码=%d", ns
                );
            }
            ns = napi_set_named_property(env, result, "sendTotal", nvSendTotal);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "createStreamCalculate方法：设置sendTotal属性失败，napi_set_named_property返回错误码=%d", ns
                );
            }

            return result;
        }
    } // namespace

    napi_value makeStreamLogMessage(napi_env &env, const WireGuard::StreamLog::Message message) {
        napi_value nvResult;
        napi_status ns;
        ns = napi_create_object(env, &nvResult);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建流日志消息对象失败，napi_create_object返回错误码=%d", ns
            );
        }
        const auto timestamp = message.timestamp;
        const auto pk = WireGuard::crypto::bin32Array2Base64(message.publicKey);
        const auto peerIndex = message.peerIndex;
        const auto messageType = message.messageType;
        const auto direction = message.direction;
        const auto sc = message.sc;
        const auto success = message.success;
        const auto msg = message.msg;

        napi_value nvTimestamp;
        int64_t ms = std::chrono::duration_cast<std::chrono::milliseconds>(timestamp.time_since_epoch()).count();
        ns = napi_create_int64(env, ms, &nvTimestamp);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建timestamp整数值失败，napi_create_int64返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "timestamp", nvTimestamp);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置timestamp属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvPublicKey;
        ns = napi_create_string_utf8(env, pk.c_str(), pk.length(), &nvPublicKey);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建publicKey字符串失败，napi_create_string_utf8返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "publicKey", nvPublicKey);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置publicKey属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvPeerIndex;
        ns = napi_create_int64(env, static_cast<int64_t>(peerIndex), &nvPeerIndex);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建peerIndex整数值失败，napi_create_int64返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "peerIndex", nvPeerIndex);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置peerIndex属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvMessageType;
        ns = napi_create_int32(env, static_cast<int32_t>(messageType), &nvMessageType);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建messageType整数值失败，napi_create_int32返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "messageType", nvMessageType);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置messageType属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvDirection;
        ns = napi_create_int32(env, static_cast<int32_t>(direction), &nvDirection);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建direction整数值失败，napi_create_int32返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "direction", nvDirection);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置direction属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvSc = createStreamCalculate(env, sc);
        ns = napi_set_named_property(env, nvResult, "sc", nvSc);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置sc属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvSuccess;
        ns = napi_get_boolean(env, success, &nvSuccess);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建success布尔值失败，napi_get_boolean返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "success", nvSuccess);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置success属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        napi_value nvMsg;
        ns = napi_create_string_utf8(env, msg.c_str(), msg.length(), &nvMsg);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：创建msg字符串失败，napi_create_string_utf8返回错误码=%d", ns
            );
        }
        ns = napi_set_named_property(env, nvResult, "msg", nvMsg);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::makeStreamLogMessage方法：设置msg属性失败，napi_set_named_property返回错误码=%d", ns
            );
        }

        return nvResult;
    }

    WireGuard::Tools::WGConf napiGetWGConf2Entity(napi_env &env, napi_value obj) {
        WireGuard::Tools::WGConf config{};

        napi_status ns;

        // 读取 interface 配置
        napi_value nvInter;
        ns = napi_get_named_property(env, obj, "inter", &nvInter);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::napiGetWGConf2Entity方法：获取属性inter失败，napi_get_named_property返回错误码=%d", ns
            );
        }
        config.inter = readWGConfInterface(env, nvInter);

        // 读取 peers 列表
        napi_value nvPeers;
        ns = napi_get_named_property(env, obj, "peers", &nvPeers);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::napiGetWGConf2Entity方法：获取属性peers失败，napi_get_named_property返回错误码=%d", ns
            );
        }
        uint32_t peersLen;
        ns = napi_get_array_length(env, nvPeers, &peersLen);
        if (ns != napi_ok) {
            THROW_WG_EXCEPTION(
                "NapiTools::napiGetWGConf2Entity方法：获取peers数组长度失败，napi_get_array_length返回错误码=%d", ns
            );
        }
        for (uint32_t i = 0; i < peersLen; ++i) {
            napi_value nvPeer;
            ns = napi_get_element(env, nvPeers, i, &nvPeer);
            if (ns != napi_ok) {
                THROW_WG_EXCEPTION(
                    "NapiTools::napiGetWGConf2Entity方法：获取peers数组元素失败，索引=%d，napi_get_element返回错误码=%"
                    "d",
                    i, ns
                );
            }
            config.peers.push_back(readWGConfPeer(env, nvPeer));
        }

        return config;
    }
};