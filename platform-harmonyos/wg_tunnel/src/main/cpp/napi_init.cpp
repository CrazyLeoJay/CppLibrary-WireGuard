#include "logs.h"
#include "napi/native_api.h"
#include "WireGuardDevice.h"
#include "tools/conf_file.h"
#include "tools/peer_domain.h"
#include "tools/wg_dns.h"
#include <hilog/log.h>
#include <memory>
#include <string>
#include <vector>

static napi_value NAPI_Global_makeKeyPair(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
//    napi_value ta;
//    napi_get_cb_info(env, info, nullptr, nullptr, &ta, nullptr);

        WireGuard::PrivateKey key;
        WireGuard::PublicKey pub;
        WireGuard::crypto::generatePrivateKey(key);
        WireGuard::crypto::generatePublicKey(pub, key);

        // interface KeyPair{
        //  privateKey:string;
        //  publicKey:string;
        //}
        napi_value result;
        ns = napi_create_object(env, &result);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto pkStr = WireGuard::crypto::bin32Array2Base64(key);

        std::string pkName = "privateKey";
        napi_value privateLabel;
        napi_value nvPrivate;
        ns = napi_create_string_utf8(env, pkName.data(), NAPI_AUTO_LENGTH, &privateLabel);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        ns = napi_create_string_utf8(env, pkStr.data(), NAPI_AUTO_LENGTH, &nvPrivate);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        ns = napi_set_property(env, result, privateLabel, nvPrivate);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto pubKStr = WireGuard::crypto::bin32Array2Base64(pub);
        std::string pubName = "publicKey";
        napi_value publicLabel;
        napi_value nvPublic;
        ns = napi_create_string_utf8(env, pubName.data(), NAPI_AUTO_LENGTH, &publicLabel);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        ns = napi_create_string_utf8(env, pubKStr.data(), NAPI_AUTO_LENGTH, &nvPublic);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        ns = napi_set_property(env, result, publicLabel, nvPublic);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        return result;

    } catch (const std::exception &e) {
        napi_throw_error(env, "生成密钥对", e.what());
        return nullptr;
    }
}

static napi_value NAPI_Global_genPrivateKey(napi_env env, napi_callback_info info) {

    try {
        napi_status ns;
        WireGuard::PrivateKey key;
        WireGuard::crypto::generatePrivateKey(key);

        auto pkStr = WireGuard::crypto::bin32Array2Base64(key);

        napi_value nvPrivate;
        ns = napi_create_string_utf8(env, pkStr.data(), NAPI_AUTO_LENGTH, &nvPrivate);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        return nvPrivate;
    } catch (const std::exception &e) {
        napi_throw_error(env, "获取私钥", e.what());
        return nullptr;
    }
}

static napi_value NAPI_Global_genPublicKey(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        napi_value nvPublic;
        size_t argc = 1;
        napi_value args[argc];
        napi_value arkTs;
        ns = napi_get_cb_info(env, info, &argc, args, &arkTs, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        size_t len;
        ns = napi_get_value_string_utf8(env, args[0], nullptr, 0, &len);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        std::vector<char> buf(len + 1);
        ns = napi_get_value_string_utf8(env, args[0], buf.data(), len + 1, &len);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        WireGuard::PrivateKey privateKey = WireGuard::crypto::base642Bin32Array(std::string(buf.data(), len));
        WireGuard::PublicKey pub;
        WireGuard::crypto::generatePublicKey(pub, privateKey);

        auto pubKStr = WireGuard::crypto::bin32Array2Base64(pub);
        ns = napi_create_string_utf8(env, pubKStr.data(), NAPI_AUTO_LENGTH, &nvPublic);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        return nvPublic;
    } catch (const std::exception &e) {
        napi_throw_error(env, "获取公钥", e.what());
        return nullptr;
    }
}

static napi_value NAPI_Global_readWGConf(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        size_t len;
        ns = napi_get_value_string_utf8(env, args[0], nullptr, 0, &len);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        std::vector<char> buf(len + 1);
        ns = napi_get_value_string_utf8(env, args[0], buf.data(), len + 1, &len);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        WireGuard::Tools::WGConf entity = WireGuard::Tools::readConfFileToEntity(std::string(buf.data(), len));
        return NapiTools::createNvForWGConf(env, entity);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}


static napi_value NAPI_Global_isIpv4(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "isIPv4参数");
        bool result = WireGuard::Tools::isIPv4(nvContent);

        return NapiTools::makeNapiBool(env, result);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}

static napi_value NAPI_Global_isIpv6(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "isIPv6参数");
        bool result = WireGuard::Tools::isIPv6(nvContent);

        return NapiTools::makeNapiBool(env, result);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}
static napi_value NAPI_Global_isIpAddress(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "isIpAddress参数");
        bool result = WireGuard::Tools::isValidIPAddress(nvContent);

        return NapiTools::makeNapiBool(env, result);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}

static napi_value NAPI_Global_isValidDomain(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "isValidDomain参数");
        bool result = WireGuard::Tools::isValidDomain(nvContent);

        return NapiTools::makeNapiBool(env, result);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}
static napi_value NAPI_Global_isValidBase64Key(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "isValidBase64Key参数");
        bool result = WireGuard::Tools::isValidBase64Key(nvContent);

        return NapiTools::makeNapiBool(env, result);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}
// 将域名转为IP，优先IPv4，失败则尝试IPv6
static napi_value NAPI_Global_dnsToIp(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "dnsToIp参数");
        LOG_INFO("dnsToIp: domain=%{public}s", nvContent.c_str());
        auto ip = WireGuard::DNS::readDomainToIpPreferIpv4(nvContent);
        auto ipStr = ip.toIpStr();
        LOG_INFO("dnsToIp: resolved=%{public}s", ipStr.c_str());
        return NapiTools::makeNapiString(env, ipStr);
    } catch (const std::exception &e) {
        LOG_ERROR("dnsToIp failed: %{public}s", e.what());
        std::string errMsg = "dnsToIp: " + std::string(e.what());
        napi_throw_error(env, nullptr, errMsg.c_str());
        return nullptr;
    }
}

// 将域名转为指定类型的IP（type: 4=IPv4, 6=IPv6）
static napi_value NAPI_Global_dnsToIpWithType(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 2;
        napi_value args[2];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "dnsToIpWithType参数");
        int32_t typeVal;
        ns = napi_get_value_int32(env, args[1], &typeVal);
        if (ns != napi_ok) {
            throw WireGuard::WGException("获取type参数失败");
        }
        auto ipType = static_cast<WireGuard::DNS::IPType>(typeVal);
        LOG_INFO("dnsToIpWithType: domain=%{public}s, type=%{public}d", nvContent.c_str(), typeVal);
        auto ip = WireGuard::DNS::readDomainToIp(nvContent, ipType);
        auto ipStr = ip.toIpStr();
        LOG_INFO("dnsToIpWithType: resolved=%{public}s", ipStr.c_str());
        return NapiTools::makeNapiString(env, ipStr);
    } catch (const std::exception &e) {
        LOG_ERROR("dnsToIpWithType failed: %{public}s", e.what());
        std::string errMsg = "dnsToIpWithType: " + std::string(e.what());
        napi_throw_error(env, nullptr, errMsg.c_str());
        return nullptr;
    }
}

// 向指定DNS服务器直接查询域名（绕过系统解析器，规避路由器NAT硬回流返回内网IP）
// type: 4=IPv4(A记录), 6=IPv6(AAAA记录)；server: DNS服务器IPv4地址
static napi_value NAPI_Global_dnsToIpFromServer(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 3;
        napi_value args[3];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }

        auto nvContent = NapiTools::napiGetString(env, args[0], "dnsToIpFromServer参数domain");
        int32_t typeVal;
        ns = napi_get_value_int32(env, args[1], &typeVal);
        if (ns != napi_ok) {
            throw WireGuard::WGException("获取type参数失败");
        }
        auto nvServer = NapiTools::napiGetString(env, args[2], "dnsToIpFromServer参数server");
        auto ipType = static_cast<WireGuard::DNS::IPType>(typeVal);
        LOG_INFO("dnsToIpFromServer: domain=%{public}s, type=%{public}d, server=%{public}s",
                 nvContent.c_str(), typeVal, nvServer.c_str());
        auto ip = WireGuard::DNS::readDomainToIpFromDnsServer(nvContent, ipType, nvServer);
        auto ipStr = ip.toIpStr();
        LOG_INFO("dnsToIpFromServer: resolved=%{public}s", ipStr.c_str());
        return NapiTools::makeNapiString(env, ipStr);
    } catch (const std::exception &e) {
        LOG_ERROR("dnsToIpFromServer failed: %{public}s", e.what());
        std::string errMsg = "dnsToIpFromServer: " + std::string(e.what());
        napi_throw_error(env, nullptr, errMsg.c_str());
        return nullptr;
    }
}

// ===== 域名解析（连接时的解析与「解析测试」用） =====
//
// 与核心自愈时的重解析是同一套流程（见 src/wg/tools/peer_domain.h）：为该域名填写的解析 DNS、
// 域名的权威服务器、系统解析器三路并发，按这个顺序取第一个返回地址的来源；
// 直查不经过系统 DNS 缓存。直查可能要等几秒，放到异步线程里做，不阻塞 JS 线程。

/** 参数没读对时的报错前缀：宿主侧据此判断"接口不可用"并退回本地解析流程 */
static const char *kResolveArgError = "resolveDomain参数错误";

/** 一次异步解析的输入与输出：JS 线程创建，工作线程填写，完成回调里销毁 */
struct ResolveDomainWork {
    bool authoritativeOnly = false; // true=只向权威服务器查询
    std::string domain;
    WireGuard::DnsPrefer prefer = WireGuard::DnsPrefer::PREFER_IPV4;
    WireGuard::DnsScope scope = WireGuard::DnsScope::PREFER_WAN;
    std::vector<std::string> dnsServers;
    std::string address; // 解析出的地址
    std::string source; // 完整解析流程：采用的来源（配置DNS(x)、权威(x)、系统、公网DNS(x)）
    std::string note; // 完整解析流程：补充说明（如结果为私网地址、改用了公网 DNS）
    std::string server; // 权威查询：应答的权威服务器
    std::string error; // 非空表示失败
    napi_deferred deferred = nullptr;
};

/** 工作线程：只碰 work，不碰 env */
static void ResolveDomainExecute(napi_env env, void *data) {
    (void) env;
    auto *work = static_cast<ResolveDomainWork *>(data);
    try {
        if (work->authoritativeOnly) {
            // 发现权威服务器要查 NS：公共递归 DNS 排最前，用户填的放最后。
            // 用户填的可能是台权威服务器（如把阿里云给域名的 dns31.hichina.com 填了进来），
            // 它不做递归、答案不可信；核心只采信支持递归的服务器给出的答案
            std::vector<std::string> bootstrapServers = {"223.5.5.5", "119.29.29.29"};
            bootstrapServers.insert(bootstrapServers.end(), work->dnsServers.begin(), work->dnsServers.end());
            const WireGuard::Tools::AuthoritativeAnswer answer =
                WireGuard::Tools::resolvePeerDomainAuthoritative(work->domain, work->prefer, bootstrapServers);
            work->address = answer.address.toIpStr();
            work->server = answer.server;
            LOG_INFO("resolveDomainAuthoritative: domain=%{public}s resolved=%{public}s（应答的权威服务器 %{public}s）",
                     work->domain.c_str(), work->address.c_str(), work->server.c_str());
        } else {
            WireGuard::Tools::DomainResolver resolver = WireGuard::Tools::makeSystemDomainResolver();
            resolver.dnsServers = work->dnsServers;
            WireGuard::Tools::DomainResolveReport report;
            const WireGuard::IPAddress address =
                WireGuard::Tools::resolvePeerDomain(work->domain, work->prefer, work->scope, resolver, report);
            work->address = address.toIpStr();
            work->source = report.source;
            work->note = report.note;
            LOG_INFO("resolveDomain: domain=%{public}s resolved=%{public}s（来源 %{public}s）", work->domain.c_str(),
                     work->address.c_str(), report.source.c_str());
            // 其余来源给出了不同的地址：多半是系统解析器（或填写的 DNS）的缓存还停在旧地址
            for (const auto &other: report.others) {
                LOG_WARN("resolveDomain: domain=%{public}s 另有来源给出不同地址：%{public}s", work->domain.c_str(),
                         other.c_str());
            }
            // 没有给出结果的来源及原因（如填写的 DNS 是域名却解析不出来、对方不提供普通 DNS）
            for (const auto &failure: report.failures) {
                LOG_INFO("resolveDomain: domain=%{public}s 没有结果的来源：%{public}s", work->domain.c_str(),
                         failure.c_str());
            }
            if (!report.note.empty()) {
                LOG_INFO("resolveDomain: domain=%{public}s：%{public}s", work->domain.c_str(), report.note.c_str());
            }
        }
    } catch (const std::exception &e) {
        work->error = e.what();
    } catch (...) {
        work->error = "未知异常";
    }
}

/** 给对象设置一个字符串属性；建不出来就跳过，不影响其余属性 */
static void setStringProperty(napi_env env, const napi_value object, const char *name, const std::string &value) {
    napi_value key = nullptr;
    napi_value item = nullptr;
    if (napi_create_string_utf8(env, name, NAPI_AUTO_LENGTH, &key) != napi_ok ||
        napi_create_string_utf8(env, value.c_str(), NAPI_AUTO_LENGTH, &item) != napi_ok) {
        return;
    }
    napi_set_property(env, object, key, item);
}

/** JS 线程：兑现或驳回 Promise，并释放 work */
static void ResolveDomainComplete(napi_env env, napi_status status, void *data) {
    (void) status;
    auto *work = static_cast<ResolveDomainWork *>(data);
    napi_value outcome = nullptr;
    if (work->error.empty()) {
        napi_create_object(env, &outcome);
        setStringProperty(env, outcome, "address", work->address);
        if (work->authoritativeOnly) {
            setStringProperty(env, outcome, "server", work->server);
        } else {
            setStringProperty(env, outcome, "source", work->source);
            setStringProperty(env, outcome, "note", work->note);
        }
        napi_resolve_deferred(env, work->deferred, outcome);
    } else {
        napi_value message = nullptr;
        napi_create_string_utf8(env, work->error.c_str(), NAPI_AUTO_LENGTH, &message);
        napi_create_error(env, nullptr, message, &outcome);
        napi_reject_deferred(env, work->deferred, outcome);
    }
    delete work;
}

/**
 * 发起一次异步域名解析，返回 Promise
 *
 * @param authoritativeOnly true=只向权威服务器查询，参数为 (domain, dnsMode, dnsServers)，
 *                          返回 { address, server }；
 *                          false=完整解析流程，参数为 (domain, dnsMode, dnsScope, dnsServers)，
 *                          返回 { address, source, note }
 * @throws 参数没读对（报错带 kResolveArgError 前缀）或异步任务建不起来时抛出异常
 */
static napi_value StartResolveDomain(napi_env env, napi_callback_info info, const bool authoritativeOnly) {
    constexpr size_t maxArgc = 4;
    const size_t expectedArgc = authoritativeOnly ? 3 : 4;
    size_t argc = maxArgc;
    napi_value args[maxArgc] = {};
    if (napi_get_cb_info(env, info, &argc, args, nullptr, nullptr) != napi_ok || argc < expectedArgc) {
        throw WireGuard::WGException("%s：参数个数应为 %d", kResolveArgError, static_cast<int>(expectedArgc));
    }
    auto *work = new ResolveDomainWork();
    work->authoritativeOnly = authoritativeOnly;
    try {
        work->domain = NapiTools::napiGetString(env, args[0], "domain");
        // dnsMode 取值与宿主侧 DnsResolveMode 一致：决定每个来源内部先要 IPv4 还是 IPv6
        int32_t dnsMode = 0;
        if (napi_get_value_int32(env, args[1], &dnsMode) != napi_ok || dnsMode < 0 || dnsMode > 3) {
            throw WireGuard::WGException("dnsMode 应为 0~3 的整数");
        }
        work->prefer = static_cast<WireGuard::DnsPrefer>(dnsMode);
        if (!authoritativeOnly) {
            // dnsScope 取值与宿主侧 DnsScope 一致
            int32_t dnsScope = 0;
            if (napi_get_value_int32(env, args[2], &dnsScope) != napi_ok || dnsScope < 0 || dnsScope > 1) {
                throw WireGuard::WGException("dnsScope 应为 0 或 1");
            }
            work->scope = static_cast<WireGuard::DnsScope>(dnsScope);
        }
        work->dnsServers = NapiTools::napiGetStringArray(env, args[expectedArgc - 1], "dnsServers");
    } catch (const std::exception &e) {
        delete work;
        throw WireGuard::WGException("%s：%s", kResolveArgError, e.what());
    }

    napi_deferred deferred = nullptr;
    napi_value promise = nullptr;
    if (napi_create_promise(env, &deferred, &promise) != napi_ok) {
        delete work;
        throw WireGuard::WGException("%s：创建 Promise 失败", kResolveArgError);
    }
    work->deferred = deferred;
    napi_value resourceName = nullptr;
    napi_create_string_utf8(env, authoritativeOnly ? "resolveDomainAuthoritative" : "resolveDomain", NAPI_AUTO_LENGTH,
                            &resourceName);
    napi_async_work asyncWork = nullptr;
    if (napi_create_async_work(env, nullptr, resourceName, ResolveDomainExecute, ResolveDomainComplete, work,
                               &asyncWork) != napi_ok) {
        // 任务没建成，完成回调不会被调用：这里自己释放
        delete work;
        throw WireGuard::WGException("%s：创建异步任务失败", kResolveArgError);
    }
    if (napi_queue_async_work(env, asyncWork) != napi_ok) {
        // 提交失败：注销任务，完成回调仍会执行并释放 work
        napi_delete_async_work(env, asyncWork);
        throw WireGuard::WGException("%s：提交异步任务失败", kResolveArgError);
    }
    return promise;
}

// 解析对端域名（连接时的解析与「解析测试」用）：与核心自愈时的重解析同一套流程
// 参数：domain、dnsMode、dnsScope、dnsServers（string[]，可为空）
// 返回：{ address, source, note }——地址、采用的来源、补充说明
static napi_value NAPI_Global_resolveDomain(napi_env env, napi_callback_info info) {
    try {
        return StartResolveDomain(env, info, false);
    } catch (const std::exception &e) {
        LOG_ERROR("resolveDomain failed: %{public}s", e.what());
        napi_throw_error(env, nullptr, e.what());
        return nullptr;
    }
}

// 只向域名的权威服务器查询（「解析测试」用，与系统解析的结果并排）
// 参数：domain、dnsMode、dnsServers（string[]，可为空）；返回 { address, server }——地址、应答的权威服务器
static napi_value NAPI_Global_resolveDomainAuthoritative(napi_env env, napi_callback_info info) {
    try {
        return StartResolveDomain(env, info, true);
    } catch (const std::exception &e) {
        LOG_ERROR("resolveDomainAuthoritative failed: %{public}s", e.what());
        napi_throw_error(env, nullptr, e.what());
        return nullptr;
    }
}

static napi_value NAPI_Global_wgToOfficialStr(napi_env env, napi_callback_info info) {
    try {
        napi_status ns;
        size_t argc = 1;
        napi_value args[argc];
        ns = napi_get_cb_info(env, info, &argc, args, nullptr, nullptr);
        if (ns != napi_ok) {
            throw WireGuard::WGException("napi调用异常");
        }
        auto entity = NapiTools::napiGetWGConf2Entity(env, args[0]);
        auto result = WireGuard::Tools::wgConfToOfficialConfigStr(entity);
        return NapiTools::makeNapiString(env, result);
    } catch (const std::exception &e) {
        napi_throw_error(env, "读取异常", e.what());
        return nullptr;
    }
}
EXTERN_C_START
static napi_value Init(napi_env env, napi_value exports) {
    wg_napi::Init(env, exports);
    napi_property_descriptor desc[] = {
        {        "makeKeyPair", nullptr,      NAPI_Global_makeKeyPair, nullptr, nullptr, nullptr, napi_default, nullptr},
        {      "genPrivateKey", nullptr,    NAPI_Global_genPrivateKey, nullptr, nullptr, nullptr, napi_default, nullptr},
        {       "genPublicKey", nullptr,     NAPI_Global_genPublicKey, nullptr, nullptr, nullptr, napi_default, nullptr},
        {         "readWGConf", nullptr,       NAPI_Global_readWGConf, nullptr, nullptr, nullptr, napi_default, nullptr},
        {             "isIpv4", nullptr,           NAPI_Global_isIpv4, nullptr, nullptr, nullptr, napi_default, nullptr},
        {             "isIpv6", nullptr,           NAPI_Global_isIpv6, nullptr, nullptr, nullptr, napi_default, nullptr},
        {        "isIpAddress", nullptr,      NAPI_Global_isIpAddress, nullptr, nullptr, nullptr, napi_default, nullptr},
        {      "isValidDomain", nullptr,    NAPI_Global_isValidDomain, nullptr, nullptr, nullptr, napi_default, nullptr},
        {   "isValidBase64Key", nullptr, NAPI_Global_isValidBase64Key, nullptr, nullptr, nullptr, napi_default, nullptr},
        {            "dnsToIp", nullptr,          NAPI_Global_dnsToIp, nullptr, nullptr, nullptr, napi_default, nullptr},
        {    "dnsToIpWithType", nullptr,  NAPI_Global_dnsToIpWithType, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"dnsToIpFromServer", nullptr, NAPI_Global_dnsToIpFromServer, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"resolveDomain", nullptr, NAPI_Global_resolveDomain, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"resolveDomainAuthoritative", nullptr, NAPI_Global_resolveDomainAuthoritative, nullptr, nullptr, nullptr, napi_default, nullptr},
        {"wgConfToOfficialStr", nullptr,  NAPI_Global_wgToOfficialStr, nullptr, nullptr, nullptr, napi_default, nullptr},
    };
    napi_define_properties(env, exports, sizeof(desc) / sizeof(desc[0]), desc);
    return exports;
}
EXTERN_C_END

static napi_module demoModule = {
    .nm_version = 1,
    .nm_flags = 0,
    .nm_filename = nullptr,
    .nm_register_func = Init,
    .nm_modname = "wg_tunnel",
    .nm_priv = ((void *) 0),
    .reserved = {0},
};

extern "C" __attribute__((constructor)) void RegisterTunnelModule(void) { napi_module_register(&demoModule); }
