#!/usr/bin/env bash
# 真实 TUN 三节点组网集成测试（Hub-and-Spoke）
#
# 在一个特权容器里建 3 个网络命名空间，各跑一个 wg_node 进程（真实 TUN + 真实 UDP + 内核协议栈）：
#
#        ca(10.0.0.2) ──veth── srv(10.0.0.1，开启转发) ──veth── cb(10.0.0.3)
#
# 两个客户端之间没有直连路由（不配默认路由），彼此只能经隧道互通。验证内容：
# 建链耗时、客户端之间双向 ping（丢包、延迟）、跨 120 秒重握手点的长跑、iperf3 吞吐、节点能否正常关闭。
#
# 运行（需要 --privileged：/dev/net/tun、网络命名空间、写内核参数；镜像里需有 ip、ping，iperf3 可选）：
#   docker run --rm --privileged -v <仓库>:/work cpp14-dev:latest \
#     bash tests/integration/run-mesh-integration.sh
# 可调环境变量：WG_IT_PINGS（短 ping 次数，默认 100）、WG_IT_LONG_SECONDS（长跑秒数，默认 135）、
#   WG_IT_IPERF_SECONDS（每次 iperf3 时长，默认 15）、WG_IT_RUN（工作目录，默认 /tmp/wg-mesh-it）、
#   WG_IT_SKIP_LONG=1 / WG_IT_SKIP_IPERF=1（跳过长跑 / iperf3）

set -u

ROOT=${WG_REPO:-/work}
BIN="$ROOT/build-docker/tests/integration/wg_node"
RUN=${WG_IT_RUN:-/tmp/wg-mesh-it}
PINGS=${WG_IT_PINGS:-100}
LONG_SECONDS=${WG_IT_LONG_SECONDS:-135}
IPERF_SECONDS=${WG_IT_IPERF_SECONDS:-15}

NS_SRV=wg-it-srv
NS_CA=wg-it-ca
NS_CB=wg-it-cb
SRV_A=172.30.0.1 # srv 侧，连 ca
CA_IP=172.30.0.2
SRV_B=172.30.1.1 # srv 侧，连 cb
CB_IP=172.30.1.2
PORT=51820

result=0

log() { printf '[IT] %s\n' "$*"; }

# 在指定命名空间里执行命令
n() { local ns=$1; shift; ip netns exec "$ns" "$@"; }

# 自 epoch 起的秒数
now() { date +%s.%N; }

# 判定失败并记录（参数：0 表示通过）
check() { if [ "$1" != "0" ]; then result=1; fi; }

cleanup() {
    for ns in "$NS_CA" "$NS_CB" "$NS_SRV"; do
        for pid in $(ip netns pids "$ns" 2>/dev/null); do kill "$pid" 2>/dev/null; done
    done
    sleep 1
    for ns in "$NS_CA" "$NS_CB" "$NS_SRV"; do ip netns del "$ns" 2>/dev/null; done
    ip link del veth-ca 2>/dev/null
    ip link del veth-cb 2>/dev/null
}
trap cleanup EXIT

# ---- 前置检查 ----
[ -x "$BIN" ] || { log "找不到 $BIN，先编译：cmake --build build-docker --target wg_node"; exit 2; }
for t in ip ping; do
    command -v "$t" >/dev/null 2>&1 || { log "缺少工具 $t（apt-get install -y iproute2 iputils-ping）"; exit 2; }
done
[ -c /dev/net/tun ] || { log "容器里没有 /dev/net/tun（需要 --privileged）"; exit 2; }
HAVE_IPERF=0
command -v iperf3 >/dev/null 2>&1 && HAVE_IPERF=1
rm -rf "$RUN"; mkdir -p "$RUN"

# ---- 密钥 ----
read -r S_PRIV S_PUB < <("$BIN" keygen | awk '{print $3}' | tr '\n' ' ')
read -r A_PRIV A_PUB < <("$BIN" keygen | awk '{print $3}' | tr '\n' ' ')
read -r B_PRIV B_PUB < <("$BIN" keygen | awk '{print $3}' | tr '\n' ' ')

# ---- 网络：ca—srv、cb—srv 两条 veth，客户端之间没有直连路由 ----
for ns in "$NS_SRV" "$NS_CA" "$NS_CB"; do
    ip netns add "$ns"
    n "$ns" ip link set lo up
done
ip link add veth-ca type veth peer name veth-ca-srv
ip link add veth-cb type veth peer name veth-cb-srv
ip link set veth-ca netns "$NS_CA"
ip link set veth-ca-srv netns "$NS_SRV"
ip link set veth-cb netns "$NS_CB"
ip link set veth-cb-srv netns "$NS_SRV"
n "$NS_CA" ip addr add "$CA_IP/30" dev veth-ca
n "$NS_CA" ip link set veth-ca up
n "$NS_CB" ip addr add "$CB_IP/30" dev veth-cb
n "$NS_CB" ip link set veth-cb up
n "$NS_SRV" ip addr add "$SRV_A/30" dev veth-ca-srv
n "$NS_SRV" ip link set veth-ca-srv up
n "$NS_SRV" ip addr add "$SRV_B/30" dev veth-cb-srv
n "$NS_SRV" ip link set veth-cb-srv up
# 服务端转发；包从 tun 进、tun 出，关闭 ICMP 重定向（客户端也忽略重定向）
n "$NS_SRV" sh -c 'echo 1 > /proc/sys/net/ipv4/ip_forward
for f in all veth-ca-srv veth-cb-srv; do echo 0 > /proc/sys/net/ipv4/conf/$f/send_redirects; done'
for ns in "$NS_CA" "$NS_CB"; do n "$ns" sh -c 'echo 0 > /proc/sys/net/ipv4/conf/all/accept_redirects'; done
if n "$NS_CA" ping -q -n -c 1 -W 1 "$CB_IP" >/dev/null 2>&1; then
    log "意外：ca 未经隧道就能直达 cb（$CB_IP），拓扑不成立"; exit 2
fi
log "拓扑就绪：ca、cb 之间无直连路由，只能经 srv 转发"

# ---- 配置：客户端指向服务端 ----
# 服务端的 Peer 本应是纯被动（标准服务端配置不写 Endpoint，对端地址靠握手学习），但 conf 解析器
# 要求每个 Peer 必须有 Endpoint（见 conf_file.cpp 的 "Peer Endpoint 地址不能为空"），这里给一个
# 不可达的占位端点：客户端首个握手包到达后，服务端即学习到真实地址（handleInitiation → updateEndpoint）。
# 纯被动服务端的行为由同进程回归测试覆盖（test_mesh_relay.cpp、test_handshake_guards.cpp）。
cat > "$RUN/srv.conf" <<EOF
[Interface]
PrivateKey = $S_PRIV
Address = 10.0.0.1/24
ListenPort = $PORT

[Peer]
PublicKey = $A_PUB
Endpoint = 127.0.0.1:9
AllowedIPs = 10.0.0.2/32

[Peer]
PublicKey = $B_PUB
Endpoint = 127.0.0.1:9
AllowedIPs = 10.0.0.3/32
EOF
cat > "$RUN/ca.conf" <<EOF
[Interface]
PrivateKey = $A_PRIV
Address = 10.0.0.2/24

[Peer]
PublicKey = $S_PUB
Endpoint = $SRV_A:$PORT
AllowedIPs = 10.0.0.0/24
PersistentKeepalive = 15
EOF
cat > "$RUN/cb.conf" <<EOF
[Interface]
PrivateKey = $B_PRIV
Address = 10.0.0.3/24

[Peer]
PublicKey = $S_PUB
Endpoint = $SRV_B:$PORT
AllowedIPs = 10.0.0.0/24
PersistentKeepalive = 15
EOF

# 等某命名空间里的 wg0 出现
wait_tun() { for _ in $(seq 1 50); do n "$1" ip link show wg0 >/dev/null 2>&1 && return 0; sleep 0.1; done; return 1; }

# tun 创建后再关一次重定向：服务端从 wg0 进、wg0 出，内核会向客户端发 ICMP 重定向
no_redirects() {
    n "$1" sh -c 'for f in all wg0; do
        echo 0 > /proc/sys/net/ipv4/conf/$f/send_redirects
        echo 0 > /proc/sys/net/ipv4/conf/$f/accept_redirects
    done'
}

# ---- 先起服务端（真实部署里服务端一直在监听），配置其 tun ----
n "$NS_SRV" "$BIN" run "$RUN/srv.conf" wg0 0 > "$RUN/$NS_SRV.log" 2>&1 &
wait_tun "$NS_SRV" || { log "服务端 tun 未出现"; exit 2; }
n "$NS_SRV" ip addr add 10.0.0.1/24 dev wg0
n "$NS_SRV" ip link set wg0 up mtu 1420
no_redirects "$NS_SRV"
sleep 0.3 # 留出服务端 socket 绑定完成的余量

# ---- 再起客户端：第一个 ping 触发握手，记录从启动到首次连通的耗时 ----
T_HS=$(now)
for pair in "$NS_CA ca 10.0.0.2" "$NS_CB cb 10.0.0.3"; do
    read -r ns name addr <<<"$pair"
    n "$ns" "$BIN" run "$RUN/$name.conf" wg0 0 > "$RUN/$ns.log" 2>&1 &
done
wait_tun "$NS_CA" && n "$NS_CA" ip addr add 10.0.0.2/24 dev wg0 && n "$NS_CA" ip link set wg0 up mtu 1420 && no_redirects "$NS_CA"
wait_tun "$NS_CB" && n "$NS_CB" ip addr add 10.0.0.3/24 dev wg0 && n "$NS_CB" ip link set wg0 up mtu 1420 && no_redirects "$NS_CB"
LINK_OK=1
for pair in "$NS_CA ca" "$NS_CB cb"; do
    read -r ns name <<<"$pair"
    t=$(now); ok=1
    for _ in $(seq 1 150); do
        if n "$ns" ping -q -n -c 1 -W 1 10.0.0.1 >/dev/null 2>&1; then break; fi
        sleep 0.1
    done
    t2=$(now)
    n "$ns" ping -q -n -c 1 -W 1 10.0.0.1 >/dev/null 2>&1 || ok=0
    if [ "$ok" = "1" ]; then
        log "建链成功：$name → 10.0.0.1 首次连通，客户端启动后 $(awk -v a="$t" -v b="$t2" 'BEGIN{printf "%.2f", b - a}') 秒"
    else
        LINK_OK=0; log "建链失败：$name 连不上 10.0.0.1"; check 1
    fi
done

# ping -q 的汇总："N packets transmitted, N received, X% packet loss" + "rtt min/avg/max/mdev = a/b/c/d ms"
# 输出："发送 接收 丢失%|min/avg/max/mdev"
ping_summary() { # 参数：命名空间 目标 次数 间隔
    n "$1" ping -q -n -c "$3" -i "$4" -W 2 "$2" 2>&1 | awk -F', ' '
        /packets transmitted/ { split($1, a, " "); tx = a[1]; rx = $2 + 0; split($3, b, "%"); loss = b[1] + 0 }
        /^rtt/ { split($0, c, " = "); split(c[2], r, " "); rtt = r[1] }
        END { printf "%s %s %s|%s\n", tx, rx, loss, rtt }'
}

# 输入 ping_summary 的结果，输出 0（无丢包）或 1
ping_bad() { awk '{ print ($3 == 0 && $1 == $2) ? 0 : 1 }'; }

if [ "$LINK_OK" = "1" ]; then
    # ---- 短 ping：两个客户端之间双向各 PINGS 个 ----
    for pair in "$NS_CA 10.0.0.3 ca→cb" "$NS_CB 10.0.0.2 cb→ca"; do
        read -r ns dst label <<<"$pair"
        s=$(ping_summary "$ns" "$dst" "$PINGS" 0.02)
        bad=$(printf '%s\n' "${s%%|*}" | ping_bad)
        check "$bad"
        log "短 ping $label：发送/接收/丢失 = ${s%%|*}%；rtt min/avg/max/mdev = ${s##*|} ms$( [ "$bad" = 0 ] && echo "" || echo "  ← 未通过")"
    done
    for pair in "$NS_CA 10.0.0.1 ca→srv" "$NS_CB 10.0.0.1 cb→srv"; do
        read -r ns dst label <<<"$pair"
        s=$(ping_summary "$ns" "$dst" 20 0.05)
        log "参考 $label（单跳）：发送/接收/丢失 = ${s%%|*}%；rtt min/avg/max/mdev = ${s##*|} ms"
    done

    # ---- 长跑：双向并发，跨越 120 秒重握手点，记录最大延迟及其出现的时间 ----
    if [ "${WG_IT_SKIP_LONG:-0}" != "1" ]; then
        log "长跑开始：双向并发 ping $LONG_SECONDS 秒（每 50ms 一个）……"
        # 按个数收尾，不用 -w 截止时间：截止时刻发出的最后一个探测收不到回包，会被记成丢包
        long_count=$((LONG_SECONDS * 20))
        n "$NS_CA" ping -n -D -i 0.05 -c "$long_count" -W 2 10.0.0.3 > "$RUN/long-ca.log" 2>&1 &
        P_LONG_CA=$!
        n "$NS_CB" ping -n -D -i 0.05 -c "$long_count" -W 2 10.0.0.2 > "$RUN/long-cb.log" 2>&1 &
        P_LONG_CB=$!
        # 只等这两个 ping：不带参数的 wait 会连常驻的节点进程一起等
        wait "$P_LONG_CA" "$P_LONG_CB"
        for pair in "$RUN/long-ca.log ca→cb" "$RUN/long-cb.log cb→ca"; do
            read -r f label <<<"$pair"
            # 行格式：[epoch] 64 bytes from x: icmp_seq=N ttl=63 time=R ms
            awk -v t0="$T_HS" -v label="$label" '
                /icmp_seq=/ && /time=/ {
                    for (i = 1; i <= NF; i++) if ($i ~ /^time=/) { t = substr($i, 6) + 0 }
                    ts = substr($1, 2, length($1) - 2) + 0 - t0
                    cnt++
                    if (t > mx) { mx = t; mxt = ts }
                    k = top + 1
                    while (k > 1 && rtt[k - 1] < t) { rtt[k] = rtt[k - 1]; at[k] = at[k - 1]; k-- }
                    if (k <= 5) { rtt[k] = t; at[k] = ts; if (top < 5) top++ }
                }
                /packets transmitted/ {
                    split($0, a, ", "); split(a[1], b, " "); tx = b[1]; rx = a[2] + 0
                    split(a[3], c, "%"); loss = c[1] + 0
                }
                END {
                    printf "[IT] 长跑 %s：发送 %s 接收 %s 丢失 %s%%；共 %d 个回包，最大 rtt %.3f ms（建链后 %.1f 秒）\n",
                           label, tx, rx, loss, cnt, mx, mxt
                    for (i = 1; i <= top; i++) printf "[IT]   延迟第 %d 高：%.3f ms（建链后 %.1f 秒）\n", i, rtt[i], at[i]
                    if (loss != 0 || tx != rx) bad = 1
                }
                END { exit bad }' "$f" || check 1
        done
    fi

    # ---- iperf3：TCP 双向 + UDP 固定速率（JSON 结果用 python3 解析）----
    if [ "$HAVE_IPERF" = "1" ] && [ "${WG_IT_SKIP_IPERF:-0}" != "1" ] && command -v python3 >/dev/null 2>&1; then
        n "$NS_CB" iperf3 -s -p 5201 > /dev/null 2>&1 &
        sleep 0.5
        for pair in "|ca→cb" "-R|cb→ca"; do
            flag=${pair%%|*}
            label=${pair##*|}
            n "$NS_CA" iperf3 -c 10.0.0.3 -p 5201 -t "$IPERF_SECONDS" $flag -J 2>/dev/null | python3 -c '
import json, sys
e = json.load(sys.stdin)["end"]
print("[IT] iperf3 TCP %s（%s 秒）：发送端 %.1f Mbps，接收端 %.1f Mbps" % (
    sys.argv[1], sys.argv[2], e["sum_sent"]["bits_per_second"] / 1e6, e["sum_received"]["bits_per_second"] / 1e6))
ret = 0 if e.get("error") is None else 1
sys.exit(ret)' "$label" "$IPERF_SECONDS" || { log "iperf3 TCP $label 失败"; check 1; }
        done
        n "$NS_CA" iperf3 -c 10.0.0.3 -p 5201 -u -b 50M -l 1200 -t "$IPERF_SECONDS" -J 2>/dev/null | python3 -c '
import json, sys
u = json.load(sys.stdin)["end"]["sum"]
print("[IT] iperf3 UDP ca→cb 固定 50 Mbps（1200 字节报文，%s 秒）：抖动 %.3f ms，丢包 %d/%d（%.2f%%），实际 %.1f Mbps" % (
    sys.argv[1], u["jitter_ms"], u.get("lost_packets", 0), u["packets"], u["lost_percent"], u["bits_per_second"] / 1e6))' "$IPERF_SECONDS" \
            || log "iperf3 UDP 结果解析失败"
    else
        log "跳过 iperf3（未安装 iperf3/python3，或已设置 WG_IT_SKIP_IPERF=1）"
    fi
fi

# ---- 收尾：停节点，确认没有流量时 close() 也能返回 ----
sleep 1 # 让 keepalive 等流量停下，确保关闭时 tun 上没有包
for ns in "$NS_CA" "$NS_CB" "$NS_SRV"; do
    for pid in $(ip netns pids "$ns" 2>/dev/null); do kill -TERM "$pid" 2>/dev/null; done
done
sleep 4
for ns in "$NS_SRV" "$NS_CA" "$NS_CB"; do
    log "节点 $ns：$(grep '^\[NODE\] stats' "$RUN/$ns.log" | tail -1 | sed 's/^\[NODE\] stats //')"
    ex=$(grep '^\[NODE\] exit' "$RUN/$ns.log" | tail -1 | sed 's/^\[NODE\] exit //')
    case "$ex" in
        close_returned=yes*) log "节点 $ns：关闭正常（$ex）" ;;
        *) log "节点 $ns：关闭异常（${ex:-无退出记录}）  ← 未通过"; check 1 ;;
    esac
done

if [ "$result" = "0" ]; then log "结果：全部通过"; else log "结果：存在未通过项（见上）"; fi
exit "$result"
