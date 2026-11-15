// wg-harmonyos 网络切换 VPN 被杀异常时序（2026-11-15 回归分析）
// .dsl 是真源，同名 .svg 为派生物，变更后经 design-suite render_c4 重渲染。
// 描述：开VPN→关WiFi→VPN被杀必现的三条因果链（主链=握手降级判死循环；并行链=冻结误杀）。
// 根因与修复见提交：master-cpp「握手不再先降级后发送+socket换fd竞态」、
// open-core「P1止血——漫游不再强制握手+门控统一+冻结误杀防护」。
workspace {
  model {
    net = softwareSystem "网络环境" "WiFi/蜂窝切换"
    vea = softwareSystem "VEA进程(ArkTS)" "VpnSessionManager 恢复决策"
    core = softwareSystem "C层Device" "心跳/判死/发送"
    noise = softwareSystem "Noise握手状态机" "会话状态与降级"
    sock = softwareSystem "UDPSocket" "读写/换fd"
    vpn = softwareSystem "系统VPN(tun)" "create/destroy"
    main = softwareSystem "主进程守护" "消歧/修复/回滚"

    net -> core "网络切换"
    core -> vea "SOCKET_ERROR上报"
    vea -> core "漫游/握手/restart"
    core -> noise "构造握手消息"
    noise -> core "会话状态"
    core -> sock "write/swap"
    sock -> core "发送结果"
    vea -> vpn "stopServer/destroy"
    main -> vea "查询/强重启"
    vea -> main "状态广播"
  }
  views {
    dynamic vea vpn_kill_seq_v2 {
      default
      autolayout tb

      net -> core "关WiFi, 蜂窝接管, 发包失败"
      core -> vea "SOCKET_ERROR(连续3次失败)"
      vea -> core "count=1: 换fd漫游+强制握手"
      core -> noise "构造握手消息(尚未发送)"
      noise -> core "会话降级为不可发数据"
      core -> sock "write 握手包"
      sock -> core "ENETUNREACH: 包没发出"
      core -> sock "心跳每5s重试握手, 仍不可达"
      core -> vea "120s无入站: 判死SOCKET_ERROR"
      vea -> core "count=3: 升级整体restart"
      vea -> vpn "destroy系统VPN(回到判死循环)"
      main -> vea "并行链: 90s无通知发查询"
      vea -> main "回复迟到(主线程DNS阻塞)"
      main -> vea "误判冻结: 强重启杀健康VEA"
      vea -> main "无网重启失败THROW"
      main -> vea "回滚开关: VPN永久死"
    }
  }
}
