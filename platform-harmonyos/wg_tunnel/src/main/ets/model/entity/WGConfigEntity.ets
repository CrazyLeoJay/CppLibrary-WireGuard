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

import { DeviceConfig, IPAddress, IPAddressArea, PeerConfig, WGConf } from './napi_entity';
import native from 'libwg_tunnel.so';
import { SiteUrlType } from '../../../../../Index';

/**
 * 额外补充的vpn配置
 */
export interface VPNConfig {
  /**
   * vpn 局域网地址列表（支持 v4/v6 多地址双栈）。
   * 每项需要掩码：如果要访问vpn局域网中其他设备，跟服务端的掩码配置一样，
   * 如果是单点访问，直接32/128。
   */
  vpnIps: IPAddressArea[],
  dns?: IPAddress[], //
  mtu?: number, // mtu 空则为自动
  excludedApplications?: string[], // 排除的应用包名列表
  includedApplications?: string[], // 包含的应用包名列表
}

/**
 * 启动vpn需要的配置
 */
export interface WGDeviceConfig {
  name: string; // 配置名称
  vpn: VPNConfig, // vpn调用补充配置
  device: DeviceConfig,
  peers: PeerConfig[],
}

/**
 * 数据库中存储的数据
 * 相对于配置文件，只是多了一个名称，后面进行拓展
 */
export interface WGDBConf {
  name: string; // 配置名称
  conf: WGConf, // 配置文件，包含了vpn配置
}
