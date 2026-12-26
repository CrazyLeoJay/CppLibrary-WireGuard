/*
 * Copyright [2026] @github-crazyleojay (crazyleojay@163.com/gmail.com)
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
import BuildProfile from './BuildProfile';
import { setLLogDebugMode } from './src/main/ets/tools/LLog';

setLLogDebugMode(BuildProfile.DEBUG)

export * from './src/main/ets/model/WGHelper';

export * from './src/main/ets/model/WGConnect';

export * from './src/main/ets/model/WGConfig';

export * from './src/main/ets/model/WGEvent';

export * from './src/main/ets/model/WGTools';

export { SortColumnName, QueryWhere } from './src/main/ets/model/db/WGDao';

export { LLog } from './src/main/ets/tools/LLog';

export { WgStrings } from './src/main/ets/tools/WgStrings';

export * from './src/main/ets/error/WGAppException';

export * from './src/main/ets/error/WGEventThrow';

export { default as Tools } from './src/main/ets/tools/tools';

export * from './src/main/ets/tools/http';

export * from './src/main/ets/tools/DnsResolve';

export * from './src/main/ets/model/entity/napi_entity';

export * from './src/main/ets/model/entity/WGConfigEntity';

export * from './src/main/ets/model/entity/PeerEditConfig';

export * from './src/main/ets/model/entity/ClientEditConfig';

export * from './src/main/ets/model/entity/AppFilterMode';

export * from './src/main/ets/model/entity/AppFilterMeta';

export * from './src/main/ets/model/RouteSkipPolicy';

export * from './src/main/ets/model/ClipboardParser';

export * from './src/main/ets/model/WGSettingsPrefs';

export * from './src/main/ets/model/ShareRecordParser';

export { VpnEventTag } from './src/main/ets/model/entity/VPNEventStatusParams';

export { VpnConfigAction, VpnConfigRequestParams } from './src/main/ets/model/entity/VpnConfigAction';

// 连通性探针（设置页开关；独立服务，运行在应用主进程，不依附 VPN 进程）
export { netProbeState, netProbeService } from './src/main/ets/probe/NetProbeService';

// VPN保活机制（长时任务 + 通知 + 后台隧道健康守护），供UIAbility复用
export * from './src/main/ets/keepalive/VpnKeepAliveManager';

export * from './src/main/ets/keepalive/LongTaskModel';
