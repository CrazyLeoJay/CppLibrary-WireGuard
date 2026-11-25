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
 * 本端监听端口策略（纯函数，可单测）
 *
 * 端口稳定：记录首次连接端口，之后的换fd、读线程自愈、非手动重建、进程重启都在
 * 同一端口恢复——对端凭上次端点即可被动发起握手。只有「用户手动开启」重新取端口，
 * 或端口被占用时才切换并改记录。
 *
 * Created on 2026/11/25.
 * @author leojay`fu
 */

/** 端口号合法：1..65535 的整数（0 表示未指定/系统分配） */
export function isValidPort(port?: number): boolean {
  return port != undefined && Number.isInteger(port) && port > 0 && port <= 65535;
}

/**
 * 决定本次建链请求的监听端口
 * - 已记录端口（非手动重建/进程重启）：沿用首次连接端口，即使配置了监听端口也以记录为准
 *   （记录可能就是配置端口被占用后的退让端口，重建时不该再去撞那个占用）
 * - 否则用配置的监听端口
 * - 都没有：undefined，由系统分配，连接后记为首次连接端口
 *
 * @param recorded 已记录的首次连接端口
 * @param configured 配置里的监听端口
 */
export function resolveListenPort(recorded?: number, configured?: number): number | undefined {
  if (isValidPort(recorded)) {
    return recorded;
  }
  return isValidPort(configured) ? configured : undefined;
}

/** 端口记录是否需要改写（首次记录，或端口被占用后C层切换到了别的端口） */
export function shouldRecordPort(recorded: number | undefined, actual: number): boolean {
  return recorded !== actual;
}

/**
 * 端口退让提示文案
 *
 * 请求的端口被占用时C层会绑定到系统分配的端口并改记录；实际端口与请求端口不同即发生退让。
 * 请求端口为空（系统分配）时无从比较，不提示。
 *
 * @returns 提示文案；无需提示返回空串
 */
export function buildPortFallbackMessage(requested: number | undefined, actual: number): string {
  if (!isValidPort(requested) || !isValidPort(actual) || requested === actual) {
    return '';
  }
  return `监听端口 ${requested} 被占用，已改用 ${actual}`;
}

/**
 * 解析「用户手动开启」标记 freshPort
 *
 * 主进程只在用户开/关/切换时置真；系统自动恢复（强重启VEA、进程修复）不置真，
 * VEA据此决定是重新取首次连接端口，还是沿用已记录端口。
 * want.parameters 经序列化后可能是布尔/数字/字符串。
 *
 * @param raw 启动参数或指令里的原始值
 */
export function parseFreshPort(raw: Object | undefined): boolean {
  if (raw == undefined) {
    return false;
  }
  const text = `${raw}`;
  return text === 'true' || text === '1';
}
