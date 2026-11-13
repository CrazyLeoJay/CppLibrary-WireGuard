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
import { ORM } from '@ibestservices/ibest-orm';
import { JSON } from '@kit.ArkTS';
import { WGDBConf } from '../entity/WGConfigEntity';
import { resolveAppFilterMode } from '../entity/AppFilterMode';
import { LLog } from '../../tools/LLog';
import WgConfigTable from './table/WgConfigTable';

const TAG = "db"

/**
 * wg 配置数据操作
 * @author leojay`fu
 */
export default class WGDao {
  private orm: ORM

  constructor(orm: ORM) {
    this.orm = orm;
  }

  allConfig(qw?: QueryWhere): WgConfigTable[] {
    const orm = this.orm.query(WgConfigTable)
    // 排序参数缺省时保持 createdAt 倒序（既有行为）
    const sort = (qw?.sortAsc ?? false) ? 'asc' : 'desc'
    const column = qw?.sortColumn ?? "createdAt"
    orm.orderBy(column, sort)
    return orm.find()
  }

  /**
   * 全量配置（JSON 反序列化，过滤空行）
   * 解析时自动迁移黑白名单旧参数（无显式 appFilterMode 的旧配置按映射规则写回新参数）
   * @param qw 排序参数（可选）；分享页等列表传入与主页一致的偏好保证两端同序
   */
  allDBConfig(qw?: QueryWhere): WGDBConf[] {
    const sort = (qw?.sortAsc ?? false) ? 'asc' : 'desc'
    const column = qw?.sortColumn ?? "createdAt"
    return this.orm.query(WgConfigTable)
      .orderBy(column, sort)
      .find()
      .filter((it) => {
        return it.config && it.config.length > 0
      })
      .map((it) => {
        const dbConf = JSON.parse(it.config) as WGDBConf
        return (it.id !== undefined) ? this.migrateAppFilterMode(it.id, dbConf) : dbConf
      })
  }

  getConfigForId(id: number): WGDBConf | undefined {
    let result = this.orm.query(WgConfigTable)
      .select("config")
      .where({ id: id })
      .first()
    if (!result || !result.config || result.config?.length == 0) {
      return undefined;
    }
    return this.migrateAppFilterMode(id, JSON.parse(result.config) as WGDBConf)
  }

  /**
   * 黑白名单旧参数自动迁移（双列表重构 65a2314 的前向兼容）
   * 识别无显式 appFilterMode 的旧配置，按映射规则推断生效模式并写回新参数：
   * included 非空 → INCLUDED；否则 excluded 非空 → EXCLUDED；均空 → NONE。
   * 两份数组原样保留；已有新参数则原样返回（零开销，每配置仅首次触碰时迁移一次）。
   * DAO 解析入口（allDBConfig/getConfigForId）已内嵌；直接解析原始表数据的调用方
   * （如主页行开关）显式调用补齐
   */
  migrateAppFilterMode(id: number, dbConf: WGDBConf): WGDBConf {
    if (dbConf.conf.inter.appFilterMode !== undefined) {
      return dbConf;
    }
    dbConf.conf.inter.appFilterMode = resolveAppFilterMode(
      undefined, dbConf.conf.inter.excludedApplications, dbConf.conf.inter.includedApplications);
    this.updateConfig(id, dbConf);
    LLog.info(TAG, `配置 "${dbConf.name}" 黑白名单旧参数已自动迁移：appFilterMode=${dbConf.conf.inter.appFilterMode}`);
    return dbConf;
  }

  insertNewConfig(config: WGDBConf | WGDBConf[]) {
    if (config instanceof Array) {
      const all = config.map((it) => {
        let cStr = JSON.stringify(it);
        const table = new WgConfigTable();
        table.name = it.name;
        table.config = cStr;
        return table
      })
      this.orm.insert(all);
    } else {
      let cStr = JSON.stringify(config);
      const table = new WgConfigTable();
      table.name = config.name;
      table.config = cStr;
      this.orm.insert(table);
    }
  }

  updateConfig(id: number, config: WGDBConf) {
    let cStr = JSON.stringify(config);
    this.orm.query(WgConfigTable)
      .where({ id: id })
      .update({
        name: config.name,
        config: cStr,
      });
  }

  deleteConfig(id: number) {
    this.orm.deleteById(WgConfigTable, id);
  }

  /**
   * 计数这个名称在配置中出现的次数
   *
   * @param inputName
   */
  getCountForName(inputName: string): number {
    return this.orm.query(WgConfigTable)
      .where({ name: inputName })
      .count()
  }
}

export interface QueryWhere {
  sortAsc?: boolean,
  sortColumn?: SortColumnName, // 排序行
}

export enum SortColumnName {
  config_name = "name",
  create_time = "createdAt",
  update_time = "updatedAt",
}