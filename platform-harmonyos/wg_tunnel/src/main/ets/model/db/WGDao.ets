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
        return JSON.parse(it.config) as WGDBConf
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
    return JSON.parse(result.config) as WGDBConf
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