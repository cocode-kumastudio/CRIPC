# CRIPC 数据许可说明

1. **CRIPC 自有情报**（包括但不限于 `cocode-official` 源产生的条目、风险分数、投票聚合结果、TTL 调度与编译快照的整体编排）采用 **知识共享署名 4.0 国际许可协议（CC BY 4.0）** 发布。
   - 您可自由共享、复制、修改、商业或非商业使用这些数据，**永久免费**，唯一要求是保留署名：
     `Cocode Risk IP Center (CRIPC) — https://cripc.kuma2.cn/`
   - 许可全文：https://creativecommons.org/licenses/by/4.0/legalcode.zh-Hans

2. **上游原始列表中的 IP/CIDR 事实数据**遵循其各自上游许可证（见 `SOURCES.md`）。CRIPC 在每条记录中保留 `sources` 出处数组，转载方在再分发时不得恶意篡改 `sources` 出处字段。

3. CRIPC 代码（`pipeline/`、`server/` 等目录）采用 **Apache License 2.0**（见 `LICENSE`）。

4. 免责声明边界（开源数据通行条款）：CRIPC 尽力通过多源交叉与 TTL 老化降低误报，但任何威胁情报库都无法承诺 100% 准确，使用者应自行配置白名单与观察模式验证（这也是 KWAF 默认开启观察/均衡分级的原因）。本条款不构成对数据永久收费的借口——数据本身永久免费。
