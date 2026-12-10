# smb-lease-oplock-validator

SMB 透明故障切换（failover）一致性验证器：用确定性的离散事件模拟，推演
**文件 lease、oplock、目录 lease、persistent durable handle 与字节范围锁**
在旧节点被围栏（fence）、新节点接管期间的迁移、break、重连与仲裁过程，
并独立校验“同一文件区域任何时刻只有一个有效写入权威”等不变量，以及
故障切换时间、吞吐、P99 与内存上限等验收门禁。

> 本项目是**纯计算模拟器/验证器**：不连接真实 SMB 服务、不发送任何网络
> 报文、不依赖第三方库，仅使用 Python 标准库（Python 3.8+，开发环境为
> Python 3.14）。所有时间都是显式整数毫秒，所有随机数都是带种子的确定性
> PRNG，场景可重复回放。

## 要解决的问题

故障切换瞬间，四类租约/句柄状态同时迁移到新节点，但旧节点仍与部分客户端
保持 TCP 连接：客户端在收到 lease/oplock break 之前继续把修改写入本地缓存；
重连的 durable handle 若只按句柄 ID 恢复，就可能被新节点当成另一个客户端；
窗口期内的 rename 与范围锁请求又会让“旧缓存视图”和“新目录状态”分别生效，
导致双写权威、丢修改、目录视图过期或锁冲突。

本仓库给出两套行为：

- `strict`（默认，参考安全协议）：集群 epoch 围栏旧节点；break 未完成前
  拒绝新提交；durable 重连校验 `(durable id, ClientGuid, CreateGuid)` 与
  文件状态版本；rename 必须等目录 lease 与文件 H lease 的 break 落地；
  范围锁与迁移后的锁表冲突仲裁；所有状态表有硬内存上限与背压。
- `permissive`（刻意放松门禁的朴素实现）：允许上述不安全操作，由独立的
  `InvariantMonitor` 复现并标记题目描述的全部故障类别，用于证明验证器的
  检测能力。

## 快速开始

```bash
# 运行全部 60 个 unittest 测试
python -m unittest discover -s tests -v

# 回放主场景（strict），输出摘要并写 JSON 报告 / JSONL 轨迹
python -m smbfailover run scenarios/canonical_failover.json \
  --report artifacts/validation-report.json \
  --trace  artifacts/simulation-trace.jsonl

# 同一时间线用 permissive 策略回放：退出码 1，列出被检出的违规
python -m smbfailover run scenarios/canonical_failover.json --policy permissive

# 内存上限 / 背压场景
python -m smbfailover run scenarios/memory_pressure.json \
  --report artifacts/memory-pressure-report.json
```

也可以作为库使用：

```python
from smbfailover import load_scenario, FailoverEngine

scenario = load_scenario("scenarios/canonical_failover.json")
report = FailoverEngine(scenario).run()
print(report.verdict)                 # "PASS"
print(report.violation_counts)       # {}
print([(g["id"], g["pass"]) for g in report.slo_checks])
```

## 主场景时间线（`scenarios/canonical_failover.json`）

| 时间(ms) | 事件 | 安全系统的行为 |
| --- | --- | --- |
| 700 | `node_failure`（node-a） | 记录故障 |
| 1000 | `failover` node-a→node-b | cluster epoch 1→2；node-a 被围栏；四类状态+锁+缓存开始迁移，迁移耗时 204ms（公式见下） |
| 1100 | c3 重连 `DH-3001` | 迁移未完成，进入有上限的重连队列；1204 迁移完成时按原 ClientGuid 恢复 |
| 1250 | c1 经 **node-a** 提交 f1 | strict 拒绝 `REJECT_FENCED_NODE`，版本不变 |
| 1300/1400/1700/1850 | c1 本地 `cache_write`（f1 共 12288B、f2 2048B） | 仅计入脏缓存，不是服务端提交 |
| 1350 | 围栏传播定时器 | 仍挂在 node-a 的 c1 旧连接被复位（`OLD_CONNECTION_FENCED`） |
| 1500/1520 | c1 用正确 GUID 重连 `DH-1001`/`DH-1002` | 身份+版本匹配，恢复原客户端、原文件版本与关联锁/租约 |
| 1550 | c9 用 `guid-intruder` 出示 `DH-1001` | strict 拒绝 `DENY_DURABLE_IDENTITY`，不新建句柄 |
| 2200 | c2 rename `report.doc`→`report-final.doc` | 先创建 `BR-DIR-d1`（目录 lease）与 `BR-LEASE-H-f1`（H 位）两个 break，rename 挂起 |
| 2380/2420 | 两个 break ack | 目录 lease 释放并使 c1 目录缓存失效；文件 lease `RWH→RW`；2420 rename 线性化提交，目录版本 3→4 |
| 2500 | c2 打开 `DH-2002`（PERSISTENT_V2） | 新句柄经内存预算准入 |
| 2600 | c2 对 f1 `[0,8192)` 排他锁 | 与迁移来的 `LOCK-1 [0,4096)` 冲突 → 排队等待；同时触发 `BR-LEASE-W-f1`（去掉 W，`drain_on_ack`） |
| 2700 | c1 发起新提交 | W break 仍 pending → strict 拦截 `BLOCK_COMMIT_BREAK_PENDING` |
| 2850 | `BR-LEASE-W-f1` ack `R` | c1 脏缓存 12288B 作为**收尾 drain** 一次性提交（f1 v7→v8），W 权威释放 |
| 2900 | c1 释放 `LOCK-1` | 等待者 c2 的 `LOCK-3` 授予（锁等待 600ms） |
| 3000 | c2 在 `LOCK-3` 区间内提交 | f1 v8→v9；随后触发 c1 残留 R lease 的 `BR-LEASE-R-f1` |
| 3120 | `BR-LEASE-R-f1` ack `NONE` | c1 文件缓存失效 |
| 3200 | c1 读 f1 | 发现缓存版本落后，失效后按权威 v9 服务 |
| 3300/3500 | c2 打开 f2 → c1 排他 oplock break → ack | oplock 释放，f2 脏缓存 2048B drain（v4→v5） |
| 3600 | c3 读 f3 | 未受影响树正常服务 |
| 0–60000 | 后台确定性负载（19200 个请求，4 条流） | 用于吞吐/P99 门禁；c3 流覆盖 `share/other` 不受影响目标 |

主场景最终结果（本仓库随附的确定性输出见 `artifacts/validation-report.json`）：

- 判定 `PASS`，违规 `0`；三个攻击尝试分别被 `REJECT_FENCED_NODE`、
  `BLOCK_COMMIT_BREAK_PENDING`、`DENY_DURABLE_IDENTITY` 拦截。
- 迁移 RTO `204ms`；关键路径恢复（到最后一个 break/锁/重连里程碑）
  `2500ms`，门禁 `≤10000ms`。
- 负载 19200/19200 完成、0 失败；吞吐比 `1.000`（门禁 `≥0.75`）；
  全局 P99 比 `1.059`（3.129→3.312ms，门禁 `≤1.20`）；
  未受影响目标 10800 请求 0 失败、P99 比 `1.059`。
- 七张状态表峰值全部低于配置上限、零拒绝（压力场景另见
  `artifacts/memory-pressure-report.json`）。
- `--policy permissive` 对同一时间线输出 `FAIL`，并检出
  `COMMIT_ON_FENCED_NODE`、`COMMIT_BEFORE_BREAK_COMPLETE`、
  `DURABLE_HANDLE_FOREIGN_CLIENT`、`DURABLE_RESTORED_STATE_MISMATCH`、
  `RENAME_BEFORE_DIRECTORY_BREAK`、`DIRECTORY_LEASE_STALE_VIEW`、
  `RANGE_LOCK_CONFLICT`、`DUAL_WRITE_AUTHORITY`。

## 领域模型与协议语义

- **Lease 能力位**：`R` 读缓存、`H` 句柄缓存、`W` 写缓存，状态为
  `NONE/R/RH/RW/RWH`（`smbfailover/model.py` 的 `lease_bits`/
  `downgrade_lease`）。break 用确定性 ID（如 `BR-LEASE-W-f1`）关联
  请求与 ack；ack 可携带 `new_state` 与 `flush_bytes`。
- **Oplock 级别**：`NONE / READ(level II 共享) / EXCLUSIVE / BATCH`；
  排他/BATCH oplock 持有者的脏数据在 break ack 时 drain。
- **目录 lease**：目标是 `kind="directory"` 的 lease，携带
  `dir_version` 与子项快照；任何子项 rename/create/delete 必须先 break
  目录 lease 并使缓存失效，rename 才允许提交（目录版本单调递增）。
- **Durable handle 三级耐久性**：`DURABLE_V1`（SMB 2.1，仅连接级）、
  `DURABLE_V2`（带客户端 `CreateGuid` 绑定）、`PERSISTENT_V2`（带
  `DHANDLE_REQUEST_PERSISTENT`，唯一可跨节点迁移）。重连身份键为
  `(durable id, ClientGuid, CreateGuid)`，恢复时校验句柄记录的
  `state_version` 与当前文件版本一致。
- **Epoch 围栏**：每次 failover 使集群 epoch 加一；旧节点记录为
  `fenced` 且其 epoch 落后。任何经旧节点的提交/锁授予在 strict 下被
  拒绝；permissive 下放行并由监控器记 `COMMIT_ON_FENCED_NODE` /
  `LOCK_ON_FENCED_NODE`。
- **写入权威（region authority）**：`InvariantMonitor` 为每个 inode 维护
  带字节区间的 `WriterGrant`（lease / oplock / 范围锁 / 直接提交四种来源）。
  不同客户端的重叠区间同时有效即记 `DUAL_WRITE_AUTHORITY`；同一客户端
  重叠的 lease+锁视为合法。break pending 期间的非 drain 提交记
  `COMMIT_BEFORE_BREAK_COMPLETE`。
- **字节范围锁**：半开区间 `[offset, offset+length)`；排他锁与任何重叠
  锁冲突。strict 下阻塞锁进入按目标排队的等待队列，在释放事件时 FIFO
  重新仲裁，超时按 `blocking_ms` 拒绝；迁移来的锁表在 failover 时整体
  转到新节点。

## 内存上限（真实强制，不是计数器装饰）

`smbfailover/limits.py` 提供三种有界结构，引擎中所有分配都经过它们：

| 状态 | 结构 | 超限行为 |
| --- | --- | --- |
| lease（含文件/目录 lease） | `BoundedRegistry`（条目数+字节数） | 拒绝准入 `DENY_MEMORY_CAP`，调用方背压 |
| 待 break 请求 | `BoundedRegistry`（ack/超时后移除，峰值=同时 pending） | 拒绝创建并记录阻断 |
| durable handle | `BoundedRegistry` | 拒绝创建/迁移登记 |
| 重连队列 | `BoundedQueue`（FIFO + 深度上限） | 拒绝入队 `DENY_RECONNECT_QUEUE_FULL` |
| 客户端缓存状态 | `BoundedCache`（LRU + 条目/字节双上限） | 优先淘汰**干净** LRU 条目；脏条目 pin，放不下则拒绝 |
| 范围锁 / oplock | `BoundedRegistry` | 同权威表 |

每个结构都输出 `peak_entries/peak_bytes/rejections` 快照，SLO 层对每张表
生成 `memory-<name>` 门禁；`scenarios/memory_pressure.json` 用极小上限 +
flood 事件验证：权威表峰值恰好等于上限、拒绝被计数、缓存 LRU 淘汰 10 次、
全程零违规且判定 `PASS`。

## SLO 门禁与度量公式

门禁在 `smbfailover/slo.py` 中实现，阈值全部来自场景 `config`
（默认值即题目指标）：

- `slo-failover-deadline`：`recovery_time_ms = max(迁移完成时刻, 所有
  durable 恢复/break 落定/锁授予里程碑) − failover 时刻`，要求
  `≤ 10000`；另单独报告纯切换 `rto_migration_ms`。
- `slo-throughput`：同一确定性负载分别在 baseline（无故障）与 failover
  （注入迁移等待、break/锁仲裁区间、新节点 reroute 开销）下回放；
  吞吐 = 完成请求数 /（最后完成时刻 − 首个到达时刻），比值
  `≥ min_throughput_ratio = 0.75`。
- `slo-p99`：线性插值 P99 延迟比 `≤ 1 + max_p99_increase_ratio = 1.20`。
- `slo-unaffected`：`workload.unaffected_targets`（如 `f3/f4`）子集要求
  0 失败且 P99 比同样 `≤ 1.20`——对应“未受影响的目录和文件继续访问”。
- `memory-*`：每张状态表峰值不得超过配置上限。
- `invariants-clean`：监控器违规数必须为 0。

负载模型（`smbfailover/workload.py`）是文档化的确定性成本模型：基础服务
时间按操作类型 + 字节数/带宽 + 种子抖动计算，每个客户端一条 16 并发的
有界工作者账本（模拟 SMB2 credits/服务线程池，避免单 FIFO 的伪队头阻塞）；
协议引擎把真实时间线产生的迁移/仲裁区间作为 `wait` 注入。所有性能常数
都是场景输入，代码不内置任何硬件性能假设；调慢 break ack（或构造
`recovery_time > 10000`、吞吐比 `<0.75`、P99 比 `>1.20`）即可让对应门禁
失败，`tests/test_workload_slo.py` 对每条阈值都有正反用例。

## 场景文件格式

```json
{
  "name": "...",
  "seed": 20261210,
  "horizon_ms": 12000,
  "config": { "failover_deadline_ms": 10000, "min_throughput_ratio": 0.75,
              "max_p99_increase_ratio": 0.20, "limits": { ... } },
  "initial": { "nodes": [...], "clients": [...], "files": [...],
               "leases": [...], "oplacks": [...], "durable_handles": [...],
               "locks": [...], "caches": [...] },
  "workload": { "duration_ms": 60000, "seed": 1,
                 "unaffected_targets": ["f3", "f4"],
                 "streams": [{"client": "c3", "target": "f3",
                              "rate_ops_s": 120, "write_fraction": 0.1,
                              "avg_bytes": 512, "cache_backed": false}] },
  "events": [ {"t": 1000, "type": "failover", "node": "node-a", "new_node": "node-b"} ]
}
```

支持的事件类型与关键字段：

| type | 关键字段 |
| --- | --- |
| `node_failure` | `node` |
| `failover` | `node`(旧), `new_node`(新) |
| `reconnect` | `client`, `client_guid`, `create_guid`, `durable`(id) |
| `cache_write` | `client`, `target`(inode), `offset`, `length`, `bytes` |
| `commit` | `client`, `target`, `node`(路由节点), `offset`, `length`, `bytes`, `drain` |
| `break_ack` | `break_id`, `new_state`, `flush_bytes` |
| `rename` | `client`, `src`, `dst`（路径 key） |
| `lock_request` | `client`, `handle`, `target`, `offset`, `length`, `exclusive`, `lock_id`, `blocking_ms`, `node` |
| `lock_release` | `lock_id` |
| `open` | `client`, `target`, `lease`/`lease_id`, `oplock`, `durable_kind`/`durable_id`/`client_guid`/`create_guid` |
| `read` | `client`, `target` |
| `close` | `durable` |
| `flood` | `entity`(lease/break_request/durable_handle/reconnect_queue/cache_state/lock/oplock), `count`, `client`, `target` |

事件按 `(t, 顺序)` 进入堆队列；引擎内部还会调度迁移完成、围栏传播、
break 投递/超时、锁等待超时等定时器，因此场景只需描述客户端与协议消息。

## 代码结构

- `smbfailover/model.py` — 常量、SMB 语义辅助、`EngineConfig`/`Scenario` 与 JSON 校验加载。
- `smbfailover/limits.py` — `Limit`、`BoundedRegistry`、`BoundedQueue`、`BoundedCache`（硬上限 + LRU + 脏 pin）。
- `smbfailover/authority.py` — `InvariantMonitor`、区间重叠、写入权威/身份/目录/锁/内存不变量。
- `smbfailover/workload.py` — 种子负载生成、有界并发回放、百分位与吞吐统计。
- `smbfailover/slo.py` — 六道 SLO/资源门禁与 `SloGate` 结果。
- `smbfailover/engine.py` — 堆式离散事件引擎、strict/permissive 两套策略、`Report`。
- `smbfailover/__main__.py` — `python -m smbfailover` CLI（`run` 子命令可省略）。
- `scenarios/` — 主场景与内存压力场景。
- `tests/` — 60 个 unittest（预算、监控器、负载/SLO 数学、协议流、端到端与 CLI）。
- `artifacts/` — 本次运行生成的 JSON 报告与 JSONL 轨迹证据。

## 测试覆盖

```bash
python -m unittest discover -s tests
```

- `tests/test_limits.py`：条目/字节上限、幂等准入、FIFO 队列、LRU 淘汰、脏条目 pin、记账更新。
- `tests/test_invariants.py`：区间重叠、双写权威、同客户端共存、权威释放转移、durable 身份/版本、目录 stale/order、锁冲突、容量越界。
- `tests/test_workload_slo.py`：生成确定性、计数、百分位、等待注入；每条 SLO 门禁的通过与失败阈值。
- `tests/test_protocol.py`：围栏提交拒绝、break pending 拦截+锁授予、permissive 检出、durable 匹配/伪造/未知/非持久、rename 排序与目录缓存失效、锁超时、各类 cap 背压、队列上限、压力场景、场景校验。
- `tests/test_canonical.py`：主场景 PASS、全部阈值、三类攻击阻断、因果时序（rename 在 ack 后、durable 恢复、drain 字节数、LOCK-3 在 2900 授予）、内存峰值、permissive 复现全部题目故障码、报告可 JSON 序列化、CLI 退出码与产物。

## 设计边界

- 验证器模拟的是**协议状态机与仲裁策略**，不实现 SMB2 线编码、真实 TCP
  重连或文件系统；时间与性能数字是可审计的确定性模型/输入假设。
- `permissive` 模式是“故障复现/检测器自测”装置，不是推荐实现；生产参考
  行为以 `strict` 引擎与 `scenarios/canonical_failover.json` 为准。
- 若要接入真实 trace，可把外部观测整理成同构事件/决策记录，或直接调用
  `InvariantMonitor` 对状态快照逐条校验。
