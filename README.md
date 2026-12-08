# fanotify-event-loss-recovery-validator

面向安全节点的 fanotify 溢出/重启恢复验证器与参考实现。它同时提供：

- 与平台历史验收兼容的合成事件流分析器：序号缺口、开放尾部、事件合并、mark 失效、daemon epoch 重启。
- 可运行的真实文件恢复引擎：真实 `inotify` 事件源、高危权限分类、分块磁盘对账、台账检查点、按根目录在途请求合并。
- 真实文件与多进程压力验收台：六 worker 高并发操作、风暴注入、overflow、守护进程 SIGKILL/重启、独立磁盘真值核对和五项 SLA 门禁。

## 最新全量验收

命令：

```sh
npm test
npm run stress
npm run bench -- 120000 20
```

最近一次默认全量压力（`runId=1796760039785-iobz8u`，2026-12-09 04:01 CST，Node `v24.16.0`，kernel `6.18.58.1-microsoft-standard-WSL2`，16 CPU）结果为 `OVERALL: PASS`：

| 硬指标 | 门限 | 实测 | 证据 |
| --- | ---: | ---: | --- |
| 高危变更漏报 | 0 | `missedHighRisk=0`，`diskUnverified=0` | 156 个地面真值高危路径全部在盘且为风险模式，守护进程最终状态全部覆盖 |
| 重复扫描率 | `< 2%` | `0.000%`（`0 / 80101` 个波次文件观测） | 同根在途扫描合并；21 个并发去重探测中 20 个跟随同一扫描 |
| 恢复扫描 P95 | `<= 2000 ms` | `885.33 ms`，max `885.37 ms`，33 个根样本 | 每个 mark 根一次分块异步 walk |
| 常驻内存 | `<= 128 MiB` | 守护进程 + Python 事件源峰值 `123.21 MiB`（`129191936` bytes） | 其中 Node 守护进程峰值 `105.32 MiB` |
| 事件处理阻塞 | `<= 300 ms` | max `27.48 ms`，lag P95 `3.99 ms` | 扫描按批 `setImmediate` 让出事件循环 |

本次压力规模：

- 初始树：3 个 mark 根 × 48 目录 × 48 文件 = `6912`，加 12 个外部高危目标，基线文件数 `6924`。
- 6 个独立 worker 进程，每个约 1.5 万次文件/进程操作；总计 `156` 个高危真值路径、`33405` 次高危权限操作。
- 20 秒负载；第 6 秒开始 1.5 秒四倍速率风暴并注入全局 overflow；第 12 秒 `SIGKILL` 守护进程，模拟 `350ms` 停机后启动新 epoch 并执行 `daemon_restart` 全量对账。
- 真实事件管道收到并映射 `256454` 个事件；恢复产生 11 个波次、33 个根扫描样本；台账最终 `7320` 条、约 `1803.7 KiB`。
- 无协调的朴素双扫描子进程基线重复率为 `50.0%`，两轮共观测 `14634` 文件次、唯一文件 `7317`，总耗时 `665.81ms`；这正是本实现通过在途合并和统一协调消除的重复扫描。

结构化结果见 `artifacts/sla-report.json`，文本摘要见 `artifacts/sla-summary.txt`，朴素基线见 `artifacts/naive-baseline.json`，核心基准见 `artifacts/benchmark-report.json`。旧 v1 报告保留为 `artifacts/sla-report.legacy-v1.json`。

## 恢复正确性设计

1. **事件流不是唯一事实源。** overflow 或重启后，序号缺口只用于定位风险区间和触发恢复；最终安全状态以磁盘 `lstat` 模式和完整根目录对账为准，因此内核/用户态队列丢失事件不会造成高危权限变更漏报。
2. **高危权限分类覆盖** `setuid`（`0o4000`）、`setgid`（`0o2000`）和 world-writable（`0o0002`）。压力中的 `0o4755`、`0o4777`、`0o2755`、`0o4750`、`0o2775` 均被识别。
3. **三级恢复触发**：overflow marker 触发 `overflow_gap` 根扫描；守护进程重启触发新 epoch、重新建立 mark 和 `daemon_restart` 全量扫描；定时器执行 `periodic_reconcile` 兜底。目录删除/迁移触发父目录或所属根对账。
4. **扫描不阻塞在线事件**：目录遍历使用 `fs.opendir` 异步迭代，文件 `lstat` 使用有界并发池，每处理 128 个文件让出一次事件循环；在线权限校验按路径合并，且恢复波次运行期间暂停校验泵，避免与扫描争抢线程池。
5. **重复扫描消除**：`ScanCoordinator` 以 root 为 key 保存 in-flight Promise；同一根的并发请求共享一次 walk，并记录 `requestsReceived`、`inflightDedupHits`、`coalescedRequests`。跨进程/部署场景可在生产中再叠加 `flock` 或 leader lease；当前验收台用独立朴素扫描进程量化未协调基线。
6. **内存有界**：不保留原始事件大数组；事件只更新序号、计数器和少量 rename 状态；台账使用路径到元数据的 `Map`，并可原子写入 JSON checkpoint。守护进程以 `--max-old-space-size=48 --optimize-for-size` 运行，限制 glibc arena 和线程池规模。

## 目录结构

| 路径 | 作用 |
| --- | --- |
| `src/fanotify-recovery.js` | 历史契约模块：合成事件合并、序号缺口、mark 失效、重启 epoch、恢复动作规划 |
| `src/risk.js` | 高危权限模式分类与模式格式化 |
| `src/walker.js` | 分块、有界并发、可中止的真实目录遍历 |
| `src/ledger.js` | 文件元数据台账与 checkpoint 读写 |
| `src/scan-coordinator.js` | 按根目录去重的扫描协调器和扫描指标 |
| `src/inotify-source.js` | Node 侧真实 inotify 子进程管理与 JSONL 解析 |
| `scripts/inotify-source.py` | `ctypes` 调用 `inotify_init1`/`inotify_add_watch`，按 `16 + namelen` 解析原始帧，递归 watch 新目录并输出 JSONL |
| `src/recovery-engine.js` | 事件映射、路径级校验合并、恢复波次、重启纪元和 SLA 指标 |
| `src/daemon.mjs` | 长期运行守护进程，通过 stdin/stdout JSONL 接受 scan/overflow/metrics/stop 命令 |
| `scripts/sla-stress.mjs` | 全规模 SLA 验收驱动、真值核对、RSS/延迟采样和报告生成 |
| `scripts/stress-worker.mjs` | 六类并发文件/权限/重命名/进程压力 worker |
| `scripts/naive-scan.mjs` | 故意无去重的双扫基线 |
| `scripts/benchmark-validator.mjs` | 12 个 mark、12 万事件、120 个 overflow 的分析吞吐/内存基准 |
| `test/fanotify-recovery.test.js` | 平台历史契约的 8 个测试 |
| `test/recovery-engine.test.js` | 风险分类、并发合并、引擎恢复/重启和真实 inotify 事件测试 |

## 运行方式

```sh
# 全部 12 个测试
npm test

# 历史平台验收命令
node --test test/fanotify-recovery.test.js

# 默认 20 秒全规模 SLA（约 26-30 秒，退出码 0 表示门禁全部通过）
npm run stress

# 约 10 秒的小规模端到端冒烟
npm run stress:quick

# 核心分析器基准
npm run bench -- 120000 20

# 对任意目录运行无协调双扫基线
node scripts/naive-scan.mjs --root /path/to/monitored-tree --passes 2
```

压力参数均可通过环境变量覆盖，例如 `STRESS_DURATION_MS`、`STRESS_WORKERS`、`STRESS_DIRS_PER_MARK`、`STRESS_FILES_PER_DIR`、`STRESS_STORM_AT_MS`、`STRESS_RESTART_AT_MS`、`STRESS_RESTART_DOWNTIME_MS`、`STRESS_RECOVERY_INTERVAL_MS`。

## 环境限制与生产映射

当前 WSL2 沙箱中 `CapEff=0`，非特权进程调用 `fanotify_init(2)` 返回 `EPERM`；因此验收台使用真实 `inotify` fd 和真实文件/进程负载，忠实覆盖 fanotify 同名队列溢出标记 `FAN_Q_OVERFLOW` 语义、mark 不跨进程存活、重启后全量重建与对账。恢复引擎不依赖具体事件系统，生产环境在具备 `CAP_SYS_ADMIN` 时可将 `InotifySource` 替换为真实 fanotify reader，输出相同 JSON 事件词汇：`event`、`overflow`、`ready`，并将 `FAN_ATTRIB`/`FAN_CREATE`/`FAN_CLOSE_WRITE`/rename/delete 映射到现有类型。

验收报告同时记录守护进程自身 RSS 与包含 Python 事件源的进程树 RSS；门禁使用更保守的进程树口径。当前机器上仍有其他并行反馈任务时，P95 会有波动，但最近一次全量运行相对 2 秒门限仍保留约 1.1 秒裕度。
