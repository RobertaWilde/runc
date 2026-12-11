# netpolicyguard：集群扩缩容网络策略收敛参考实现

本目录是一个独立 Go module（`module netpolicyguard`，`go 1.21`，仅使用标准库）。基线仓库是 `runc`，其中没有集群网络策略控制面，因此这里按题目要求新增一套可执行的策略收敛模型、并发协议和验收测试，不修改 `runc` 既有文件。

题目现象是：集群扩缩容后，网络策略仍按旧成员关系增量收敛；缩容删除节点/端点后，旧 allow 规则在数据面残留约 15 秒，形成越权放行。目标是同时保证扩缩容期间默认拒绝持续生效、收敛时延不超过 5 秒、离线节点恢复后可补、并发更新无竞争，并在连续十轮扩缩容中零越权。

## 结论与复跑

```bash
cd /home/dev/feedback/uid82192/netpolicyguard

# 全部 10 个测试
go test ./... -count=1 -v

# 并发与数据竞争检测
go test -race ./... -count=1

# 连续十轮扩缩容验收 CLI
go run ./cmd/scalecheck --rounds=10

# 离线节点漏更新、重连补同步验收 CLI
go run ./cmd/scalecheck --offline

# 静态检查与格式化
go vet ./...
gofmt -w .
```

本机使用 Go 1.21.13 与 Go 1.27.1 均验证通过；模块无第三方依赖、不需要网络。CLI 成功时分别打印 `SCALE_CHECK_OK` 和 `OFFLINE_CATCHUP_OK`，任一不变量或 5 秒门槛失败会以非零状态退出。

最近一次实测：

- 十轮 CLI：45,571 个数据包探针，`violations=0`，30 次屏障发布、180 个 ACK，最大收敛 `178.161ms`，门槛 `5s`。
- 高密度十轮测试：把观测间隔调到 25ms 并每轮观察完整 `15.5s`，共 85,871 个探针，仍为 `0` 越权，每轮扩入时延约 `165–178ms`，安全栅栏时延约 `82–93ms`。
- 离线场景：离线代理停留在 generation 1；缩容期间由 fabric 边界栅栏和在线节点屏障兜底；重连后补放到 generation 3，`violations=0`，操作收敛 `168ms`。
- 旧实现回归：`TestLegacyStalePropagationReproducesFifteenSecondLeak` 精确复现 1,500 个连续泄漏探针，时间从 `0s` 持续到 `14.99s`，在第 15 秒旧更新生效后才恢复拒绝。
- `go test -race ./...` 与 `go test ./... -count=5` 均通过。

这些数字来自进程内确定性虚拟时钟模型：消息延迟、ACK、重连和完整 ACL 编译/匹配都是真实 Go 并发与数据结构开销，但没有真实跨主机网络 RTT、内核规则下发或 eBPF map 写入。生产落地时需要用真实节点数、规则规模和控制面 RTT 重新校准 5 秒预算。

## 五项硬要求的证据映射

| 要求 | 协议/实现位置 | 自动化证据 |
| --- | --- | --- |
| 扩缩容期间策略持续生效 | 初始 ACL 即 `DefaultAction=Deny`；策略编译为不可变完整快照；`Enforcer.Apply` 用 `atomic.Pointer[ACL]` 原子切换；数据包经过 fabric 与源/目的节点多个执行点，任一跳拒绝即不放行 | `TestCompileDefaultDenyAndLabelAllow`；`TestGuardDeniesRetiringEndpointBeforeFinalMembershipRemoval`；`TestTenScaleRoundsNoUnauthorizedAllow` |
| 收敛时延不超过 5 秒 | `ConvergenceLimit=5*time.Second`；每个操作记录 `StartedAt/CompletedAt/Latency` 和 deadline；`Config` 用有界投递与 ACK 延迟；报告和 CLI 对每轮及最大值断言 | `TestTenScaleRoundsNoUnauthorizedAllow` 断言每轮 out/in 与 guard 时延；`TestTenRoundDefaultObservationWindowIsFastAndSafe` 使用 `Report.OK()`；CLI 超限时退出码非零 |
| 节点离线后可补 | 离线节点不阻塞集群屏障；其错过的完整 ACL 进入 `missed` 队列；fabric 边界栅栏继续拒绝涉及离线节点的流量；`ReconnectNode` 后按顺序补放，generation 单调覆盖 | `RunOfflineReconcileScenario`；`TestOfflineNodeCatchUpAfterReconnect` 断言重连后 agent generation 等于提交 generation、队列清空、退役 IP 仍被拒绝 |
| 并发更新无竞争 | `Store` 用 `sync.RWMutex` 串行化策略/端点/generation；ACL 不可变；执行点用原子指针和 CAS 拒绝旧 generation；64 个写入者、32 个读者和 32 个并发集群更新一起跑 | `TestConcurrentStoreUpdatesAndEnforcerApply`；`TestConcurrentClusterPolicyRollouts`；`go test -race` 全绿 |
| 连续十轮扩缩容无越权 | `RunTenRounds` 每轮新增一个三端点节点，再从 FIFO 队列删除最老节点；十轮共扩 10 个节点、缩 10 个节点；每轮在滚动期和随后 15.5 秒观测窗发送正常分层流量与退役 IP 双向/多协议探针；`Probe` 逐包比较数据面决定和已提交策略 | `TestTenScaleRoundsNoUnauthorizedAllow`（85,871 探针、0 violation）；`TestTenRoundDefaultObservationWindowIsFastAndSafe`；CLI `SCALE_CHECK_OK` |

## 根因与修复协议

旧模型的问题不是“策略最终不正确”，而是把成员删除和策略更新当成两个无顺序约束的异步动作：控制面先删除缩容端点，数据面仍持有包含旧 allow 集合的增量/旧快照；若 agent 同步周期或下发队列耗时 15 秒，旧规则就会持续越权。

新模型用“完整快照 + 单调版本 + 屏障 + 先栅栏后删除”消除这个窗口：

1. **默认拒绝基线**：集群初始化时就安装 generation 1 的完整 default-deny ACL。任何无策略、旧版本或未匹配流量都失败关闭。
2. **完整快照原子替换**：每次更新都重新编译完整 `ACL`，包含已解析的 IP 集合、端口、协议、优先级和 FNV checksum。执行点不做容易产生中间态的逐条增删，而是原子切换整个不可变快照；旧 generation 不能覆盖新 generation。
3. **扩容滚动**：新节点和端点先进入权威成员表，控制面编译包含新 label 成员的完整候选 ACL，向 fabric 和所有在线节点发布并等待 ACK 屏障。屏障完成后才提交为当前策略。滚动期间尚未收到新快照的节点不会放行新成员流量，因此只可能短暂拒绝新流量，不会产生越权。
4. **缩容两阶段屏障**：
   - 第一阶段生成 `guard ACL`：保留现有分层 allow，同时加入最高优先级的退役端点双向精确 deny（源 IP 命中和目的 IP 命中各一条，覆盖 TCP/UDP/任意端口）。
   - 将 guard 发布到 fabric 和所有在线执行点；只有所有必需执行点 ACK 且已安装 generation 不低于 guard 后，屏障才完成。这个屏障是安全线性化点。
   - 屏障完成后才提交 guard 为当前策略，并把退役端点移入 `Tombstone`。墓碑 IP 会在后续所有 ACL 中继续保留显式 deny，防止 IP 复用或旧选择器重新命中。
   - 第二阶段编译不含退役成员、但含墓碑 deny 的最终 ACL，再次等待全量屏障；完成后才注销节点并记录收敛时延。
5. **离线节点处理**：若目标节点或任意 agent 离线，该 agent 不参与健康屏障；控制面把错过的完整快照排队，同时要求 fabric/边界执行点安装 guard。跨节点流量在 fabric 或对端节点会被拒绝，不依赖离线 agent 的陈旧本地规则。节点重连后触发补同步，按 generation 顺序应用最新完整快照。
6. **并发控制**：控制面状态由互斥锁保护，generation 单调分配；策略文档在写入前深拷贝；ACL 编译后不可变；执行点使用 `atomic.Pointer` 与 CAS。多个更新即使消息乱序到达，旧快照也无法回退数据面。

## 目录结构

- `types.go`：节点、端点、策略、规则、包、决定、违规和收敛记录等领域类型，以及 5 秒/15 秒/十轮常量。
- `acl.go`：选择器解析、完整 ACL 编译、优先级排序、guard/tombstone deny、匹配器和 checksum。
- `enforcer.go`：单节点执行点、原子快照切换、单调 generation 和 fail-closed 决定。
- `store.go`：权威策略/成员/墓碑存储、锁、revision/generation 与状态变更。
- `scheduler.go`：确定性虚拟时钟、事件堆、延迟投递和截止时间推进。
- `cluster.go`：配置、操作/屏障状态机、两阶段缩容、扩容滚动、离线补同步和多跳探针审计。
- `simulation.go`：Web/API/DB 分层基线、十轮 FIFO 轮换拓扑、确定性流量生成器和离线场景。
- `acl_test.go`：默认拒绝、端口/选择器、guard、墓碑、checksum 和版本单调性测试。
- `regression_test.go`：旧异步延迟模型复现 15 秒越权窗口。
- `ten_rounds_test.go`：十轮扩缩容、时延和零违规断言。
- `offline_test.go`：离线期间屏障兜底与重连补同步。
- `concurrency_test.go`：并发存储更新、执行点并发读和集群同步更新竞态测试。
- `cmd/scalecheck/main.go`：可执行验收 CLI。

## 生产落地映射

- `Store` 可替换为 Kubernetes API、etcd 或带资源版本/CAS 的策略控制器；所有成员和策略变更必须有单调版本。
- `ACL` 可编译为 Cilium/eBPF policy map、iptables/nftables 原子事务或厂商数据面规则；关键是整代快照原子生效，避免逐条规则更新的中间放行态。
- `Scheduler` 的虚拟延迟可替换为 gRPC watch、controller queue 和节点 ACK；屏障应等待节点上报 `policyGeneration` 或 `synced` 条件。
- 缩容控制器应把“所有健康执行点已安装 retire-deny 屏障”作为删除端点/节点和摘除负载的前置条件；长连接可结合 drain、连接跟踪超时或显式拒绝。
- 离线节点不能只等待 agent 恢复；应在云安全组、交换机 ACL、网关或网络隔离层设置等价 fence，并在节点恢复后从资源版本补拉完整策略。
- 观测系统应记录每轮 guard 屏障、最终屏障、ACK 分布和数据面违规审计；若 P99 或最大收敛接近 5 秒，应缩小批量、提高下发并发或升级为增量策略同步。

本参考实现验证的是协议顺序和不变量，不替代真实集群中的内核行为、网络 RTT、连接跟踪和故障注入测试。
