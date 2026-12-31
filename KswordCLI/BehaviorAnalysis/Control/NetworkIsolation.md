# 分析目标网络控制接口

共享类型位于 `OwnedNetworkIsolation.h`，命名空间为 `ks::cli::behavior_analysis::control`；CLI、Qt、Light 工程均登记同一源码。Qt／Light 业务页由各自所有者接线，本批不改页面或语言包。

| 调用 | 调用方责任及结果 |
| --- | --- |
| `OwnedNetworkIsolation(OwnerIdentity)` | 为当前活调试／采集轮次建立唯一控制器；sample/session/epoch/backend ID 必须完整。所有调用在同一 worker 串行执行，不在 UI 线程执行系统查询。 |
| `Enroll(span<ProcessGroupTarget>, explicitlyAuthorized)` | 仅从当前真实调试／采集成员登记 PID＋创建 FILETIME；持有核验后的真实进程句柄，不接受本控制进程。全部新成员核验成功才发布；不附加、不暂停、不创建策略；首次无策略登记不查询驱动。当前轮次新发现的真实目标可显式追加；追加不自动继承断开状态，已有策略继续读回。历史图节点、历史 PID 提示和归档选择不能作为授权来源。 |
| `Disconnect(target, expectedRevision)` | 从当前回读复制目标及 revision；按实例创建双向全地址驱动策略。相同实例已有本轮启用策略时不重复创建。驱动不可用时失败，无映像路径/全局规则回退。 |
| `Restore(target, expectedRevision)` | 仅核验并撤销本轮创建的策略 ID；允许原进程已退出，不操作同映像其它实例或他人的规则。恢复不恢复已丢弃报文，不保证其它规则允许联网。 |
| `Query()` | 返回 owner/revision/closing/clean/success/stage/error 与逐成员 known/blocked/exited/policyId。没有自有 ID 时不枚举系统策略；有责任时复用已有完整目录并只核对自有 ID。 |
| `Close()` | 关闭新增准入，逐项撤销自有策略，并读回不存在才 clear ID。失败时保留对象，可 Query/Restore/Close；必须等 `clean=true` 才替换轮次或销毁。析构只有一次尽力清退，不提供进程崩溃恢复保证。 |

每次有效变更准入推进 revision，旧修订不执行。查询与策略缺失读回不会重新创建策略；同一旧请求不能在显式恢复后重放成新断开。批量动作应冻结全部目标后逐项执行，并在每项响应中取新 revision，保留逐项结果，不能用首项状态代表全集。共享控制器不创建新调试 owner、定时器、采集旁路或驱动协议。

后端复用现有 `shared/usermode/backend/network/NetworkPolicy` 和 `ArkDriverClient/ArkDriverNetworkPolicy`，最终为现有 WFP ALE_AUTH_CONNECT/ALE_AUTH_RECV_ACCEPT IPv4/IPv6 策略。`blocked` 是自有连接授权策略读回，不是主动关闭所有已建立 socket 的证明。目标退出后现有驱动将规则失效，仍须撤销本轮目录项；不把退出当作已清理。

正式 CLI 接在 `analyze process-group session` 原活会话，方法、参数和 `ownersClean` 见 `docs/CLI使用文档.md` 及内置 help。普通 R3 调试功能不因未安装驱动失效，只有明确网络动作使用驱动。Qt／Light 复用当前 worker 与活轮次目标；用户切换历史选择只更新展示，不替换控制器的目标来源。

本次交付只含产品源码、工程登记与调用说明：不构建、不运行、不生成夹具或验收记录。用户持续硬限制「断网千万别在本机测，不然直接炸了」适用于任何宿主断开／恢复、短暂探针及自有目标阻断；仅允许 Terra 在 `E:\VMs\` 下 Win10 虚拟机另行验证。本次没有派发运行任务，没有修改宿主连接、网卡或防火墙。
