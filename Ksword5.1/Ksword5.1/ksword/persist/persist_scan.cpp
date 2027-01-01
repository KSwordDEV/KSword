// ============================================================
// ksword/persist/persist_scan.cpp
// 命名空间：ks::persist
// 作用：
// - Scan：遍历清单 → 展开实例 → 套用状态改写、占用检查、附加判定、原因推断、权限与退出队列标记 → 得到界面行；
// - ScanEntryRows：对单个清单定义跑同一条流水线（删除前复核用，不报告进度）；
// - IsRemovableNow / IsExitQueueEligible / MakeRemoveTarget：界面与删除共用的资格判断与目标生成。
// 约束：在 worker 线程运行，不碰任何 QObject；只读；每完成一个清单定义检查一次取消并报告进度。
// 流水线步骤编号与 persist-interfaces.md 2.5 节一致。
// ============================================================

#include "persist_scan.h"

#include "persist_catalog.h"
#include "persist_probe.h"

#include <cstddef>
#include <cstdint>
#include <functional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace ks::persist
{
    namespace
    {
        // kUnixEpochFileTime：1970-01-01 对应的 FILETIME（100ns 单位）。
        constexpr std::uint64_t kUnixEpochFileTime = 116444736000000000ull;

        // IsCanceled 作用：安全调用可能为空的取消回调。
        bool IsCanceled(const std::function<bool()>& canceled)
        {
            return canceled && canceled();
        }

        // CurrentUnixMs 作用：当前 UTC 时间的毫秒数（GetSystemTimeAsFileTime 换算）。
        std::int64_t CurrentUnixMs()
        {
            FILETIME now{};
            ::GetSystemTimeAsFileTime(&now);
            ULARGE_INTEGER value{};
            value.LowPart = now.dwLowDateTime;
            value.HighPart = now.dwHighDateTime;
            if (value.QuadPart < kUnixEpochFileTime)
            {
                return 0;
            }
            return static_cast<std::int64_t>((value.QuadPart - kUnixEpochFileTime) / 10000ull);
        }

        // IsAccessDeniedCode 作用：判断错误码是否为“拒绝访问”（Win32 或 HRESULT 形式）。
        bool IsAccessDeniedCode(std::uint32_t code)
        {
            return code == static_cast<std::uint32_t>(ERROR_ACCESS_DENIED)
                || code == static_cast<std::uint32_t>(E_ACCESSDENIED);
        }

        // RootNeedsAdmin 作用：判断根下内容是否需要管理员（HKLM、Windows 目录、ProgramData、任务计划程序、固定卷根）。
        bool RootNeedsAdmin(Root root)
        {
            switch (root)
            {
            case Root::Hklm:
            case Root::SystemRoot:
            case Root::ProgramData:
            case Root::TaskScheduler:
            case Root::FixedVolumes:
                return true;
            case Root::None:
            case Root::ExeDir:
            case Root::LocalAppData:
            case Root::RoamingAppData:
            case Root::Temp:
            case Root::StartupFolder:
            case Root::LightDir:
            case Root::Desktop:
            case Root::UserCache:
            case Root::Hkcu:
            default:
                return false;
            }
        }

        // RowRemoval 作用：流水线第 2 步：按行单元得出删除方法；清单写 None 的条目恒为 None。
        Removal RowRemoval(const EntryDef& entry, UnitKind unit)
        {
            if (entry.removal == Removal::None)
            {
                return Removal::None;
            }
            switch (unit)
            {
            case UnitKind::File:
            case UnitKind::Directory:
            case UnitKind::FileSet:
                return Removal::Recycle;
            case UnitKind::RegistryKey:
                return Removal::DeleteKey;
            case UnitKind::RegistryValue:
                return Removal::DeleteValues;
            case UnitKind::Service:
            case UnitKind::Certificate:
            case UnitKind::EtwSession:
            case UnitKind::ScheduledTask:
            case UnitKind::FirewallRule:
            case UnitKind::SystemValue:
            default:
                return entry.removal;
            }
        }

        // IsTrustedRootLocation 作用：证书位置是否位于 CurrentUser\Root（删除时 Windows 会再确认一次）。
        bool IsTrustedRootLocation(const std::wstring& location)
        {
            const std::wstring_view prefix = L"CurrentUser\\Root\\";
            return location.size() > prefix.size() && SameLocation(std::wstring_view(location).substr(0, prefix.size()), prefix);
        }

        // BuildBaseRow 作用：流水线第 1–3 步：由实例生成行（照抄字段、汇总子项、删除方法、处理方式初值）。
        // 传入：entry 为清单定义；instance 为检查实例。传出：未经改写的行。
        ScanRow BuildBaseRow(const EntryDef& entry, const EntryInstance& instance)
        {
            ScanRow row;
            row.entryId = entry.id != nullptr ? entry.id : "";
            row.instanceKey = instance.instanceKey;
            row.entry = &entry;
            row.unit = instance.unit;
            row.root = instance.root;
            row.location = instance.location;
            row.instanceLabel = instance.instanceLabel;
            row.state = instance.state;
            row.errorCode = instance.errorCode;
            row.ownerKey = entry.ownerKey != nullptr ? entry.ownerKey : "";

            // 汇总可读子项：读取失败的子项不进删除目标，只标“部分无法读取”。
            std::int64_t totalBytes = 0;
            bool sizeUnknown = false;
            bool sizeIncomplete = false;
            bool partlyUnreadable = false;
            for (const ProbeItem& item : instance.items)
            {
                if (item.errorCode != 0)
                {
                    partlyUnreadable = true;
                    continue;
                }
                row.items.push_back(item.location);
                if (item.sizeBytes < 0)
                {
                    sizeUnknown = true;
                }
                else
                {
                    totalBytes += item.sizeBytes;
                }
                row.fileCount += item.fileCount;
                row.subkeyCount += item.subkeyCount;
                row.valueCount += item.valueCount;
                sizeIncomplete = sizeIncomplete || item.sizeIncomplete;
            }
            row.sizeBytes = (row.items.empty() || sizeUnknown) ? -1 : totalBytes;

            // 行标志：大小不完整、部分无法读取、受信任根证书。
            if (sizeIncomplete)
            {
                row.rowFlags |= row_flag::SizeIncomplete;
            }
            if (partlyUnreadable && (row.state == RowState::Exists || row.state == RowState::IsLink))
            {
                row.rowFlags |= row_flag::PartlyUnreadable;
            }
            if (row.unit == UnitKind::Certificate && IsTrustedRootLocation(row.location))
            {
                row.rowFlags |= row_flag::TrustedRootStore;
            }

            // 第 2、3 步：删除方法与处理方式初值。
            row.removal = RowRemoval(entry, row.unit);
            row.handling = entry.defaultHandling;
            return row;
        }

        // ApplyUnreadableRewrite 作用：“无法读取”的处理方式：清单默认原页面处理时保持；非管理员且被拒绝时需管理员；否则仅查看。
        void ApplyUnreadableRewrite(const EntryDef& entry, bool elevated, ScanRow* row)
        {
            if (entry.defaultHandling == Handling::OwnerPage)
            {
                row->handling = Handling::OwnerPage;
                row->reason = HandlingReason::Unreadable;
            }
            else if (!elevated && IsAccessDeniedCode(row->errorCode))
            {
                row->handling = Handling::NeedsAdmin;
                row->reason = HandlingReason::NeedsAdmin;
            }
            else
            {
                row->handling = Handling::ViewOnly;
                row->reason = HandlingReason::Unreadable;
            }
            row->allowExitQueue = false;
        }

        // InferReason 作用：流水线第 7 步：原因仍为空时按清单默认原因、处理方式与标志推断。
        void InferReason(const EntryDef& entry, ScanRow* row)
        {
            if (row->reason != HandlingReason::None)
            {
                return;
            }
            if (entry.defaultReason != HandlingReason::None)
            {
                row->reason = entry.defaultReason;
            }
            else if (row->handling == Handling::ExitOnly)
            {
                row->reason = HandlingReason::RebuiltOnExit;
            }
            else if (row->handling == Handling::OwnerPage)
            {
                row->reason = HandlingReason::OwnerPage;
            }
            else if (row->handling == Handling::ViewOnly && (entry.flags & flag::SharedOwnership) != 0)
            {
                row->reason = HandlingReason::SharedOwnership;
            }
        }

        // ApplyAdminRequirement 作用：流水线第 8 步：需要管理员而当前未提权时，可删除 / 退出时删除 / 先关闭程序改为需管理员。
        void ApplyAdminRequirement(const EntryDef& entry, bool elevated, ScanRow* row)
        {
            const bool needsAdmin = (entry.flags & flag::NeedsAdmin) != 0 || RootNeedsAdmin(row->root);
            const bool rewritable = row->handling == Handling::Deletable
                || row->handling == Handling::ExitOnly
                || row->handling == Handling::CloseAppFirst;
            if (needsAdmin && !elevated && rewritable)
            {
                row->handling = Handling::NeedsAdmin;
                row->reason = HandlingReason::NeedsAdmin;
            }
        }

        // ContainsRowKey 作用：判断行身份是否在退出队列身份列表里。
        bool ContainsRowKey(const std::vector<std::wstring>& keys, const std::wstring& rowKey)
        {
            for (const std::wstring& key : keys)
            {
                if (SameLocation(key, rowKey))
                {
                    return true;
                }
            }
            return false;
        }

        // MakeDroppedPlaceholder 作用：附加判定丢弃了全部实例时，给一个“未发现”行（供“显示未发现的位置”列出）。
        ScanRow MakeDroppedPlaceholder(const EntryDef& entry, const EntryInstance& firstDropped)
        {
            ScanRow row;
            row.entryId = entry.id != nullptr ? entry.id : "";
            row.entry = &entry;
            row.unit = entry.unit;
            row.root = firstDropped.root;
            row.location = firstDropped.location;
            row.state = RowState::NotFound;
            row.handling = entry.defaultHandling;
            row.removal = RowRemoval(entry, entry.unit);
            row.ownerKey = entry.ownerKey != nullptr ? entry.ownerKey : "";
            return row;
        }

        // MakeProbeContext 作用：由检查请求构造检查环境（根目录、进程快照、PID、权限、取消回调）。
        ProbeContext MakeProbeContext(const ScanRequest& request, const std::function<bool()>& canceled)
        {
            ProbeContext context;
            context.locate = BuildLocateContext(request.exeDir);
            context.processes = SnapshotProcesses();
            context.selfPid = request.selfPid != 0 ? request.selfPid : static_cast<std::uint32_t>(::GetCurrentProcessId());
            context.elevated = request.elevated;
            context.measureSizes = request.measureSizes;
            context.canceled = canceled;
            return context;
        }

        // ScanEntryWithContext 作用：对一个清单定义跑完整流水线。
        // 传入：context 为检查环境；request 为请求（权限、退出队列身份）；entry 为清单定义。传出：该定义的行。
        std::vector<ScanRow> ScanEntryWithContext(const ProbeContext& context, const ScanRequest& request, const EntryDef& entry)
        {
            // rows：结果；droppedCount / firstDropped：被附加判定丢弃的实例数与第一个被丢弃的实例。
            std::vector<ScanRow> rows;
            std::size_t droppedCount = 0;
            EntryInstance firstDropped;
            const std::vector<EntryInstance> instances = ProbeEntry(context, entry);
            for (const EntryInstance& instance : instances)
            {
                // 第 1–3 步。
                ScanRow row = BuildBaseRow(entry, instance);

                // 第 11 步：未发现的行保持清单默认处理方式，不推断原因、不进退出队列。
                if (row.state == RowState::NotFound)
                {
                    row.reason = HandlingReason::None;
                    row.allowExitQueue = false;
                    rows.push_back(std::move(row));
                    continue;
                }

                // 第 4 步：位置是链接 / 无法读取 / 无法检查，跳过第 5、6 步。
                if (row.state == RowState::IsLink)
                {
                    row.handling = Handling::ViewOnly;
                    row.reason = HandlingReason::LinkRejected;
                    rows.push_back(std::move(row));
                    continue;
                }
                if (row.state == RowState::Unreadable)
                {
                    ApplyUnreadableRewrite(entry, request.elevated, &row);
                    rows.push_back(std::move(row));
                    continue;
                }
                if (row.state == RowState::CannotCheck)
                {
                    row.handling = entry.defaultHandling == Handling::OwnerPage ? Handling::OwnerPage : Handling::ViewOnly;
                    row.reason = HandlingReason::NotDetectable;
                    rows.push_back(std::move(row));
                    continue;
                }

                // 第 5 步：清单列出的占用进程在运行 → 被占用、先关闭程序。
                if (row.state == RowState::Exists && entry.ownerProcesses != nullptr)
                {
                    ProcessInfo owner;
                    if (FindOwnerProcess(context, entry.ownerProcesses, &owner))
                    {
                        row.state = RowState::InUse;
                        row.handling = Handling::CloseAppFirst;
                        row.reason = HandlingReason::ProcessRunning;
                        row.blockingProcess = owner.imageName;
                        row.blockingPid = owner.pid;
                    }
                }

                // 第 6 步：附加判定；返回 false 丢弃本行；判定可能把状态改成“无法读取”。
                if (entry.validator != ValidatorId::None)
                {
                    if (!ApplyValidator(context, entry, instance, &row))
                    {
                        if (droppedCount == 0)
                        {
                            firstDropped = instance;
                        }
                        ++droppedCount;
                        continue;
                    }
                    if (row.state == RowState::Unreadable)
                    {
                        ApplyUnreadableRewrite(entry, request.elevated, &row);
                        rows.push_back(std::move(row));
                        continue;
                    }
                }

                // 第 7、8 步：原因推断与权限。
                InferReason(entry, &row);
                ApplyAdminRequirement(entry, request.elevated, &row);

                // 第 9 步：退出队列资格（大体积条目只允许“退出时删除”本身）。
                // 受信任的根证书删除时 Windows 会弹出确认框；退出阶段已没有窗口，确认框会一直卡住退出，
                // 所以这类行不进退出队列，只能在页面上立即删除。
                const bool trustedRootCertificate = (row.rowFlags & row_flag::TrustedRootStore) != 0;
                row.allowExitQueue = !trustedRootCertificate
                    && (row.handling == Handling::ExitOnly
                        || ((row.handling == Handling::Deletable || row.handling == Handling::CloseAppFirst)
                            && (entry.flags & flag::LargeVolume) == 0));

                // 第 10 步：已登记退出时删除的行标为“退出时删除”状态（处理方式不变）。
                if ((row.state == RowState::Exists || row.state == RowState::InUse)
                    && ContainsRowKey(request.exitQueueKeys, MakeRowKey(row.entryId, row.instanceKey)))
                {
                    row.state = RowState::QueuedForExit;
                }
                rows.push_back(std::move(row));
            }

            // 全部实例都被丢弃：补一个“未发现”行，保持每个定义至少一行。
            if (rows.empty() && droppedCount > 0)
            {
                rows.push_back(MakeDroppedPlaceholder(entry, firstDropped));
            }
            return rows;
        }
    }

    ScanResult Scan(const ScanRequest& request,
        const std::function<bool()>& canceled,
        const std::function<void(int done, int total)>& progress)
    {
        // result：完整结果；catalog：静态清单；context：本次检查共用的环境（进程快照只取一次）。
        ScanResult result;
        result.elevated = request.elevated;
        const std::vector<EntryDef>& catalog = Catalog();
        result.totalEntries = static_cast<std::uint32_t>(catalog.size());
        const ProbeContext context = MakeProbeContext(request, canceled);

        // 每个定义开始前检查取消，完成后报告进度。
        for (const EntryDef& entry : catalog)
        {
            if (IsCanceled(canceled))
            {
                result.canceled = true;
                break;
            }
            std::vector<ScanRow> rows = ScanEntryWithContext(context, request, entry);
            for (ScanRow& row : rows)
            {
                result.rows.push_back(std::move(row));
            }
            ++result.checkedEntries;
            if (progress)
            {
                progress(static_cast<int>(result.checkedEntries), static_cast<int>(result.totalEntries));
            }
        }
        // 最后一个定义检查期间被取消时，结果同样标为已取消。
        if (!result.canceled && IsCanceled(canceled))
        {
            result.canceled = true;
        }

        // 统计无法读取的行数并记录完成时间。
        for (const ScanRow& row : result.rows)
        {
            if (row.state == RowState::Unreadable)
            {
                ++result.unreadableCount;
            }
        }
        result.sampledAtUnixMs = CurrentUnixMs();
        return result;
    }

    std::vector<ScanRow> ScanEntryRows(const ScanRequest& request, const EntryDef& entry)
    {
        // 删除前复核：同一条流水线，不取消、不报告进度。
        const ProbeContext context = MakeProbeContext(request, std::function<bool()>());
        return ScanEntryWithContext(context, request, entry);
    }

    bool IsRemovableNow(const ScanRow& row)
    {
        return row.handling == Handling::Deletable
            && (row.state == RowState::Exists || row.state == RowState::QueuedForExit)
            && !row.items.empty();
    }

    bool IsExitQueueEligible(const ScanRow& row, bool rescueInstance)
    {
        return !rescueInstance
            && row.allowExitQueue
            && (row.state == RowState::Exists || row.state == RowState::InUse || row.state == RowState::QueuedForExit)
            && !row.items.empty();
    }

    RemoveTarget MakeRemoveTarget(const ScanRow& row)
    {
        RemoveTarget target;
        target.entryId = row.entryId;
        target.instanceKey = row.instanceKey;
        target.unit = row.unit;
        target.items = row.items;
        target.location = row.location;
        return target;
    }
}
