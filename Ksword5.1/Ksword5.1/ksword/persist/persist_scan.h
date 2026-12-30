#pragma once

// ============================================================
// ksword/persist/persist_scan.h
// 命名空间：ks::persist
// 作用：
// - 遍历清单 → 展开实例 → 套用占用检查、附加判定、权限与退出队列标记 → 得到界面行；
// - 提供界面与删除共用的资格判断（现在可删、可登记退出时删除）和删除目标生成；
// - 只读、可取消，不依赖 Qt。
// 实现：persist_scan.cpp。
// ============================================================

#include "persist_types.h"

#include <functional>
#include <vector>

namespace ks::persist
{
    // Scan 作用：检查清单里的全部位置。
    // 调用方式：界面的 AsyncOperation worker 里调用：
    //   ScanResult r = Scan(request, [&token]() { return token.isCanceled(); },
    //                       [&token](int done, int total) { token.reportProgress(done, total); });
    // 传入：request 为检查请求；canceled 返回 true 时尽快结束（可为空）；progress 每完成一个清单定义回调一次（可为空）。
    // 传出：完整结果；中途取消时 canceled 为 true、rows 为已完成部分。
    ScanResult Scan(const ScanRequest& request,
        const std::function<bool()>& canceled,
        const std::function<void(int done, int total)>& progress);

    // ScanEntryRows 作用：只检查一个清单定义并返回它的行，删除前复核用。
    // 调用方式：Remove 对每个目标调用，request.measureSizes 传 false 以免遍历大目录。
    // 传入：request 为检查请求（exitQueueKeys 可为空）；entry 为清单定义。传出：该定义的全部行（含被判定改写后的处理方式）。
    std::vector<ScanRow> ScanEntryRows(const ScanRequest& request, const EntryDef& entry);

    // IsRemovableNow 作用：判断一行现在能否立即删除。
    // 规则：handling 为 Deletable，且 state 为 Exists 或 QueuedForExit，且 items 非空。
    bool IsRemovableNow(const ScanRow& row);

    // IsExitQueueEligible 作用：判断一行能否登记退出时删除。
    // 规则：非救援实例，row.allowExitQueue 为真，state 为 Exists、InUse 或 QueuedForExit，且 items 非空。
    // 传入：row 为行；rescueInstance 为当前是否为救援实例。传出：可登记返回 true。
    bool IsExitQueueEligible(const ScanRow& row, bool rescueInstance);

    // MakeRemoveTarget 作用：由一行生成删除目标（复制 entryId、instanceKey、unit、items、location）。
    RemoveTarget MakeRemoveTarget(const ScanRow& row);
}
