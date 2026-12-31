#include "../Framework.h"
#include "PassiveApiCaptureOwner.h"

#include <algorithm>
#include <limits>

namespace ks::behavior_analysis
{
    namespace project = Ksword::BehaviorAnalysis;

    // 复制原worker内存中的完整成员；停采或换owner后不向编辑器发布旧控制资格。
    std::optional<CaptureExecutionSnapshot> PassiveApiCaptureOwner::captureExecution(
        quint32 pid, quint64 creationTime) const
    {
        const auto member = transferMember(pid, creationTime); // 同轮强实例与追踪/清退状态。
        if (!member || !member->active || !member->tracking || !member->trackingRequested || member->cleanupPending)
        {
            return std::nullopt;
        }
        const auto entries = m_transferControl->ReadExecutionEntries(); // 原worker拥有现场，这里仅复制值。
        for (const auto& entry : entries)
        {
            const auto& owner = entry.owner; // 同一个PID的旧backend不能继承新成员资格。
            if (entry.control.pid != pid || entry.control.processCreationTime != creationTime ||
                owner.sampleId != member->sampleId || owner.sessionId != member->sessionId ||
                owner.epoch != member->epoch || owner.backendInstanceId != member->backendInstanceId)
            {
                continue;
            }
            CaptureExecutionSnapshot result{m_request.manifest, m_request.projectId, entry, {}}; // 冻结来源及原完整票据。
            for (const auto& state : m_transferControl->ReadExecutionStates())
            {
                if (state.request.displayed.owner == owner &&
                    (!result.operation || state.request.revision > result.operation->request.revision))
                {
                    result.operation = state; // 步进与取消可并存；准入和下一修订只采用同owner的最新请求。
                }
            }
            return result;
        }
        return std::nullopt;
    }

    // 输入已提交来源，只返回同一请求的原worker回执；原成员退出或关闭不抹去结果。
    std::optional<project::ApiTransferControl::ExecutionState> PassiveApiCaptureOwner::captureExecutionState(
        const CaptureExecutionSnapshot& expected) const
    {
        if (!expected.operation || expected.manifest != m_request.manifest || expected.projectId != m_request.projectId)
        {
            return std::nullopt;
        }
        for (const auto& state : m_transferControl->ReadExecutionStates())
        {
            // 完整owner与发布者实际受理修订必须一致，不因同PID新采样而替换来源。
            if (state.request.displayed.owner == expected.entry.owner &&
                state.request.revision == expected.operation->request.revision)
            {
                return state;
            }
        }
        return std::nullopt;
    }

    // 端侧只发布点击时冻结的完整票据；worker负责再次核验事件、Pause/Held和原映像转换事务。
    std::optional<project::ApiTransferControl::ExecutionRequest> PassiveApiCaptureOwner::requestCaptureExecution(
        const CaptureExecutionSnapshot& expected,
        project::ApiTransferControl::ExecutionAction action, const QString& modulePath,
        std::optional<std::uint32_t> rva, const QString& exactExport)
    {
        if (m_stop.load() || !m_running.load() || expected.manifest != m_request.manifest ||
            expected.projectId != m_request.projectId)
        {
            return std::nullopt;
        }
        const auto current = captureExecution(expected.entry.control.pid, expected.entry.control.processCreationTime);
        if (!current || current->entry.owner.sampleId != expected.entry.owner.sampleId ||
            current->entry.owner.sessionId != expected.entry.owner.sessionId ||
            current->entry.owner.epoch != expected.entry.owner.epoch ||
            current->entry.owner.backendInstanceId != expected.entry.owner.backendInstanceId ||
            (current->operation && !current->operation->completed &&
                action != project::ApiTransferControl::ExecutionAction::CancelStep))
        {
            return std::nullopt; // 保持原显示票据，不能用最新查询静默替换点击目标。
        }
        const auto revision = current->operation ? current->operation->request.revision : 0; // 原backend独立单调修订。
        if (revision == (std::numeric_limits<std::uint64_t>::max)())
        {
            return std::nullopt;
        }
        project::ApiTransferControl::ExecutionRequest request; // 拥有型输入不借用控件或QString缓冲。
        request.revision = revision + 1;
        request.action = action;
        request.displayed = expected.entry;
        request.modulePath = modulePath.toStdWString();
        request.rva = rva;
        request.exactExport = exactExport.toUtf8().toStdString();
        // 共享发布者核对CancelStep与当前Running请求是否一致，其余在途动作仍不得重入。
        if (!m_transferControl->PublishExecution(request))
        {
            return std::nullopt;
        }
        return request; // 受理修订由唯一发布者返回，端侧不从旧快照推算。
    }
}
