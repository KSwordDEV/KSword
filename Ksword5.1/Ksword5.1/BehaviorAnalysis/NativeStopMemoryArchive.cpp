#include "../Framework.h"
#include "NativeStopMemoryArchive.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/SampleImageDefinition.h"
#include <utility>

namespace ks::behavior_analysis
{
    // 目录方式由用户在启动时冻结，打开已有项目也总是创建独立新采样。
    bool NativeStopMemoryArchive::PrepareProject(const std::wstring& directory, bool openExisting)
    {
        m_exceptions.Initialize(); // 本轮原worker一次加载并冻结栈规则库，空项目也明确未归档。
        m_imageSha256.reset(); // 新一轮项目准备不沿用前一轮已核验定义的约束。
        if (directory.empty())
        {
            if (openExisting)
            {
                m_view.projectResult = {Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, 0, "nativeStopExistingProjectDirectoryRequired"};
                return false;
            }
            return true; // 无归档请求仍允许显式读取，不借用其他页面的writer。
        }
        m_view.projectDirectory = directory; // 即使创建失败也保留用户请求的实际路径。
        try
        {
            m_project.emplace();
            m_view.projectResult = openExisting
                ? m_project->Open(directory, Ksword::BehaviorAnalysis::ProjectAccess::ReadWrite)
                : m_project->Create(directory, {"Native stop observations", "Explicit memory and execution observations"});
            if (m_view.projectResult) m_view.projectResult = m_project->FreezeLocalSamplingEnvironment(); // 原采集worker入口一次冻结。
            if (m_view.projectResult)
            {
                Ksword::BehaviorAnalysis::SampleInfo sample; // 在任何Start或读取前登记的真实采样。
                m_view.projectResult = m_project->CreateSample("Native stop observations", sample, {}, m_project->FrozenSamplingEnvironment());
                if (m_view.projectResult)
                {
                    m_view.sampleId = sample.sampleId; // 每次启动创建新sample，不沿用历史lane、句柄或stop。
                }
            }
        }
        catch (...)
        {
            m_view.projectResult = {Ksword::BehaviorAnalysis::ProjectError::IoError, 0, "nativeStopProjectException"};
        }
        if (!m_view.projectResult && m_project)
        {
            m_project->Close(); // 启动前失败没有原生责任；保留实际路径与失败，不占用writer。
        }
        return static_cast<bool>(m_view.projectResult);
    }

    // 输入所选定义及实际模块位置，核验原sample身份后才允许向原生owner提交。
    bool NativeStopMemoryArchive::ValidateImageDefinition(std::string_view definitionId,
        const std::wstring& modulePath, std::uint32_t rva, std::wstring& conditionSource,
        Ksword::BehaviorAnalysis::Rules::PreparedPredicate& condition)
    {
        m_imageSha256.reset(); // 每次启动重新从sample读取，不让手工站点沿用旧定义约束。
        if (definitionId.empty())
        {
            return true; // 手工位置不声明来自已保存的项目定义。
        }
        std::uint32_t resolved = 0; // 由当前sample冻结配置解析出的唯一RVA。
        std::optional<std::string> imageSha256; // 全部定义/RVA核对完成后才发布给原native。
        std::optional<Ksword::BehaviorAnalysis::BreakpointCondition> frozenCondition; // 条件也只读本轮冻结sample。
        m_view.projectResult = m_project
            ? Ksword::BehaviorAnalysis::ResolveSampleImageDefinition(*m_project, m_view.sampleId, definitionId, modulePath,
                resolved, &imageSha256, &frozenCondition)
            : Ksword::BehaviorAnalysis::ProjectResult{Ksword::BehaviorAnalysis::ProjectError::NotOpen, 0, "sampleBreakpointProjectRequired"};
        if (m_view.projectResult && resolved != rva)
        {
            m_view.projectResult = {Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, 0, "sampleBreakpointRvaMismatch"};
        }
        if (m_view.projectResult)
        {
            m_view.projectResult = Ksword::BehaviorAnalysis::PrepareSampleImageCondition(frozenCondition, conditionSource, condition);
        }
        if (m_view.projectResult)
        {
            m_imageSha256 = std::move(imageSha256);
        }
        return static_cast<bool>(m_view.projectResult);
    }

    const std::string& NativeStopMemoryArchive::SampleId() const
    {
        return m_view.sampleId;
    }

    void NativeStopMemoryArchive::Capture(process_group_native::OwnedDataWatchSession& session,
        const process_group_native::NativeControlResult& displayed,
        const ks::cli::behavior_analysis::memory::Plan& plan)
    {
        // CaptureMemory自行核对原owner/sample/session/epoch及前后停点，不经条件自动继续入口。
        m_view.memory = std::make_shared<process_group_native::ProcessMemorySnapshotResult>(
            session.CaptureMemory(displayed, plan));
        if (!m_view.memoryArchiveBlocked)
        {
            m_view.memoryArchive.reset();
            m_view.memoryArchiveSource.reset();
        }
    }

    void NativeStopMemoryArchive::Save(
        const std::shared_ptr<const process_group_native::ProcessMemorySnapshotResult>& displayed)
    {
        if (m_view.memoryArchiveBlocked)
        {
            return; // 首次坏尾回执保持原样，后续点击不得覆盖其诊断。
        }
        if (!m_project || !m_project->Info() || !displayed || displayed != m_view.memory ||
            !displayed->snapshot || !displayed->snapshot->round || displayed->snapshot->round->pages.empty() ||
            displayed->request.plan.sampleId != m_view.sampleId)
        {
            m_view.projectResult = {Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, 0, "memorySnapshotSelection"};
            return;
        }
        Ksword::BehaviorAnalysis::ProjectMemorySnapshotReceipt receipt; // 异常路径也保留已产生的写入与刷盘坐标。
        m_view.memoryArchiveSource = displayed;
        try
        {
            m_view.projectResult = Ksword::BehaviorAnalysis::WriteProcessGroupMemorySnapshot(*m_project,
                m_view.sampleId, m_ordinal, m_previous, *displayed, receipt);
            if (m_view.projectResult && receipt.verified && receipt.raw.flushed)
            {
                m_previous = receipt.raw.flushed->lastSequence;
                ++m_ordinal;
            }
            else
            {
                m_view.memoryArchiveBlocked = true; // 保留可能已写入的原段，不覆盖或跳段。
            }
            m_view.memoryArchive = std::move(receipt);
        }
        catch (...)
        {
            m_view.memoryArchiveBlocked = true; // 落盘状态未知时仍保留writer，等待显式清退。
            m_view.memoryArchive = std::move(receipt);
            m_view.projectResult = {Ksword::BehaviorAnalysis::ProjectError::RecoveryRequired, 0, "memorySnapshotSelection"};
        }
    }

    ProcessGroupSessionSnapshot NativeStopMemoryArchive::View() const
    {
        return m_view;
    }

    void NativeStopMemoryArchive::SaveExecution(process_group_native::OwnedDataWatchSession& session,
        const process_group_native::NativeControlResult& displayed)
    {
        if (!DrainExceptions(session) || !ExceptionsComplete())
        {
            return; // 异常待确认事务或同lane坏尾尚未恢复，执行保存不能占号。
        }
        const auto observed = process_group_native::NativeExecutionFromOwnedStop(displayed); // 保留执行证据的原有严格资格。
        const auto imageWrite = process_group_native::NativeImageWriteFromOwnedStop(displayed); // 映像写只认原owner发布的完整事务。
        const auto* event = imageWrite ? &imageWrite->event : observed ? &observed->event : nullptr; // 两种证据共用去重键。
        if (!m_project || !m_project->Info() || !event || m_view.sampleId != session.Identity().sampleId ||
            event->backendInstanceId != session.Identity().backendInstanceId)
        {
            if (m_executionBlocked) return; // 无效后续点击也不能覆盖首次坏尾诊断。
            m_execution = {};
            m_execution.result = {Ksword::BehaviorAnalysis::ProjectError::InvalidArgument, 0, "nativeExecutionActiveOwner"};
            return;
        }
        const auto key = event->backendInstanceId + "/" + std::to_string(event->serial); // 同session内唯一原生事件。
        if (const auto found = m_executionJournal.find(key); found != m_executionJournal.end())
        {
            m_execution = found->second;
            m_execution.duplicate = true;
            m_execution.blocked = m_executionBlocked;
            m_execution.blockedFailure = m_executionFailure;
            return;
        }
        if (m_executionBlocked)
        {
            return; // 未知坏尾不能由另一次点击越过，保留原失败回执。
        }
        if (m_executionJournal.size() >= 4096)
        {
            m_execution = {};
            m_execution.result = {Ksword::BehaviorAnalysis::ProjectError::LimitExceeded, 0, "nativeExecutionSaveLimit"};
            return;
        }
        Ksword::BehaviorAnalysis::ProjectNativeExecutionReceipt receipt; // 原SaveExecution异常也保留已得到的真实端点。
        m_execution.observation = observed;
        m_execution.imageWriteObservation = imageWrite; // 归档回执保留写阶段、线程和字节快照。
        try
        {
            m_execution.result = session.SaveExecution(*m_project, m_executionOrdinal,
                m_executionPrevious, displayed, receipt);
            if (m_execution.result && receipt.verified && receipt.raw.flushed)
            {
                m_executionPrevious = receipt.raw.flushed->lastSequence;
                ++m_executionOrdinal;
            }
            else
            {
                m_executionBlocked = true;
            }
        }
        catch (...)
        {
            m_executionBlocked = true;
            m_execution.result = {Ksword::BehaviorAnalysis::ProjectError::RecoveryRequired, 0, "nativeExecutionWrite"};
        }
        m_execution.receipt = std::move(receipt);
        m_execution.blocked = m_executionBlocked;
        m_execution.duplicate = false;
        if (m_executionBlocked)
        {
            m_executionFailure = std::make_shared<const NativeExecutionArchiveView>(m_execution);
            m_execution.blockedFailure = m_executionFailure; // 首次失败独立保存，不因历史重放丢失。
        }
        m_executionJournal.emplace(key, m_execution); // 后续同事件返原坐标，包括失败现场。
    }

    NativeExecutionArchiveView NativeStopMemoryArchive::ExecutionView() const
    {
        auto view = m_execution; // 原执行回执保持冻结，只附加当前同源异常状态。
        view.exceptionArchive = m_exceptions.Describe();
        return view;
    }

    // 调用者是持原session的串行worker，异常与执行仅共享lane游标，不共享去重或控制资格。
    bool NativeStopMemoryArchive::DrainExceptions(process_group_native::OwnedDataWatchSession& session,
        bool retry, bool retired)
    {
        return m_exceptions.Drain(m_project ? &*m_project : nullptr, SampleId(),
            m_executionOrdinal, m_executionPrevious, session, retry, retired, m_executionBlocked);
    }

    // 参数均为点击冻结值；方法只在持原native会话的串行worker内调用。
    void NativeStopMemoryArchive::CaptureApi(const Ksword::BehaviorAnalysis::NativeBoundApiRequest& request,
        const Ksword::BehaviorAnalysis::NativeBoundApiTarget& nativeTarget, const std::atomic_bool& cancel,
        const Ksword::BehaviorAnalysis::NativeBoundApiStartup& onStartup,
        const Ksword::BehaviorAnalysis::CooperativeApiCommitted& onCommitted,
        const Ksword::BehaviorAnalysis::CooperativeApiTransferCommitted& onTransfers)
    {
        // 借用原会话取消值，不创建新线程；采集器继续承担停钩、排空和归档责任。
        if (m_project)
        {
            m_api = std::make_shared<const Ksword::BehaviorAnalysis::NativeBoundApiResult>(
                Ksword::BehaviorAnalysis::CaptureNativeBoundApi(*m_project, SampleId(), request, nativeTarget, cancel,
                    onStartup, onCommitted, onTransfers));
            return;
        }
        Ksword::BehaviorAnalysis::NativeBoundApiResult rejected; // 无项目时保留本次来源和目标，不能另建writer。
        rejected.request = request;
        rejected.nativeTarget = nativeTarget;
        rejected.sampleId = SampleId();
        rejected.rejection = Ksword::BehaviorAnalysis::NativeBoundApiRejection::ProjectUnavailable;
        rejected.admission = {Ksword::BehaviorAnalysis::ProjectError::NotOpen, 0, "nativeBoundApiWriter"};
        m_api = std::make_shared<const Ksword::BehaviorAnalysis::NativeBoundApiResult>(std::move(rejected));
    }

    // 无输入，返回可跨UI线程复制的不可变值；不授予项目或原生所有权。
    std::shared_ptr<const Ksword::BehaviorAnalysis::NativeBoundApiResult> NativeStopMemoryArchive::ApiView() const
    {
        return m_api;
    }

    void NativeStopMemoryArchive::CloseProject()
    {
        if (m_project && ExceptionsComplete())
        {
            m_project->Close(); // clean后释放本端写租约，不影响冻结结果和归档坐标。
        }
    }
}
