#pragma once

#include "CaptureExecutionSnapshot.h"

#include <QString>
#include <cstdint>
#include <functional>
#include <memory>

class QWidget;
namespace ks::ui { class ParameterWorkspace; }
namespace Ksword::Evidence { struct NativeExecutionSiteDraft; }

namespace ks::behavior_analysis
{
    // 工具条只转交动作意图；原页面在点击时冻结实际停止令牌并提交同一个owner。
    enum class DataWatchToolbarAction { Continue, Into, OverCall, Out, CancelStep, DumpMemory, Close, Pause };

    struct DataWatchToolbarState
    {
        QString target; // 本轮实际PID和创建时间，不采用总览当前选区。
        std::uint32_t pid = 0; // 原control.pid，不从target文本解析。
        std::uint64_t creationTime = 0; // 原control.processCreationTime，必须与PID成对比较。
        QString processInstanceId; // 原owner已发布的进程实例标识。
        QString sessionId; // 原session.Identity已发布的会话，不能用PID代替。
        QString epoch; // 原session代次，防止关闭后重开的会话继承资格。
        QString backendInstanceId; // 原session身份中的后端代次，未发布时为空。
        QString sampleId; // 原session实际采样，不取当前项目选择或来源草稿。
        QString projectDirectory; // 仅同sample的原归档投影路径，无法确认绑定时为空。
        QString groupId; // 当前发布的原停止组标识。
        std::uint64_t stateRevision = 0; // 同一次原停止组修订，不生成新票据。
        std::uint32_t heldTid = 0; // 当前Held事件线程的系统TID；没有强实例则为零。
        std::uint64_t heldThreadCreationTime = 0; // 与heldTid配对的原冻结FILETIME。
        QString heldThreadInstanceId; // 原责任事件与冻结线程共同确认的线程实例标识。
        bool active = false; // 本页仍持有原会话；结束后的历史字段不授予控制权。
        bool canContinue = false; // 来自原控制按钮的当前资格。
        bool canPause = false; // 原执行owner仍在运行，可请求主动中断，不创建另一个暂停owner。
        bool canStep = false; // 三种步进共用当前冻结线程资格。
        bool canStepOut = false; // 映像写前不能步出，单独发布原工具条资格。
        bool canCancel = false; // 当前原生步进存在且可请求取消。
        bool canDump = false; // 原会话完整Held、有可保存的项目采样，且断点页的内存范围草稿有效。
        QString dumpBlockedReason; // canDump 为 false 时的原因（已翻译，供工具条悬停提示），可用时为空。
        bool canClose = false; // 原owner仍有控制或恢复责任。
        bool operator==(const DataWatchToolbarState&) const = default;
    };

    struct DataWatchToolbarPort
    {
        DataWatchToolbarState state; // 原页面发布的UI值快照，无现场查询。
        std::function<void(DataWatchToolbarAction)> execute; // 调用原页面执行路径。
        std::function<void()> changed; // 原页面回投时更新工具条，无新增轮询。
        // 输入模块绝对路径、非零RVA、定义ID及原项目路径；仅准备同项目新采样草稿。
        std::function<bool(const QString&, std::uint32_t, const QString&, const QString&)> prepareImageRva;
        // 输入原证据草稿与已核验项目路径，只载入原参数；活会话或已有草稿时原样拒绝。
        std::function<bool(const Ksword::Evidence::NativeExecutionSiteDraft&, const QString&)> prepareExecutionSite;
        std::function<void()> focusTarget; // 仅显露同一参数正文并聚焦目标类型，不触发查询或执行。
        // 输入 PID 与创建时间，把目标进程草稿预填为该进程；活会话或在途动作时返回 false，不启动任何会话。
        std::function<bool(std::uint32_t, std::uint64_t)> setTargetProcess;
        // 输入当前打开项目的清单路径与标题（空串表示没有项目），内存快照默认保存到该项目；不打开文件。
        std::function<void(const QString&, const QString&)> setCurrentProject;
        // 输入断点定义里保存的条件原文，替换停下条件草稿；活会话时忽略。保证定义与条件来自同一处。
        std::function<void(const QString&)> setConditionDraft;
        // 编辑器按明确强实例读原采集owner的内存快照；不按历史行或裸PID构造控制资格。
        std::function<std::optional<CaptureExecutionSnapshot>(std::uint32_t, std::uint64_t)> readCaptureExecution;
        // 输入强进程实例，返回是否已被当前采集占用；不受历史选样影响，也不授予动作资格。
        std::function<bool(std::uint32_t, std::uint64_t)> captureOwnsTarget;
        // 输入当前草稿强实例，返回是否受理原采集采样导航；不修改草稿或提交控制请求。
        std::function<bool(std::uint32_t, std::uint64_t)> returnToCaptureSample;
        // 历史结果只回读已提交修订的回执；停采后仍可读，但不授予任何控制资格。
        std::function<std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState>(
            const CaptureExecutionSnapshot&)> readCaptureExecutionState;
        // 点击冻结完整快照及模块位置，由原采集worker应用绑定或显式继续。
        std::function<std::optional<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest>(
            const CaptureExecutionSnapshot&, Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionAction,
            const QString&, std::optional<std::uint32_t>, const QString&)> requestCaptureExecution;
        std::function<void()> captureChanged; // 原采集进度通知编辑器更新值，不新增计时器。
    };

    // 创建行为分析的写入/私有执行停点页；输入父宿主，返回复用参数工作区的页面。
    // 页面持有本端同一会话及冻结结果，父窗口负责生命周期。
    QWidget* CreateDataWriteWatchPage(QWidget* parent, std::shared_ptr<DataWatchToolbarPort> toolbar = {});
    // 统一断点页将参数和动作加入外部骨架，返回控件仅承载当前状态及原字段文档。
    // sharedWorkspace 由宿主持有并在全部分区装配后 finish；控制会话仍由返回控件唯一拥有。
    QWidget* CreateDataWriteWatchPage(QWidget* parent, std::shared_ptr<DataWatchToolbarPort> toolbar,
        ks::ui::ParameterWorkspace* sharedWorkspace);
}
