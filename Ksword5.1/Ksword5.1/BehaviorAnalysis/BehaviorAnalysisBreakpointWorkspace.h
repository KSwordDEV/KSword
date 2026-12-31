#pragma once

#include "DataWriteWatchPage.h"
#include <QWidget>

namespace ks::behavior_analysis
{
    class BehaviorAnalysisBreakpointPage;

    // 导航：行为分析工作台 → 断点编辑；定义与目标共用一个参数/执行骨架。
    // 定义表和当前停止状态同时可见；不创建子Tab，也不创建第二个原生owner。
    class BehaviorAnalysisBreakpointWorkspace final : public QWidget
    {
    public:
        // parent为顶层断点编辑Tab宿主，构造时完成原定义编辑器与实时控制器的接线。
        explicit BehaviorAnalysisBreakpointWorkspace(QWidget* parent = nullptr);
        // 在共享参数控件销毁前撤销异步回投与工具条端口，原生清退仍交原会话。
        ~BehaviorAnalysisBreakpointWorkspace() override;

        // 返回原编辑器供工作台交付项目快照和接收保存通知；所有权仍归统一页面。
        BehaviorAnalysisBreakpointPage* definitions() const { return m_definitions; }
        // 返回同一实时控制器的纯UI端口，总览据此发布状态并转交动作。
        std::shared_ptr<DataWatchToolbarPort> nativeToolbar() const { return m_toolbar; }

        // 将已选模块/RVA/定义/原项目载入原控制器草稿；成功后定位目标参数，不自动执行。
        bool prepareImageRva(const QString& module, std::uint32_t rva,
            const QString& definitionId, const QString& projectPath);
        // 输入已核验的历史私有执行地址/范围，按项目ID取得原路径后只准备新执行草稿。
        // 返回false时原定义编辑、目标输入和活会话全部保留；成功也不自动启动。
        bool prepareExecutionSite(const Ksword::Evidence::NativeExecutionSiteDraft& draft);
        // 显露目标参数并聚焦原控件，不改写定义选区、当前停点或已执行结果。
        void focusNativeTarget();

    private:
        std::shared_ptr<DataWatchToolbarPort> m_toolbar; // 原控制器和总览共享的唯一动作/状态端口。
        BehaviorAnalysisBreakpointPage* m_definitions = nullptr; // 项目定义、未保存草稿及异步保存的唯一编辑器。
        QWidget* m_nativeState = nullptr; // 同一实时控制器的状态正文，先于共享参数区结束生命周期。
    };
}
