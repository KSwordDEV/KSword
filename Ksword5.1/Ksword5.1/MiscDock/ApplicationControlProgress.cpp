#include "ApplicationControlProgress.h"

// ============================================================
// ApplicationControlProgress.cpp
// 作用：实现应用控制页的阶段文字表与顶部进度行显示决策。
// - 阶段文字一律是固定中文源文，由 InlineProgressStrip 在 UI 线程按当前语言翻译；
// - ToolbarProgressPresenter 只调用 InlineProgressStrip 的公开接口，不持有业务状态。
// ============================================================

#include "../UI/InlineProgressStrip.h"
#include "../Internationalization/LanguageManager.h"

#include <algorithm>
#include <utility>

namespace ks::misc::application_control
{
    QString refreshStageSource(const int stageIndex)
    {
        // 顺序与后台刷新线程的执行顺序一致，序号由线程投递。
        switch (stageIndex)
        {
        case 1:
            return QStringLiteral("读取 AppLocker 策略");
        case 2:
            return QStringLiteral("读取 Defender 配置");
        case 3:
            return QStringLiteral("读取平台安全状态");
        case 4:
            return QStringLiteral("读取 Code Integrity 事件");
        case 0:
        default:
            return QStringLiteral("扫描 WDAC 策略文件");
        }
    }

    QString fileDiagnosisStageSource(const int stageIndex)
    {
        // 顺序与文件诊断线程的执行顺序一致。
        switch (stageIndex)
        {
        case 1:
            return QStringLiteral("匹配 AppLocker 路径规则");
        case 2:
            return QStringLiteral("计算 SHA256");
        case 3:
            return QStringLiteral("运行 AppLocker 策略测试");
        case 0:
        default:
            return QStringLiteral("检查签名与发布者");
        }
    }

    ToolbarProgressPresenter::ToolbarProgressPresenter(ks::ui::InlineProgressStrip* strip)
        : m_strip(strip)
    {
    }

    void ToolbarProgressPresenter::beginRefresh(std::function<void()> cancelHandler)
    {
        // 新一轮刷新：阶段归零、清除取消状态，模式不变时也需要重新开始计时。
        m_refreshCancelHandler = std::move(cancelHandler);
        m_refreshActive = true;
        m_refreshCanceling = false;
        m_refreshStage = 0;
        if (m_mode == Mode::Refresh)
        {
            m_mode = Mode::None; // 强制 sync 走“重新开始”分支，重置用时与取消按钮。
        }
        sync();
    }

    void ToolbarProgressPresenter::setRefreshStage(const int stageIndex)
    {
        // 只接受进行中刷新的阶段；序号钳到合法范围。
        if (!m_refreshActive)
        {
            return;
        }
        m_refreshStage = std::clamp(stageIndex, 0, kRefreshStageCount - 1);
        sync();
    }

    void ToolbarProgressPresenter::markRefreshCanceling()
    {
        // 取消只能请求一次；随后阶段文字提示正在等待当前步骤结束。
        if (!m_refreshActive || m_refreshCanceling)
        {
            return;
        }
        m_refreshCanceling = true;
        sync();
    }

    void ToolbarProgressPresenter::endRefresh()
    {
        // 刷新结束后释放取消动作，避免持有页面回调。
        m_refreshActive = false;
        m_refreshCanceling = false;
        m_refreshCancelHandler = {};
        sync();
    }

    void ToolbarProgressPresenter::beginMutation(const QString& operationName)
    {
        // 写入优先显示；记录操作名用于阶段文字。
        m_mutationName = operationName;
        ++m_mutationCount;
        sync();
    }

    void ToolbarProgressPresenter::endMutation()
    {
        // 计数不低于 0；写入全部结束后由 sync 决定切回刷新或隐藏。
        m_mutationCount = std::max(0, m_mutationCount - 1);
        sync();
    }

    // beginPolicyTask：
    // - 作用：登记一次策略编辑的后台读写，并按优先级刷新进度行；
    // - 传入 stageSource：阶段文字中文源文；cancelHandler：可选取消动作；
    // - 传出：无。重复调用时强制重新开始，用时与取消按钮随之重置。
    void ToolbarProgressPresenter::beginPolicyTask(const QString& stageSource, std::function<void()> cancelHandler)
    {
        m_taskStage = stageSource;
        m_taskCancelHandler = std::move(cancelHandler);
        m_taskActive = true;
        if (m_mode == Mode::Task)
        {
            m_mode = Mode::None; // 强制 sync 走“重新开始”分支，重置用时与取消按钮。
        }
        sync();
    }

    // endPolicyTask：
    // - 作用：结束策略编辑的后台读写；若写入或刷新仍在进行，进度行切到对应内容，否则隐藏；
    // - 传入/传出：无，可重复调用。
    void ToolbarProgressPresenter::endPolicyTask()
    {
        m_taskActive = false;
        m_taskCancelHandler = {};
        sync();
    }

    // setRefreshCancelToolTip：
    // - 作用：保存刷新取消按钮的说明；当前正显示刷新阶段时立即套用；
    // - 传入 toolTip：已翻译的说明文字；传出：无。
    void ToolbarProgressPresenter::setRefreshCancelToolTip(const QString& toolTip)
    {
        m_refreshCancelToolTip = toolTip;
        if (!m_strip.isNull() && m_mode == Mode::Refresh)
        {
            m_strip->setCancelToolTip(m_refreshCancelToolTip);
        }
    }

    QString ToolbarProgressPresenter::refreshStageText() const
    {
        if (m_refreshCanceling)
        {
            return QStringLiteral("正在取消，等待当前步骤结束");
        }
        return refreshStageSource(m_refreshStage);
    }

    void ToolbarProgressPresenter::sync()
    {
        if (m_strip.isNull())
        {
            return;
        }

        // 1) 决定目标模式：写入优先，其次策略编辑读写，再次刷新，都没有则隐藏。
        Mode desired = Mode::None;
        if (m_mutationCount > 0)
        {
            desired = Mode::Mutation;
        }
        else if (m_taskActive)
        {
            desired = Mode::Task;
        }
        else if (m_refreshActive)
        {
            desired = Mode::Refresh;
        }
        if (desired == Mode::None)
        {
            m_strip->finish();
            m_mode = Mode::None;
            return;
        }

        // 2) 写入：总量未知（忙碌滑块），没有取消按钮；文字在 UI 线程预先翻译。
        if (desired == Mode::Mutation)
        {
            const QString mutationText = ks::i18n::displayText(QStringLiteral("正在应用：%1"))
                .arg(ks::i18n::displayText(m_mutationName));
            if (m_mode != Mode::Mutation)
            {
                m_strip->setCancelHandler({});
                m_strip->start(mutationText, 0);
                m_mode = Mode::Mutation;
            }
            else
            {
                m_strip->setStage(mutationText);
            }
            return;
        }

        // 3) 策略编辑读写：总量未知（忙碌滑块）；有取消动作时显示取消按钮并使用默认说明。
        if (desired == Mode::Task)
        {
            if (m_mode != Mode::Task)
            {
                m_strip->setCancelHandler(m_taskCancelHandler);
                m_strip->setCancelToolTip(QString());
                m_strip->start(m_taskStage, 0);
                m_mode = Mode::Task;
            }
            else
            {
                m_strip->setStage(m_taskStage);
            }
            return;
        }

        // 4) 刷新：按“已完成阶段 / 总阶段”显示比例，阶段文字追加序号；取消中不再给取消按钮。
        ks::ui::AsyncProgress progress;
        progress.done = 0;
        progress.total = 0;
        progress.stageSource = refreshStageText();
        progress.stageIndex = m_refreshStage;
        progress.stageCount = kRefreshStageCount;
        if (m_mode != Mode::Refresh)
        {
            m_strip->setCancelHandler(m_refreshCanceling ? std::function<void()>() : m_refreshCancelHandler);
            // 刷新使用自己的取消说明；策略读写阶段改过的默认说明在这里换回。
            m_strip->setCancelToolTip(m_refreshCancelToolTip);
            m_strip->start(progress.stageSource, 0);
            m_mode = Mode::Refresh;
        }
        else if (m_refreshCanceling)
        {
            m_strip->setCancelHandler({});
        }
        m_strip->setProgress(progress);
    }
}
