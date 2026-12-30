#include "TaskbarIntroDialog.h"

#include "AutostartPanel.h"
#include "LayoutModeTile.h"
#include "TaskbarIllustrationView.h"

#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/FlowLayout.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/UI_All.h"

#include <QAbstractButton>
#include <QButtonGroup>
#include <QEvent>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QShowEvent>
#include <QTabWidget>
#include <QTimer>
#include <QVBoxLayout>

namespace ks::taskbar_companion
{
    namespace
    {
        // 介绍页大图的最大绘制宽度，以及形态磁贴、功能小图的固定宽度（逻辑像素）。
        constexpr int kHeroMaximumWidth = 1200;
        constexpr int kModeTileWidth = 280;
        constexpr int kFeatureTileWidth = 280;
        // 启动后两次重新读取运行状态的延迟：首次覆盖普通启动，第二次覆盖切换形态时的重启。
        constexpr int kFirstStateRefreshDelayMs = 1500;
        constexpr int kSecondStateRefreshDelayMs = 4000;

        // modeDisplayName：形态的界面名称（形态磁贴与底栏共用）。
        QString modeDisplayName(const LayoutMode mode)
        {
            switch (mode)
            {
            case LayoutMode::AutoHide:
                return ks::i18n::sourceText(QStringLiteral("自动隐藏条"));
            case LayoutMode::Floating:
                return ks::i18n::sourceText(QStringLiteral("浮窗"));
            case LayoutMode::Docked:
            default:
                return ks::i18n::sourceText(QStringLiteral("常驻条"));
            }
        }

        // modeCaption：形态的一句话说明。
        QString modeCaption(const LayoutMode mode)
        {
            switch (mode)
            {
            case LayoutMode::AutoHide:
                return ks::i18n::sourceText(QStringLiteral("平时不占位置。鼠标移到屏幕最上沿停一下就会出现，移开后自动收起。"));
            case LayoutMode::Floating:
                return ks::i18n::sourceText(QStringLiteral("一个小条，按住空白处可以拖到任意位置，下次启动还在原处。"));
            case LayoutMode::Docked:
            default:
                return ks::i18n::sourceText(QStringLiteral("占住屏幕顶端一条，最大化的窗口会让出这块位置。"));
            }
        }

        // modePreviewPath：形态对应的 qrc 示意图。
        QString modePreviewPath(const LayoutMode mode)
        {
            switch (mode)
            {
            case LayoutMode::AutoHide:
                return QStringLiteral(":/TaskbarIntro/mode_autohide.svg");
            case LayoutMode::Floating:
                return QStringLiteral(":/TaskbarIntro/mode_floating.svg");
            case LayoutMode::Docked:
            default:
                return QStringLiteral(":/TaskbarIntro/mode_docked.svg");
            }
        }

        // createFeatureTile：一张功能小图加一行说明，固定宽度，窄窗时由流式布局换行。
        QWidget* createFeatureTile(const QString& resourcePath, const QString& caption, QWidget* parent)
        {
            QWidget* tile = new QWidget(parent);
            tile->setFixedWidth(kFeatureTileWidth);
            QVBoxLayout* tileLayout = new QVBoxLayout(tile);
            tileLayout->setContentsMargins(0, 0, 0, 0);
            tileLayout->setSpacing(6);
            TaskbarIllustrationView* illustration = new TaskbarIllustrationView(resourcePath, kFeatureTileWidth, tile);
            illustration->setAccessibleName(caption);
            tileLayout->addWidget(illustration);
            QLabel* captionLabel = new QLabel(caption, tile);
            captionLabel->setWordWrap(true);
            tileLayout->addWidget(captionLabel);
            return tile;
        }
    }

    TaskbarIntroDialog::TaskbarIntroDialog(QWidget* parent)
        : QDialog(parent)
    {
        // 二级工具窗：共享平面主题、页签导航、各页独立滚动、底栏固定。
        ks::ui::StyleSecondaryWindow(this);
        setObjectName(QStringLiteral("ks_taskbar_intro_dialog"));
        setWindowTitle(ks::i18n::sourceText(QStringLiteral("桌面状态条（Taskbar）")));
        setModal(false);
        ks::ui::applyResponsiveWindowGeometry(this, parent, QSize(980, 760), QSize(560, 460));

        QVBoxLayout* rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(6, 6, 6, 0);
        rootLayout->setSpacing(0);

        // 两个页签：介绍与形态、开机自启。
        m_tabs = new QTabWidget(this);
        ks::ui::StyleSecondaryTabs(m_tabs);
        m_tabs->addTab(ks::ui::CreateSecondaryFormScroll(buildIntroductionPage(), m_tabs),
            ks::i18n::sourceText(QStringLiteral("介绍与启动")));
        QWidget* autostartContent = new QWidget();
        QVBoxLayout* autostartLayout = new QVBoxLayout(autostartContent);
        ks::ui::StyleSecondaryContentLayout(autostartLayout);
        m_autostartPanel = new AutostartPanel(autostartContent);
        autostartLayout->addWidget(m_autostartPanel);
        m_tabs->addTab(ks::ui::CreateSecondaryFormScroll(autostartContent, m_tabs),
            ks::i18n::sourceText(QStringLiteral("开机自启")));
        rootLayout->addWidget(m_tabs, 1);

        // 固定底栏不随页签滚动。
        rootLayout->addWidget(buildFooter());
    }

    QWidget* TaskbarIntroDialog::buildIntroductionPage()
    {
        // 内容自上而下：一句话 → 点图选一种形态 → 上面有什么（大图+编号说明）→ 还会做这些。
        QWidget* content = new QWidget();
        QVBoxLayout* contentLayout = new QVBoxLayout(content);
        ks::ui::StyleSecondaryContentLayout(contentLayout);

        QLabel* summaryLabel = new QLabel(ks::i18n::sourceText(QStringLiteral(
            "在桌面上随时看时间、声音、CPU 占用和网速，通知也显示在这里。由独立程序 Taskbar 提供。")), content);
        summaryLabel->setWordWrap(true);
        contentLayout->addWidget(summaryLabel);

        // 点图选一种形态：三张示意图并排，点图、名称或说明都能选中；窄窗时自动换行。
        QGroupBox* modeSection = new QGroupBox(ks::i18n::sourceText(QStringLiteral("点图选一种形态")), content);
        ks::ui::StyleSecondarySection(modeSection);
        QVBoxLayout* modeLayout = new QVBoxLayout(modeSection);
        QWidget* modeTileHost = new QWidget(modeSection);
        ks::ui::FlowLayout* modeTileLayout = new ks::ui::FlowLayout(modeTileHost, 0, 12, 12);
        m_modeGroup = new QButtonGroup(this);
        m_modeGroup->setExclusive(true);
        for (const LayoutMode mode : { LayoutMode::Docked, LayoutMode::AutoHide, LayoutMode::Floating })
        {
            // 按钮 id 即形态枚举值，方向键可在三个单选按钮之间移动。
            LayoutModeTile* modeTile = new LayoutModeTile(
                modePreviewPath(mode), modeDisplayName(mode), modeCaption(mode), kModeTileWidth, modeTileHost);
            m_modeGroup->addButton(modeTile->radioButton(), static_cast<int>(mode));
            modeTileLayout->addWidget(modeTile);
        }
        modeLayout->addWidget(modeTileHost);
        QLabel* modeHintLabel = new QLabel(ks::i18n::sourceText(QStringLiteral("启动后点状态条右侧的设置按钮，也能切换形态。")), modeSection);
        modeHintLabel->setWordWrap(true);
        ks::ui::ApplyStatusRole(modeHintLabel, ks::ui::StatusRole::Idle);
        modeLayout->addWidget(modeHintLabel);
        contentLayout->addWidget(modeSection);
        connect(m_modeGroup, &QButtonGroup::idClicked, this, [this](int modeId) {
            LayoutMode mode = LayoutMode::Docked;
            if (ks::taskbar_layout::ModeFromMessageValue(static_cast<unsigned long long>(modeId), &mode))
            {
                selectLayoutMode(mode);
            }
        });

        // 上面有什么：按源码绘制的横条示意图，下方编号与图中圆点对应。
        QGroupBox* lookSection = new QGroupBox(ks::i18n::sourceText(QStringLiteral("上面有什么")), content);
        ks::ui::StyleSecondarySection(lookSection);
        QVBoxLayout* lookLayout = new QVBoxLayout(lookSection);
        TaskbarIllustrationView* heroView = new TaskbarIllustrationView(
            QStringLiteral(":/TaskbarIntro/bar.svg"), kHeroMaximumWidth, lookSection);
        heroView->setAccessibleName(ks::i18n::sourceText(QStringLiteral("桌面状态条示意图")));
        lookLayout->addWidget(heroView);
        QWidget* legendHost = new QWidget(lookSection);
        ks::ui::FlowLayout* legendLayout = new ks::ui::FlowLayout(legendHost, 0, 18, 4);
        // legendTexts：与示意图中 1-7 号圆点一一对应的说明。
        const QStringList legendTexts{
            ks::i18n::sourceText(QStringLiteral("声音频谱和时钟")),
            ks::i18n::sourceText(QStringLiteral("每个 CPU 核心的占用")),
            ks::i18n::sourceText(QStringLiteral("上传和下载速度")),
            ks::i18n::sourceText(QStringLiteral("锁屏、打开命令提示符")),
            ks::i18n::sourceText(QStringLiteral("通知与形态设置")),
            ks::i18n::sourceText(QStringLiteral("KSword 页面总览")),
            ks::i18n::sourceText(QStringLiteral("退出状态条"))
        };
        for (qsizetype index = 0; index < legendTexts.size(); ++index)
        {
            // 圆圈数字 ①-⑦ 与图中编号一致，文字部分随语言切换。
            const QChar circledNumber(static_cast<char16_t>(0x2460 + index));
            QLabel* legendLabel = new QLabel(QStringLiteral("%1 %2").arg(circledNumber).arg(legendTexts.at(index)), legendHost);
            legendLayout->addWidget(legendLabel);
        }
        lookLayout->addWidget(legendHost);
        contentLayout->addWidget(lookSection);

        // 还会做这些：三张功能小图，窄窗时自动换行。
        QGroupBox* featureSection = new QGroupBox(ks::i18n::sourceText(QStringLiteral("还会做这些")), content);
        ks::ui::StyleSecondarySection(featureSection);
        QVBoxLayout* featureLayout = new QVBoxLayout(featureSection);
        QWidget* tileHost = new QWidget(featureSection);
        ks::ui::FlowLayout* tileLayout = new ks::ui::FlowLayout(tileHost, 0, 12, 12);
        tileLayout->addWidget(createFeatureTile(QStringLiteral(":/TaskbarIntro/feature_notification.svg"),
            ks::i18n::sourceText(QStringLiteral("剪贴板和设备接入的通知显示在中间")), tileHost));
        tileLayout->addWidget(createFeatureTile(QStringLiteral(":/TaskbarIntro/feature_alert.svg"),
            ks::i18n::sourceText(QStringLiteral("地震预警时整条变红并闪烁")), tileHost));
        tileLayout->addWidget(createFeatureTile(QStringLiteral(":/TaskbarIntro/feature_overview.svg"),
            ks::i18n::sourceText(QStringLiteral("打开 KSword 页面总览，搜索后直达")), tileHost));
        featureLayout->addWidget(tileHost);
        contentLayout->addWidget(featureSection);
        contentLayout->addStretch(1);

        // 初始按常驻条显示，首次显示时再改为 Taskbar 保存的形态。
        selectLayoutMode(m_selectedMode);
        return content;
    }

    QWidget* TaskbarIntroDialog::buildFooter()
    {
        // 底栏：左侧运行状态，右侧主动作与关闭。
        QWidget* footer = new QWidget(this);
        QHBoxLayout* footerLayout = new QHBoxLayout(footer);
        m_stateLabel = new QLabel(footer);
        m_stateLabel->setWordWrap(true);
        footerLayout->addWidget(m_stateLabel, 1);
        m_launchButton = new QPushButton(ks::i18n::sourceText(QStringLiteral("启动状态条")), footer);
        m_launchButton->setIcon(QIcon(QStringLiteral(":/Icon/process_start.svg")));
        ks::ui::ApplyFlatButtonTheme(m_launchButton, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        footerLayout->addWidget(m_launchButton);
        QPushButton* closeButton = new QPushButton(ks::i18n::sourceText(QStringLiteral("关闭")), footer);
        closeButton->setToolTip(ks::i18n::sourceText(QStringLiteral("关闭此窗口")));
        footerLayout->addWidget(closeButton);
        ks::ui::StyleSecondaryFooter(footer);
        connect(m_launchButton, &QPushButton::clicked, this, &TaskbarIntroDialog::launchSelectedLayout);
        connect(closeButton, &QPushButton::clicked, this, &QDialog::close);
        return footer;
    }

    void TaskbarIntroDialog::showPage(const Page page)
    {
        // 切到页签后显示并置前；窗口已打开时同样置前。
        if (m_tabs != nullptr)
        {
            m_tabs->setCurrentIndex(static_cast<int>(page));
        }
        show();
        raise();
        activateWindow();
    }

    void TaskbarIntroDialog::showEvent(QShowEvent* event)
    {
        QDialog::showEvent(event);
        refreshTaskbarState();
    }

    void TaskbarIntroDialog::changeEvent(QEvent* event)
    {
        // 切回本窗口时重新读取：读取只是打开互斥体和一个小配置文件，不会阻塞界面。
        QDialog::changeEvent(event);
        if (event != nullptr && event->type() == QEvent::ActivationChange && isActiveWindow() && isVisible())
        {
            refreshTaskbarState();
        }
    }

    void TaskbarIntroDialog::selectLayoutMode(const LayoutMode mode)
    {
        // 选中对应的形态磁贴（互斥组会取消另外两个），然后刷新底栏按钮文字。
        m_selectedMode = mode;
        if (m_modeGroup != nullptr)
        {
            if (QAbstractButton* const modeButton = m_modeGroup->button(static_cast<int>(mode)))
            {
                modeButton->setChecked(true);
            }
        }
        if (m_stateLabel != nullptr)
        {
            refreshTaskbarState();
        }
    }

    void TaskbarIntroDialog::refreshTaskbarState()
    {
        // 读取运行状态：OpenMutex 与一个小 ini，都是瞬时操作，可以在界面线程执行。
        if (m_stateLabel == nullptr || m_launchButton == nullptr)
        {
            return;
        }
        const bool executableExists = taskbarExecutableExists();
        const bool running = executableExists && isTaskbarRunning();
        // activeMode：运行中时取 Taskbar 窗口公布的实际形态，否则取保存的形态。
        // 配置文件写不进去时两者可能不同，状态与按钮都按实际形态判断。
        const LayoutMode activeMode = activeLayoutMode();
        if (!m_modeInitialized)
        {
            // 首次显示时选中当前生效的形态；selectLayoutMode 会回到本函数完成刷新。
            m_modeInitialized = true;
            selectLayoutMode(activeMode);
            return;
        }

        QString stateText;
        ks::ui::StatusRole stateRole = ks::ui::StatusRole::Idle;
        QString buttonText = ks::i18n::sourceText(QStringLiteral("启动状态条"));
        QString buttonTip = ks::i18n::sourceText(QStringLiteral("按所选形态启动状态条"));
        bool buttonEnabled = true;
        if (!executableExists)
        {
            stateText = ks::i18n::sourceText(QStringLiteral("未找到 Taskbar 程序，请确认它和 KSword 在同一目录。"));
            stateRole = ks::ui::StatusRole::Error;
            buttonEnabled = false;
        }
        else if (!running)
        {
            stateText = ks::i18n::sourceText(QStringLiteral("状态条未运行。"));
        }
        else if (activeMode == m_selectedMode)
        {
            stateText = ks::i18n::sourceText(QStringLiteral("状态条正在运行（%1）。")).arg(modeDisplayName(activeMode));
            stateRole = ks::ui::StatusRole::Success;
            buttonEnabled = false;
        }
        else if (m_switchFailed && m_switchFailedMode == m_selectedMode)
        {
            // 上次请求的就是这个形态但没有生效：继续说明原因，按钮仍允许重试。
            stateText = ks::i18n::sourceText(QStringLiteral(
                "形态没有切换：Taskbar 无法写入所在目录里的 Taskbar.ini。请确认该目录可写，或以管理员身份运行 Taskbar。"));
            stateRole = ks::ui::StatusRole::Warning;
            buttonText = ks::i18n::sourceText(QStringLiteral("切换形态"));
            buttonTip = ks::i18n::sourceText(QStringLiteral("按所选形态重启正在运行的状态条"));
        }
        else
        {
            stateText = ks::i18n::sourceText(QStringLiteral("状态条正在运行（%1），点“切换形态”会按所选形态重启它。"))
                .arg(modeDisplayName(activeMode));
            stateRole = ks::ui::StatusRole::Info;
            buttonText = ks::i18n::sourceText(QStringLiteral("切换形态"));
            buttonTip = ks::i18n::sourceText(QStringLiteral("按所选形态重启正在运行的状态条"));
        }
        // 形态已经一致或 Taskbar 已退出时，之前的失败提示不再适用。
        if (!running || activeMode == m_selectedMode)
        {
            m_switchFailed = false;
        }
        m_stateLabel->setText(stateText);
        ks::ui::ApplyStatusRole(m_stateLabel, stateRole);
        m_launchButton->setText(buttonText);
        m_launchButton->setToolTip(buttonTip);
        m_launchButton->setEnabled(buttonEnabled);
    }

    void TaskbarIntroDialog::launchSelectedLayout()
    {
        // 启动或转交形态都交给 Taskbar 自己处理；这里只负责拉起进程并稍后刷新状态。
        // switchingMode：本次是不是让运行中的 Taskbar 换形态；requestedMode：请求的形态，供稍后核对。
        const LayoutMode requestedMode = m_selectedMode;
        const bool switchingMode = isTaskbarRunning() && activeLayoutMode() != requestedMode;
        kLogEvent launchEvent;
        const LaunchResult launchResult = launchTaskbar(m_selectedMode);
        info << launchEvent
            << ks::i18n::sourceText(QStringLiteral("[Taskbar 介绍] 启动 Taskbar：形态 %1，结果 %2"))
                .arg(QString::fromLatin1(ks::taskbar_layout::ModeName(m_selectedMode)))
                .arg(static_cast<int>(launchResult)).toStdString()
            << eol;
        if (launchResult != LaunchResult::Started)
        {
            m_stateLabel->setText(launchResult == LaunchResult::NormalLaunchUnavailable
                ? ks::i18n::sourceText(QStringLiteral("KSword 正以管理员运行，无法以普通权限启动 Taskbar。请在资源管理器中打开 Taskbar.exe。"))
                : ks::i18n::sourceText(QStringLiteral("无法启动 Taskbar，请确认它位于主程序同目录。")));
            ks::ui::ApplyStatusRole(m_stateLabel, ks::ui::StatusRole::Error);
            return;
        }
        m_stateLabel->setText(ks::i18n::sourceText(QStringLiteral("正在启动状态条…")));
        ks::ui::ApplyStatusRole(m_stateLabel, ks::ui::StatusRole::Info);
        m_launchButton->setEnabled(false);
        const QPointer<TaskbarIntroDialog> guard(this);
        QTimer::singleShot(kFirstStateRefreshDelayMs, this, [guard]() {
            if (guard)
            {
                guard->refreshTaskbarState();
            }
        });
        QTimer::singleShot(kSecondStateRefreshDelayMs, this, [guard, switchingMode, requestedMode]() {
            if (!guard)
            {
                return;
            }
            // Taskbar 只有把新形态写进 Taskbar.ini 后才会重启；几秒后配置仍是旧形态，说明写入失败。
            // 记下失败的形态，之后每次刷新（包括窗口重新激活）都继续显示原因。
            if (switchingMode && isTaskbarRunning() && activeLayoutMode() != requestedMode)
            {
                guard->m_switchFailed = true;
                guard->m_switchFailedMode = requestedMode;
            }
            guard->refreshTaskbarState();
        });
    }

    void showTaskbarIntro(QWidget* parent, const TaskbarIntroDialog::Page page)
    {
        // 全程序只保留一个介绍窗；关闭后对象保留，再次打开时复用并切到指定页签。
        static QPointer<TaskbarIntroDialog> dialog;
        if (dialog == nullptr)
        {
            dialog = new TaskbarIntroDialog(parent);
        }
        dialog->showPage(page);
    }
}
