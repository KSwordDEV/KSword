// ============================================================
// MouselessNavigationTutorial.cpp
// 作用：无鼠标模式教程面板，即 ks::ui::MouselessNavigation 中与教程相关的成员函数。
// - 从 MouselessNavigation.cpp 拆出，两个文件都保持在 1000 行以内；同一个类的成员函数，不用 .inc；
// - 面板是根容器里的普通子控件，插在标题栏和工作区之间：不新开窗口、不进模态循环、不做假练习界面；
// - 打开来源分两种：手动（F1、欢迎页按钮、首次进入模式时的提示）关闭后保持模式打开；
//   首次自动（主窗口首次使用链式引导的第一段）打开前模式是关的，关闭后一律退出模式，兑现打开时状态行的说明
//   （第 1 步练习进入/退出、“定位练习位置”回到模式都不改变这一点）；打开前模式就开着时不恢复，保留用户期间的选择；
// - 关闭方式：完成（第 7 步且完成标记保存成功）、稍后再学（跳过）、abortTutorial（中止），
//   每次关闭回调一次结束处理；析构时不回调；
// - 教程开着时退出模式不再关闭教程：第 1 步就在教进入/退出手势，面板保留并在状态行提示怎么回来；
//   模式关着时“定位练习位置”先回到模式，关闭面板归还焦点后立即还原临时放开的焦点策略。
// ============================================================

#include "MouselessNavigation.h"
#include "./FlatButtonTheme.h"
#include "./FlowLayout.h"
#include "./PrimaryPageStyle.h"
#include "./ThemeBinding.h"
#include "./ToolbarMetrics.h"
#include "../Internationalization/LanguageManager.h"
#include "../theme.h"
#include "../include/ads/DockAreaTabBar.h"

#include <QAbstractItemView>
#include <QApplication>
#include <QComboBox>
#include <QFont>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QSettings>
#include <QSizePolicy>
#include <QStringList>
#include <QTimer>
#include <QVBoxLayout>
#include <algorithm>
#include <initializer_list>
#include <utility>

namespace
{
    // regionProperty：标记“显式操作区域”的属性名，与 MouselessNavigation.cpp 中的同名常量取值一致。
    constexpr auto regionProperty = "ksword_keyboard_region";

    // kLastTutorialStep：教程最后一步的下标（共 7 步，下标 0 到 6）。
    constexpr int kLastTutorialStep = 6;

    // text：
    // - 作用：按当前语言取界面文字；
    // - 调用：text("中文原文")；
    // - 传入 source：UTF-8 编码的中文原文；
    // - 传出：当前语言下的文字。
    QString text(const char* source)
    {
        return ks::i18n::sourceText(QString::fromUtf8(source));
    }

    // tutorialModeExitHint：
    // - 作用：教程开着时退出了无鼠标模式，状态行提示怎么回来；
    // - 传出：当前语言下的提示文字。
    QString tutorialModeExitHint()
    {
        return text("已退出无鼠标模式。按住 Ctrl 连按两次 Alt 可回来继续练习，或点“稍后再学”收起教程。");
    }
}

void ks::ui::MouselessNavigation::offerFirstTutorial()
{
    // 只在无鼠标模式内、本次运行尚未提示过、主窗口可见时提示一次。
    if (!m_enabled || m_tutorialOffered || m_firstTutorialQueued || !m_mainWindow || !m_mainWindow->isVisible())
    {
        return;
    }
    // 已走完当前内容版本的用户不再提示。
    if (hasCompletedTutorial())
    {
        return;
    }

    // 排到下一轮事件循环再打开：让触发它的显示/激活事件先处理完。
    m_firstTutorialQueued = true;
    QTimer::singleShot(0, this, [this]()
        {
            m_firstTutorialQueued = false;
            if (!m_enabled || !m_mainWindow || !m_mainWindow->isVisible())
            {
                return;
            }
            showTutorial();
        });
}

bool ks::ui::MouselessNavigation::showTutorial(const MouselessTutorialOrigin origin, const bool followUpPending)
{
    // 宿主不完整、主窗口不可见或有模态框时不打开。
    if (!m_mainWindow || !m_tutorialHost || !m_tutorialLayout || !m_workspace
        || !m_mainWindow->isVisible() || QApplication::activeModalWidget() != nullptr)
    {
        return false;
    }
    // 调用方设置的限制（如聚光灯引导正在显示，遮罩会吞掉点击）：不打开，也不进入模式。
    if (m_tutorialStartBlocker && m_tutorialStartBlocker())
    {
        return false;
    }

    // modeBeforeOpen：进入模式之前的状态，首次自动打开的教程关闭时据此恢复。
    const bool modeBeforeOpen = m_enabled;
    m_tutorialOffered = true;
    setEnabled(true);
    hideKeyTips();
    // 面板已打开：只确保模式开着（保持原有行为），不重复创建。
    if (m_tutorial)
    {
        return false;
    }

    // 记下本次面板的来源与打开前的模式，关闭时据此决定是否退出模式。
    m_tutorialOrigin = origin;
    m_modeBeforeTutorial = modeBeforeOpen;
    m_tutorialReturnFocus = QApplication::focusWidget();
    m_tutorialStep = 0;

    // ---- 面板外壳：根布局里的普通子控件，外圈 6px 留白 ----
    // host：插进根布局的外壳控件；关闭时整体隐藏并延迟删除。
    auto* host = new QWidget(m_tutorialHost);
    m_tutorial = host;
    host->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Maximum);
    // envelope：外壳布局，只负责四边等宽留白。
    auto* envelope = new QVBoxLayout(host);
    envelope->setContentsMargins(6, 6, 6, 6);
    envelope->setSpacing(0);

    // ---- 面板本体：登记为键盘操作区域，F6 可直接跳到这里 ----
    // panel：共享工具带外观的面板本体。
    auto* panel = new QWidget(host);
    panel->setProperty(regionProperty, true);
    panel->setProperty("ksword_keyboard_region_name", QStringLiteral("键盘引导"));
    panel->setProperty("ksword_keyboard_region_order", 35);
    StylePrimaryToolbar(panel);
    // readable：正文字号不低于共享 14px/10pt 下限。
    QFont readable = panel->font();
    if (readable.pixelSize() > 0)
    {
        readable.setPixelSize(qMax(14, readable.pixelSize()));
    }
    else
    {
        readable.setPointSizeF(qMax(10.0, readable.pointSizeF()));
    }
    panel->setFont(readable);
    envelope->addWidget(panel);

    // ---- 文字区：标题、正文、操作提示与状态行（状态行默认隐藏） ----
    // content：面板内容布局，16px 左右留白、8px 行距。
    auto* content = new QVBoxLayout(panel);
    content->setContentsMargins(16, 10, 16, 10);
    content->setSpacing(8);
    auto* heading = new QLabel(panel);     // heading：步骤标题。
    auto* explanation = new QLabel(panel); // explanation：本步正文。
    auto* hint = new QLabel(panel);        // hint：翻页与定位的按键提示。
    auto* status = new QLabel(panel);      // status：状态行（保存失败、定位结果、模式提示）。
    m_tutorialStatus = status;
    for (QLabel* label : {heading, explanation, hint, status})
    {
        label->setWordWrap(true);
        label->setTextFormat(Qt::PlainText);
        label->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
    }
    StylePrimarySectionTitle(heading);
    content->addWidget(heading);
    content->addWidget(explanation);

    // ---- 动作行：上一步、下一步（主动作）、定位练习位置、稍后再学；窄窗自动换行 ----
    // actions：可换行的动作行布局。
    auto* actions = new FlowLayout(nullptr, 0, 8, 8);
    auto* previousButton = new QPushButton(panel); // previousButton：上一步。
    auto* nextButton = new QPushButton(panel);     // nextButton：下一步 / 完成教程。
    auto* locateButton = new QPushButton(panel);   // locateButton：把焦点移到本步的练习位置。
    auto* laterButton = new QPushButton(panel);    // laterButton：稍后再学（按跳过记录）。
    actions->addWidget(previousButton);
    actions->addWidget(nextButton);
    actions->addWidget(locateButton);
    actions->addWidget(laterButton);
    NormalizeToolbarLayout(actions);
    ApplyFlatButtonTheme(nextButton, FlatButtonTone::Accent, FlatButtonAppearance::Solid);
    content->addLayout(actions);
    content->addWidget(hint);
    content->addWidget(status);
    status->hide();

    // ---- 渲染函数：按当前步骤与语言刷新全部文字；面板销毁后变为空操作 ----
    // alive：面板外壳的弱引用，渲染前确认面板仍在。
    const QPointer<QWidget> alive(host);
    m_renderTutorial = [this, alive, panel, heading, explanation, hint,
        previousButton, nextButton, locateButton, laterButton]()
    {
        if (!alive)
        {
            return;
        }
        // lessons：7 步正文，下标与 m_tutorialStep 对应。
        const QStringList lessons{
            text("1. 在当前页面开始\n引导就在主窗口中，下方是真实页面。焦点框标出现在接收按键的控件；阅读本步后可直接练习。按住 Ctrl 连按两次 Alt，或同时按 Ctrl、左 Alt 和右 Alt，均可进入或退出无鼠标模式。"),
            text("2. Tab 逐个移动\nTab 访问下一个控件，Shift+Tab 返回上一个；走到分区末尾会自然进入下一区域，不会停在标签栏里循环。试着从输入框移动到按钮，再按 Shift+Tab 返回。导航只改变焦点，不会替你按下按钮。"),
            text("3. F6 快速跨区\nF6 跳到下一个分区，Shift+F6 反向跳转；到达的整个分区会短暂高亮，控件焦点框继续保留。返回分区时尽量保留上次焦点。Alt 显示直达编号，输入完整编号即可跳转（包含前导零）；Esc 关闭编号。输入框里也能直接跳出去。"),
            text("4. 切换主功能与页面\n先用 F6 或 Alt 编号到主功能导航、页面标签栏，再用左右方向键切换标签；竖排标签也支持上下方向键。选好页面后按 Tab 进入下一个控件。Ctrl+Tab / Ctrl+Shift+Tab 保留页面本来的页签切换行为。"),
            text("5. 输入与按钮\n普通输入框直接打字；Enter 使用当前控件的默认动作，Space 勾选复选框，Alt+下方向键展开下拉框。可定位顶部“选项”，按 Enter 打开菜单，再按 Esc 返回。顶部搜索用 Ctrl+Alt+S 切范围 / CMD，加 Shift 反向；Tab 不切换搜索类型。"),
            text("6. 选择、双击与右键菜单\n方向键只移动选择；Enter 执行当前项的默认动作，相当于该项的鼠标双击。例如进程列表中，Enter 展开 / 收起应用分组，选中真实进程则打开详情。Ctrl/Shift 多选保持不变，不需要另外按“双击键”。Shift+F10 或菜单键打开右键菜单，Esc 返回；练习时只打开和关闭菜单，不执行修改或删除。"),
            text("7. 返回与完成\n迷失焦点时按 Ctrl+Alt+Home 回到当前窗口起点；菜单或对话框内先用 Esc 返回。主窗口按 F1 可再次查看引导。无鼠标模式下 Tab 用于焦点导航；需要 Tab 缩进时可临时退出模式。系统原生选择器及外部程序沿用自身键盘规则。完成后可收起引导继续使用。")
        };
        // 标题、正文与按钮文字按当前步骤刷新。
        panel->setAccessibleName(text("键盘引导"));
        heading->setText(text("无鼠标模式 · 第 %1 / 7 步").arg(m_tutorialStep + 1));
        explanation->setText(lessons[m_tutorialStep]);
        previousButton->setText(text("上一步"));
        previousButton->setEnabled(m_tutorialStep > 0);
        nextButton->setText(m_tutorialStep == kLastTutorialStep ? text("完成教程") : text("下一步"));
        locateButton->setText(text("定位练习位置"));
        laterButton->setText(text("稍后再学"));
        hint->setText(text("F8 下一步 · Shift+F8 上一步 · 定位练习位置只移动焦点；当前页面和输入内容保留。"));
    };

    // ---- 按钮连接：翻页、定位；“稍后再学”按跳过关闭 ----
    connect(previousButton, &QPushButton::clicked, this, [this]()
        {
            advanceTutorial(-1);
        });
    connect(nextButton, &QPushButton::clicked, this, [this]()
        {
            advanceTutorial(1);
        });
    connect(locateButton, &QPushButton::clicked, this, &MouselessNavigation::locateTutorialTarget);
    connect(laterButton, &QPushButton::clicked, this, [this]()
        {
            closeTutorial(SpotlightOutcome::Skipped);
        });
    m_renderTutorial();

    // 首次自动打开且打开前模式是关的：状态行说明进入了模式、收起后会怎样（翻页时照常隐藏）。
    // 只有收起后确实还会接着放整体引导时才写“接着介绍主要入口”；整体引导已看过时只说明会退出模式。
    if (origin == MouselessTutorialOrigin::FirstRunAuto && !modeBeforeOpen)
    {
        status->setText(followUpPending
            ? text("首次启动先介绍无鼠标模式。收起教程后会退出该模式，并接着介绍主要入口。")
            : text("收起教程后会退出无鼠标模式。"));
        status->show();
    }

    // ---- 插到工作区之前并显示；保留用户真实的页面、光标、选区与焦点，不激活任何窗口 ----
    // beforeWorkspace：工作区在根布局中的位置，面板插在它前面。
    const int beforeWorkspace = m_tutorialLayout->indexOf(m_workspace);
    m_tutorialLayout->insertWidget(beforeWorkspace >= 0 ? beforeWorkspace : 1, host, 0);
    PrepareWidgetThemeBindingsForShow(host);
    host->show();
    return true;
}

bool ks::ui::MouselessNavigation::isTutorialOpen() const
{
    // 面板关闭时先清空 m_tutorial，再延迟删除控件，因此这里不会把正在销毁的面板算作打开。
    return !m_tutorial.isNull();
}

bool ks::ui::MouselessNavigation::hasCompletedTutorial() const
{
    // 完成标记与旧版本共用同一位置：HKCU\Software\KSword\KeyboardNavigation\tutorialVersion。
    QSettings preferences(QStringLiteral("KSword"), QStringLiteral("KeyboardNavigation"));
    return preferences.value(QStringLiteral("tutorialVersion"), 0).toInt() >= kTutorialContentVersion;
}

void ks::ui::MouselessNavigation::abortTutorial()
{
    // 中止不写完成标记；没打开时 closeTutorial 直接返回。
    closeTutorial(SpotlightOutcome::Aborted);
}

void ks::ui::MouselessNavigation::setTutorialStartBlocker(std::function<bool()> blocker)
{
    // 传空函数即取消限制。
    m_tutorialStartBlocker = std::move(blocker);
}

void ks::ui::MouselessNavigation::setTutorialFinishedHandler(
    std::function<void(SpotlightOutcome outcome, MouselessTutorialOrigin origin)> handler)
{
    // 传空函数即取消回调。
    m_tutorialFinishedHandler = std::move(handler);
}

void ks::ui::MouselessNavigation::advanceTutorial(const int direction)
{
    if (!m_tutorial)
    {
        return;
    }
    // 翻页：上一步随时可用；最后一步之前的“下一步”只翻页，并收起状态行。
    if (direction < 0 || m_tutorialStep < kLastTutorialStep)
    {
        m_tutorialStep = std::clamp(m_tutorialStep + direction, 0, kLastTutorialStep);
        if (m_tutorialStatus)
        {
            m_tutorialStatus->hide();
        }
        if (m_renderTutorial)
        {
            m_renderTutorial();
        }
        return;
    }

    // 最后一步点“完成教程”：先写完成标记，保存成功才按“完成”关闭。
    QSettings preferences(QStringLiteral("KSword"), QStringLiteral("KeyboardNavigation"));
    preferences.setValue(QStringLiteral("tutorialVersion"), kTutorialContentVersion);
    preferences.sync();
    if (preferences.status() != QSettings::NoError)
    {
        // 保存失败：面板保留，用户可以改点“稍后再学”收起。
        if (m_tutorialStatus)
        {
            m_tutorialStatus->setText(text("无法保存教程完成状态；下次可能再次显示。可选择“稍后再学”收起引导。"));
            m_tutorialStatus->show();
        }
        return;
    }
    closeTutorial(SpotlightOutcome::Completed);
}

void ks::ui::MouselessNavigation::closeTutorial(const SpotlightOutcome outcome)
{
    if (!m_tutorial)
    {
        return;
    }
    hideKeyTips();

    // ---- 先记下关闭前的状态：焦点是否在面板里、要恢复的模式与来源 ----
    // focus：关闭前的焦点控件。
    QWidget* focus = QApplication::focusWidget();
    // returnToPage：焦点在面板里时，关闭后要把焦点送回页面。
    const bool returnToPage = focus != nullptr && (focus == m_tutorial || m_tutorial->isAncestorOf(focus));
    // previous：打开教程前（或期间最后一次）页面上的焦点控件。
    const QPointer<QWidget> previous = m_tutorialReturnFocus;
    // origin：这次面板的打开来源，回调时原样带出。
    const MouselessTutorialOrigin origin = m_tutorialOrigin;
    // modeBefore：打开教程前的模式状态。
    const bool modeBefore = m_modeBeforeTutorial;
    // restoreMode：首次自动打开、且模式是教程打开的（打开前关着）时，关闭后退出模式，与打开时状态行的说明一致；
    // 第 1 步练习退出再进入、“定位练习位置”回到模式都只是练习，不算用户改了主意。
    // 打开前模式就开着时教程没有改过模式，不恢复：用户期间自己退出的选择保留。
    const bool restoreMode = origin == MouselessTutorialOrigin::FirstRunAuto && !modeBefore;

    // ---- 清掉面板引用后再隐藏、延迟删除，之后的模式切换不会再进入关闭流程 ----
    // host：要移除的面板外壳。
    QWidget* host = m_tutorial.data();
    m_tutorial.clear();
    m_tutorialStatus.clear();
    m_tutorialReturnFocus.clear();
    m_renderTutorial = {};
    m_tutorialOrigin = MouselessTutorialOrigin::Manual;
    host->hide();
    host->deleteLater();

    // ---- 归还焦点：回到原来的控件，失败时回到当前窗口起点 ----
    if (returnToPage)
    {
        if (!previous || !focusControl(previous))
        {
            recoverFocus();
        }
    }
    // 模式已关着（用户期间退出了模式）：归还焦点时临时放开的焦点策略在这里还原，
    // 之后不会再有“退出模式”替它还原，原本不接收焦点的按钮不能留在鼠标模式里抢焦点。
    if (!m_enabled)
    {
        restoreFocusPolicies();
    }

    // ---- 恢复模式：只影响本次运行的模式，不改启动偏好 ----
    if (restoreMode && m_enabled != modeBefore)
    {
        setEnabled(modeBefore);
    }

    // ---- 回调结束处理：先复制一份，回调内部替换处理函数也不影响本次调用 ----
    if (m_tutorialFinishedHandler)
    {
        // handler：本次要调用的结束处理函数副本。
        const auto handler = m_tutorialFinishedHandler;
        handler(outcome, origin);
    }
}

void ks::ui::MouselessNavigation::noteModeChangeDuringTutorial(const bool enabled)
{
    // 只更新状态行；关闭时是否退出模式只看打开来源与打开前的模式，与期间的练习无关。
    if (!m_tutorial || !m_tutorialStatus)
    {
        return;
    }

    // exitHint：“已退出无鼠标模式”的状态行提示。
    const QString exitHint = tutorialModeExitHint();
    if (!enabled)
    {
        // 退出模式：面板保留，状态行提示怎么回来继续练习。
        m_tutorialStatus->setText(exitHint);
        m_tutorialStatus->show();
        return;
    }
    // 回到模式：只收起“已退出”这条提示，其他状态（如保存失败）保留。
    if (m_tutorialStatus->text() == exitHint)
    {
        m_tutorialStatus->hide();
    }
}

void ks::ui::MouselessNavigation::locateTutorialTarget()
{
    if (!m_tutorial || !m_workspace || navigationWindow() != m_mainWindow)
    {
        return;
    }
    // 练习需要无鼠标模式（焦点框、F8 翻页都只在模式内生效）：模式已退出时先回到模式。
    // 这样定位时临时放开的焦点策略仍由模式负责，退出模式时统一还原，不会留在鼠标模式里。
    if (!m_enabled)
    {
        setEnabled(true);
        if (!m_tutorial)
        {
            return;
        }
    }

    // ---- 按当前步骤在真实页面里找练习位置（跳过面板自身） ----
    // items：主窗口当前可见分支的操作区域。
    const auto items = regions(m_mainWindow);
    // target：找到的练习控件。
    QPointer<QWidget> target;
    for (const auto& region : items)
    {
        if (!region.anchor || m_tutorial->isAncestorOf(region.anchor))
        {
            continue;
        }
        for (const auto& control : region.controls)
        {
            if (!control)
            {
                continue;
            }
            // 第 1、4、7 步：主功能导航；第 2 步：工作区里的输入框或下拉框；
            // 第 3 步：顶部搜索框；第 5 步：“选项”按钮；第 6 步：列表或树。
            if ((m_tutorialStep == 0 || m_tutorialStep == 3 || m_tutorialStep == 6)
                && qobject_cast<ads::CDockAreaTabBar*>(control) != nullptr)
            {
                target = control;
            }
            else if (m_tutorialStep == 1 && m_workspace->isAncestorOf(control)
                && (qobject_cast<QLineEdit*>(control) != nullptr || qobject_cast<QComboBox*>(control) != nullptr))
            {
                target = control;
            }
            else if (m_tutorialStep == 2 && control->property("ksword_mouseless_search_input").toBool())
            {
                target = control;
            }
            else if (m_tutorialStep == 4 && control->objectName() == QStringLiteral("ksOptionsMenuButton"))
            {
                target = control;
            }
            else if (m_tutorialStep == 5 && qobject_cast<QAbstractItemView*>(control) != nullptr)
            {
                target = control;
            }
            if (target)
            {
                break;
            }
        }
        if (target)
        {
            break;
        }
    }

    // ---- 找不到时退回打开教程前的焦点；移动成功后高亮所在区域并提示 ----
    if (!target && m_tutorialReturnFocus && m_tutorialReturnFocus->isVisible())
    {
        target = m_tutorialReturnFocus;
    }
    if (target && focusControl(target))
    {
        // region：目标所在区域的下标。
        const int region = currentRegion(items, target);
        if (region >= 0)
        {
            highlightRegion(items[region].anchor);
        }
        if (m_tutorialStatus)
        {
            m_tutorialStatus->setText(text("焦点已移到真实页面。按本步提示操作，完成后按 F8 继续。"));
            m_tutorialStatus->show();
        }
    }
}
