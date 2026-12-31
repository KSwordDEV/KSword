#include "BehaviorRulesPage.h"
#include "../Framework.h"
#include "ApiBehaviorRulesManager.h"
#include "BehaviorRuleHitsPage.h"
#include "BehaviorRuleTrialPage.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/PageControlStyle.h"

#include <QEvent>
#include <QPointer>
#include <QTabWidget>

#include <utility>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // “行为规则”子页的页签：管理行为规则 / 规则命中 / 规则试验。
    // 语言切换只改页签文字，不重建页面、草稿或结果。
    class BehaviorRuleTabs final : public QTabWidget
    {
    public:
        // 输入父控件；三个页面由工厂创建后加入。
        explicit BehaviorRuleTabs(QWidget* parent) : QTabWidget(parent)
        {
            setObjectName(QStringLiteral("ks_behavior_rules_tabs"));
        }

        // 刷新页签文字。
        void retranslate()
        {
            setTabText(indexOf(manager), sourceText(QStringLiteral("管理行为规则")));
            setTabText(indexOf(hits), sourceText(QStringLiteral("规则命中")));
            setTabText(indexOf(trial), sourceText(QStringLiteral("规则试验")));
            setTabToolTip(indexOf(manager), sourceText(QStringLiteral("查看和修改监控时运行的规则")));
            setTabToolTip(indexOf(hits), sourceText(QStringLiteral("用当前规则分析项目里的采样")));
            setTabToolTip(indexOf(trial), sourceText(QStringLiteral("写一条规则并用示例事件试运行，不影响正式规则")));
        }

        QWidget* manager = nullptr; // 规则管理页。
        QWidget* hits = nullptr; // 规则命中页。
        QWidget* trial = nullptr; // 规则试验页。

    protected:
        // 语言变化只刷新页签文字。
        void changeEvent(QEvent* event) override
        {
            QTabWidget::changeEvent(event);
            if (event->type() == QEvent::LanguageChange && manager)
            {
                retranslate();
            }
        }
    };
}

// 创建三页并接好页间跳转：命中页“在规则管理中查看”切到管理页并选中规则；项目页回放进入命中页。
QWidget* CreateBehaviorRulesPage(QWidget* parent, ReplaySamplePresets& replay, std::function<void(bool)> busyChanged)
{
    auto* tabs = new BehaviorRuleTabs(parent); // 子页页签。
    ks::ui::StylePageTabs(tabs);
    const QPointer<BehaviorRuleTabs> guard(tabs); // 回调里的页面存活保护。
    tabs->manager = CreateApiBehaviorRulesManager(tabs);
    tabs->hits = CreateBehaviorRuleHitsPage(tabs, std::move(busyChanged), [guard](const QString& ruleId)
    {
        if (!guard)
        {
            return;
        }
        guard->setCurrentWidget(guard->manager);
        if (!ruleId.isEmpty())
        {
            SelectApiBehaviorRule(guard->manager, ruleId);
        }
    });
    tabs->trial = CreateBehaviorRuleTrialPage(tabs);
    tabs->addTab(tabs->manager, QString());
    tabs->addTab(tabs->hits, QString());
    tabs->addTab(tabs->trial, QString());
    tabs->retranslate();
    // 项目页“用规则回放采样”：交给命中页分析，受理后切到命中页。
    replay = [guard](const SampleRequest& sample)
    {
        if (!guard || !ReplaySampleOnHitsPage(guard->hits, sample))
        {
            return false;
        }
        guard->setCurrentWidget(guard->hits);
        return true;
    };
    return tabs;
}

// 设置工作台入口，交给命中页使用。
void SetBehaviorRulesPageLinks(QWidget* rulesPage, BehaviorRulesPageLinks links)
{
    if (auto* tabs = dynamic_cast<BehaviorRuleTabs*>(rulesPage))
    {
        SetBehaviorRuleHitsLinks(tabs->hits, std::move(links));
    }
}

// 切到管理页并选中规则。
bool ShowBehaviorRuleInManager(QWidget* rulesPage, const QString& ruleId)
{
    auto* tabs = dynamic_cast<BehaviorRuleTabs*>(rulesPage); // 只接受本工厂创建的控件。
    if (!tabs)
    {
        return false;
    }
    tabs->setCurrentWidget(tabs->manager);
    // 空 ID 只表示“打开规则管理”（例如规则没有运行时的恢复入口）。
    return ruleId.isEmpty() || SelectApiBehaviorRule(tabs->manager, ruleId);
}
}
