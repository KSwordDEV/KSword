#pragma once

// ============================================================
// ResultFilterBar.h
// 作用：列表页统一的“带计数筛选标签”（全部 / 需关注 / 无签名 / 隐藏 …）。
// 外观：复用共享分段控件 InstallSegmentedButtons，与 A/B 列预设同一套圆角底面与选中动画；
//      计数直接写在标签文字里（如“可疑 3”），计数为 0 的非“全部”标签仍可点。
// 约定：计数按当前范围的全部对象统计，不受文字搜索影响；被筛掉多少由页底摘要行说明。
// 语言：调用方照常传入已翻译的标题与提示；setFilters 时找回中文源串，
//      收到 QEvent::LanguageChange 后由本控件自行重新翻译，原有按钮与分段宿主原位更新。
//      同一中文在别处另有译法时（如名词“隐藏”英文为 Hidden、按钮动词“隐藏”为 Hide），
//      调用方另给标题源串与语境词条键，本控件切换语言时按该词条重新翻译。
// ============================================================

#include <QHash>
#include <QString>
#include <QVector>
#include <QWidget>

class QButtonGroup;
class QEvent;
class QHBoxLayout;
class QPushButton;

namespace ks::ui
{
    // ResultFilterDefinition：一个筛选标签。
    // 后两个字段可省略：只写前三项的聚合初始化照常可用，标题源串由 title 反查。
    struct ResultFilterDefinition
    {
        QString id;      // id：稳定筛选 id（如 "all"、"attention"），也用于首页跳转带筛选。
        QString title;   // title：已翻译的标签文字，不含计数。
        QString toolTip; // toolTip：已翻译的悬停说明，可为空。
        // titleSource：可选，标题的中文源串；给出时不再由 title 反查源串。
        QString titleSource;
        // titleContextKey：可选，标题的语境词条键（context_translations）；
        // 与 titleSource 一起给出时，切换语言按该词条翻译；为空时按源串词条翻译。
        QString titleContextKey;
    };

    class ResultFilterBar final : public QWidget
    {
        Q_OBJECT

    public:
        explicit ResultFilterBar(QWidget* parent = nullptr);

        // setFilters 作用：设置全部标签（第一个默认选中）；重复调用会保留仍然存在的当前选择。
        void setFilters(const QVector<ResultFilterDefinition>& filters);

        // setCounts 作用：按 id 设置计数并刷新标签文字；没有给出的 id 不显示计数。
        void setCounts(const QHash<QString, int>& counts);

        // currentFilter 作用：返回当前选中的筛选 id。
        QString currentFilter() const;

        // setCurrentFilter 作用：切换到指定 id；id 不存在时返回 false 且不改变选择。
        bool setCurrentFilter(const QString& id);

    signals:
        // currentFilterChanged 作用：用户点击或代码切换导致当前筛选变化时发出。
        void currentFilterChanged(const QString& id);

    protected:
        // changeEvent 作用：收到 QEvent::LanguageChange 时按中文源串重新翻译标题与提示。
        // 入参 event：Qt 传入的状态变化事件；其它事件只交给基类处理。
        void changeEvent(QEvent* event) override;

    private:
        // FilterTextSource：一个标签的中文源串，切换语言时据此重新翻译。
        struct FilterTextSource
        {
            QString title;           // title：标题源串；找不到源串时保存调用方传入的原文。
            QString titleContextKey; // titleContextKey：标题的语境词条键；为空时按源串词条翻译。
            QString toolTip;         // toolTip：提示源串；可为空。
        };

        // refreshTexts 作用：按标题与计数重写每个按钮的文字；文字变化时让分段宿主重新量宽。
        void refreshTexts();

        // applyToolTips 作用：把 m_filters 中的提示写到对应按钮上，内容不变时不重写。
        void applyToolTips();

        // retranslateFilters 作用：用当前语言重新翻译全部标题与提示，原位更新已有按钮。
        void retranslateFilters();

        QHBoxLayout* m_layout = nullptr;        // m_layout：按钮所在布局（分段控件要求按钮直接位于其中）。
        QButtonGroup* m_group = nullptr;        // m_group：互斥按钮组。
        QVector<ResultFilterDefinition> m_filters; // m_filters：标签定义，顺序即显示顺序；标题与提示为当前语言。
        QVector<FilterTextSource> m_textSources; // m_textSources：与 m_filters 一一对应的中文源串。
        QVector<QPushButton*> m_buttons;        // m_buttons：与 m_filters 一一对应的按钮。
        QHash<QString, int> m_counts;           // m_counts：每个 id 的计数。
        QString m_currentId;                    // m_currentId：当前选中的 id。
    };
}
