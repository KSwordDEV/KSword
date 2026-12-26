#pragma once

// ============================================================
// ResultFilterBar.h
// 作用：列表页统一的“带计数筛选标签”（全部 / 需关注 / 无签名 / 隐藏 …）。
// 外观：复用共享分段控件 InstallSegmentedButtons，与 A/B 列预设同一套圆角底面与选中动画；
//      计数直接写在标签文字里（如“可疑 3”），计数为 0 的非“全部”标签仍可点。
// 约定：计数按当前范围的全部对象统计，不受文字搜索影响；被筛掉多少由页底摘要行说明。
// ============================================================

#include <QHash>
#include <QString>
#include <QVector>
#include <QWidget>

class QButtonGroup;
class QHBoxLayout;
class QPushButton;

namespace ks::ui
{
    // ResultFilterDefinition：一个筛选标签。
    struct ResultFilterDefinition
    {
        QString id;      // id：稳定筛选 id（如 "all"、"attention"），也用于首页跳转带筛选。
        QString title;   // title：已翻译的标签文字，不含计数。
        QString toolTip; // toolTip：已翻译的悬停说明，可为空。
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

    private:
        // refreshTexts 作用：按标题与计数重写每个按钮的文字。
        void refreshTexts();

        QHBoxLayout* m_layout = nullptr;        // m_layout：按钮所在布局（分段控件要求按钮直接位于其中）。
        QButtonGroup* m_group = nullptr;        // m_group：互斥按钮组。
        QVector<ResultFilterDefinition> m_filters; // m_filters：标签定义，顺序即显示顺序。
        QVector<QPushButton*> m_buttons;        // m_buttons：与 m_filters 一一对应的按钮。
        QHash<QString, int> m_counts;           // m_counts：每个 id 的计数。
        QString m_currentId;                    // m_currentId：当前选中的 id。
    };
}
