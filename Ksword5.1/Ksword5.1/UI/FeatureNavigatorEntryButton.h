#pragma once

// ============================================================
// FeatureNavigatorEntryButton.h
// 作用：功能目录侧栏里的一条目录项。
// - 底面、悬停、选中、禁用沿用详情导航按钮的共享主题（ApplyDetailNavigationButtonTheme）；
// - 第一行显示短名与彩色文字标签（高危/实验/需驱动），第二行起显示一句话用途说明；
// - 用途说明按可用宽度换行，高度随宽度计算（heightForWidth），窄栏也不截断。
// 约束：文字颜色在绘制时按共享状态配方求值，热换肤与深浅主题自动跟随；不画胶囊。
// ============================================================

#include <QToolButton>
#include <QVector>

namespace ks::ui
{
    class FeatureNavigatorEntryButton final : public QToolButton
    {
    public:
        // TagKind：文字标签的语义，决定标签颜色。
        enum class TagKind
        {
            HighRisk,     // HighRisk：高危，错误色。
            Experimental, // Experimental：实验，警告色。
            NeedsDriver   // NeedsDriver：需驱动，信息色。
        };

        // Tag：一枚文字标签。
        struct Tag
        {
            QString text;                       // text：标签文字（当前语言）。
            TagKind kind = TagKind::NeedsDriver; // kind：标签语义。
        };

        // 构造函数作用：创建目录项并接入共享详情导航主题。
        // 入参 parent：父控件。调用方式：由侧栏内容区在构建分组时创建。
        explicit FeatureNavigatorEntryButton(QWidget* parent);

        // setEntryText 作用：设置短名、标签与用途说明，并按新内容重新计算高度。
        // 入参 title：短名；tags：标签列表；summary：用途说明，可为空。
        void setEntryText(const QString& title, const QVector<Tag>& tags, const QString& summary);

        // title / summary 作用：返回当前短名与用途说明（供筛选与无障碍描述）。
        QString title() const;
        QString summary() const;

        // sizeHint / minimumSizeHint 作用：按常用侧栏宽度给出建议尺寸；宽度策略为 Ignored。
        QSize sizeHint() const override;
        QSize minimumSizeHint() const override;

        // hasHeightForWidth / heightForWidth 作用：说明文字换行后的真实高度。
        bool hasHeightForWidth() const override;
        int heightForWidth(int width) const override;

    protected:
        // paintEvent 作用：先由共享主题画底面，再自绘短名、标签与说明。
        void paintEvent(QPaintEvent* event) override;
        // changeEvent 作用：字体变化时作废高度缓存并重新布局。
        void changeEvent(QEvent* event) override;
        // nextCheckState 作用：点击不切换选中态；“当前页”高亮只由页面快照决定。
        void nextCheckState() override;

    private:
        // summaryTextHeight 作用：返回说明在给定文字宽度下换行后的高度。
        int summaryTextHeight(int textWidth) const;
        // invalidateHeightCache 作用：作废高度缓存并通知布局。
        void invalidateHeightCache();

        QString m_title;                 // m_title：短名（当前语言）。
        QVector<Tag> m_tags;             // m_tags：文字标签。
        QString m_summary;               // m_summary：用途说明（当前语言）。
        mutable int m_cachedWidth = -1;  // m_cachedWidth：高度缓存对应的宽度，-1 表示无缓存。
        mutable int m_cachedHeight = 0;  // m_cachedHeight：缓存的高度。
    };
}
