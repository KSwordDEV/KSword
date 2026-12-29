// ============================================================
// ParameterWorkspace.Sections.cpp
// 作用：ParameterWorkspace.h 中“分区说明”一组共享能力的实现：
// 1) 参数区次级文字（说明行、字段说明、空态说明）的唯一颜色拥有者；
// 2) 在分区标题下插入一行说明；
// 3) 折叠分区收起时的摘要文字，以及按模式展开/收起。
// 折叠按钮的绘制仍在 ParameterWorkspace.cpp，本文件只通过属性与按钮交换数据。
// ============================================================

#include "./ParameterWorkspace.h"

#include "./GroupBoxStyle.h"
#include "./MainSurfaceStyle.h"
#include "./ThemeBinding.h"
#include "../theme.h"

#include <QBoxLayout>
#include <QFont>
#include <QFormLayout>
#include <QGridLayout>
#include <QGroupBox>
#include <QLabel>
#include <QList>
#include <QPointer>
#include <QToolButton>
#include <QVariant>

namespace
{
    // kTextProperty：次级文字身份，QSS 选择器只匹配带此属性的标签。
    constexpr const char* kTextProperty = "ksword_parameter_text";
    // kToneProperty：次级文字语气（ParameterTextTone 的整数值）。
    constexpr const char* kToneProperty = "ksword_parameter_text_tone";
    // kDescriptionProperty：分区说明标签身份，重复调用时据此找到已有标签。
    constexpr const char* kDescriptionProperty = "ksword_parameter_section_description";
    // kFoldToggleProperty：FoldParameterSection 为折叠按钮写入的身份属性。
    constexpr const char* kFoldToggleProperty = "ksword_parameter_fold_toggle";
    // kFoldSummaryProperty：折叠按钮绘制摘要时读取的中文源文。
    constexpr const char* kFoldSummaryProperty = "ksword_parameter_fold_summary";

    // ensureBodyFontMinimum：保证说明文字不小于参数正文下限（14px / 10pt），保留更大的字号与字体家族。
    // 输入：widget 目标控件。只在低于下限时写入字号，不改变其它字体属性的继承。
    void ensureBodyFontMinimum(QWidget* widget)
    {
        QFont font = widget->font();
        bool changed = false;
        if (font.pixelSize() > 0 && font.pixelSize() < 14)
        {
            font.setPixelSize(14);
            changed = true;
        }
        else if (font.pixelSize() <= 0 && font.pointSizeF() > 0.0 && font.pointSizeF() < 10.0)
        {
            font.setPointSizeF(10.0);
            changed = true;
        }
        if (changed)
        {
            widget->setFont(font);
        }
    }

    // applySecondaryTextStyle：按当前主题与标签语气计算文字色并写入本标签自己的 QSS。
    // 输入：label 已带 kTextProperty 的标签。颜色同时满足内容面与卡片/工具面两种底色的 4.5:1。
    void applySecondaryTextStyle(QLabel* label)
    {
        // 1) 候选底色：主工作区取内容层与工具层；独立窗口取表面层与窗口层。
        const bool mainSurface = ks::ui::UsesMainSurfaceHierarchy(label);
        const ks::ui::MainSurfaceColors surfaces = ks::ui::MainWindowSurfaceColors();
        const QColor backgrounds[] = {
            mainSurface ? surfaces.content : KswordTheme::SurfaceColor(),
            mainSurface ? surfaces.toolbar : KswordTheme::WindowColor()};

        // 2) 语气决定首选色：次级文字、错误色或警告色；随后统一做对比度校准。
        const auto tone = static_cast<ks::ui::ParameterTextTone>(label->property(kToneProperty).toInt());
        QColor preferred = KswordTheme::TextSecondaryColor();
        if (tone == ks::ui::ParameterTextTone::Danger)
        {
            preferred = KswordTheme::ErrorColor();
        }
        else if (tone == ks::ui::ParameterTextTone::Warning)
        {
            preferred = KswordTheme::WarningColor();
        }
        const QColor text = KswordTheme::EnsureTextContrastForBackgrounds(preferred, backgrounds, 2, 4.5);

        // 3) 只在样式真正变化时写入，重复的主题/语言通知不触发 repolish。
        const QString style = QStringLiteral(
            "QLabel[ksword_parameter_text=\"true\"]{background:transparent;color:%1;font-weight:normal;}")
            .arg(text.name());
        if (label->styleSheet() != style)
        {
            label->setStyleSheet(style);
        }
    }

    // insertDescriptionAtTop：把说明标签插到分组布局的最上方。
    // 输入：group 分组；label 说明标签。输出：成功插入返回 true；布局类型不支持返回 false。
    bool insertDescriptionAtTop(QGroupBox* group, QLabel* label)
    {
        QLayout* layout = group->layout();
        // 1) 尚无布局：创建纵向布局，行距与留白交给共享组框配方。
        if (layout == nullptr)
        {
            auto* column = new QVBoxLayout(group);
            ks::ui::ConfigureGroupBoxLayout(group);
            column->addWidget(label);
            return true;
        }
        // 2) 盒式布局与表单布局都有原生的“插到第 0 行”入口。
        if (auto* box = qobject_cast<QBoxLayout*>(layout))
        {
            box->insertWidget(0, label);
            return true;
        }
        if (auto* form = qobject_cast<QFormLayout*>(layout))
        {
            form->insertRow(0, label);
            return true;
        }
        auto* grid = qobject_cast<QGridLayout*>(layout);
        if (grid == nullptr)
        {
            return false;
        }

        // 3) 网格布局没有插行入口：取出全部项后整体下移一行，行伸缩与最小行高一并下移。
        struct GridEntry
        {
            QLayoutItem* item = nullptr; // item：原布局项，重新加入时保持对象与对齐方式。
            int row = 0;                 // row：原起始行。
            int column = 0;              // column：原起始列。
            int rowSpan = 1;             // rowSpan：原跨行数。
            int columnSpan = 1;          // columnSpan：原跨列数。
        };
        QList<GridEntry> entries;
        for (int index = grid->count() - 1; index >= 0; --index)
        {
            GridEntry entry;
            grid->getItemPosition(index, &entry.row, &entry.column, &entry.rowSpan, &entry.columnSpan);
            entry.item = grid->takeAt(index);
            entries.prepend(entry);
        }
        const int rowCount = grid->rowCount();
        for (int row = rowCount - 1; row >= 0; --row)
        {
            grid->setRowStretch(row + 1, grid->rowStretch(row));
            grid->setRowMinimumHeight(row + 1, grid->rowMinimumHeight(row));
        }
        grid->setRowStretch(0, 0);
        grid->setRowMinimumHeight(0, 0);
        for (const GridEntry& entry : entries)
        {
            // 嵌套子布局被 takeAt 取出时会失去父对象；用 addLayout 放回才能重新挂到网格下，
            // 否则子布局内的显隐/尺寸变化不再通知分组重新排版。父对象仍在的异常情况保留原放回方式。
            QLayout* nested = entry.item->layout();
            if (nested != nullptr && nested->parent() == nullptr)
            {
                grid->addLayout(nested, entry.row + 1, entry.column, entry.rowSpan, entry.columnSpan,
                    entry.item->alignment());
                continue;
            }
            grid->addItem(entry.item, entry.row + 1, entry.column, entry.rowSpan, entry.columnSpan,
                entry.item->alignment());
        }
        grid->addWidget(label, 0, 0, 1, qMax(1, grid->columnCount()));
        return true;
    }

    // foldToggleFor：找到 FoldParameterSection 为该分组创建的折叠按钮。
    // 输入：group 原分组。输出：折叠按钮；分组未经包装时返回 nullptr。
    QToolButton* foldToggleFor(const QGroupBox* group)
    {
        if (group == nullptr || group->parentWidget() == nullptr)
        {
            return nullptr;
        }
        const QList<QToolButton*> buttons =
            group->parentWidget()->findChildren<QToolButton*>(Qt::FindDirectChildrenOnly);
        for (QToolButton* button : buttons)
        {
            if (button->property(kFoldToggleProperty).toBool())
            {
                return button;
            }
        }
        return nullptr;
    }
}

namespace ks::ui
{
    void StyleParameterSecondaryText(QLabel* label, const ParameterTextTone tone)
    {
        if (label == nullptr)
        {
            return;
        }
        // 1) 写入身份与语气；属性必须先于样式，QSS 属性选择器在 polish 时匹配。
        label->setProperty(kTextProperty, true);
        label->setProperty(kToneProperty, static_cast<int>(tone));
        ensureBodyFontMinimum(label);
        // 2) 已登记过的标签只需立即重算颜色；首次登记交给主题绑定在首帧前完成。
        if (HasWidgetThemeBinding(label))
        {
            applySecondaryTextStyle(label);
            return;
        }
        const QPointer<QLabel> target(label);
        BindWidgetTheme(label, [target]()
        {
            if (target)
            {
                applySecondaryTextStyle(target);
            }
        });
    }

    void SetParameterSecondaryTextTone(QLabel* label, const ParameterTextTone tone)
    {
        if (label == nullptr)
        {
            return;
        }
        if (!label->property(kTextProperty).toBool() || !HasWidgetThemeBinding(label))
        {
            StyleParameterSecondaryText(label, tone);
            return;
        }
        if (label->property(kToneProperty).toInt() == static_cast<int>(tone))
        {
            return; // 语气未变，不重复写样式。
        }
        label->setProperty(kToneProperty, static_cast<int>(tone));
        applySecondaryTextStyle(label);
    }

    QLabel* SetParameterSectionDescription(QGroupBox* group, const QString& description)
    {
        if (group == nullptr)
        {
            return nullptr;
        }
        // 1) 已有说明：只更新文字与可见性，不重复插入。
        const QList<QLabel*> labels = group->findChildren<QLabel*>(Qt::FindDirectChildrenOnly);
        for (QLabel* existing : labels)
        {
            if (existing->property(kDescriptionProperty).toBool())
            {
                existing->setText(description);
                existing->setVisible(!description.isEmpty());
                return existing;
            }
        }
        if (description.isEmpty())
        {
            return nullptr; // 没有说明也无需创建空标签。
        }

        // 2) 新建说明标签：纯文本、自动换行、次级色，插到分组布局最上方。
        auto* label = new QLabel(description, group);
        label->setProperty(kDescriptionProperty, true);
        label->setTextFormat(Qt::PlainText);
        label->setWordWrap(true);
        label->setMinimumWidth(0);
        label->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Preferred);
        StyleParameterSecondaryText(label);
        if (!insertDescriptionAtTop(group, label))
        {
            delete label;
            return nullptr;
        }
        return label;
    }

    bool SetFoldParameterSectionSummary(QGroupBox* group, const QString& summary)
    {
        QToolButton* toggle = foldToggleFor(group);
        if (toggle == nullptr)
        {
            return false;
        }
        // 摘要源文交给折叠按钮在绘制时取词；可访问描述让读屏软件同样读到摘要。
        if (toggle->property(kFoldSummaryProperty).toString() != summary)
        {
            toggle->setProperty(kFoldSummaryProperty, summary);
            toggle->setAccessibleDescription(summary);
            toggle->update();
        }
        return true;
    }

    bool SetFoldParameterSectionExpanded(QGroupBox* group, const bool expanded)
    {
        QToolButton* toggle = foldToggleFor(group);
        if (toggle == nullptr)
        {
            return false;
        }
        // 走原按钮的勾选信号，正文显隐与用户点击完全一致。
        if (toggle->isChecked() != expanded)
        {
            toggle->setChecked(expanded);
        }
        return true;
    }

    bool IsFoldParameterSectionExpanded(const QGroupBox* group)
    {
        if (const QToolButton* toggle = foldToggleFor(group))
        {
            return toggle->isChecked();
        }
        return group != nullptr && !group->isHidden();
    }
}
