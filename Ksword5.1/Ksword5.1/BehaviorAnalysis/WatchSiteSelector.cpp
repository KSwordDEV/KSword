#include "../Framework.h"
#include "WatchSiteSelector.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ParameterWorkspace.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QLabel>
#include <QSignalBlocker>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // KindText：模式值 → “方式”下拉里的文字（中文源文）；未知值返回空串。
        QString KindText(int kind)
        {
            switch (kind)
            {
            case 0:
                return QStringLiteral("数据导出被写入时停下");
            case 1:
                return QStringLiteral("指针导出指向的内存被写入时停下");
            case 2:
                return QStringLiteral("指针导出指向的代码被执行时停下");
            case 3:
                return QStringLiteral("写入该地址时停下");
            case 4:
                return QStringLiteral("执行到该地址时停下");
            case 5:
                return QStringLiteral("执行这些页中的代码时停下");
            case 6:
                return QStringLiteral("按导出函数名");
            case 7:
                return QStringLiteral("按模块内偏移（RVA）");
            case 8:
                return QStringLiteral("启动程序并停在入口");
            case 9:
                return QStringLiteral("程序映像页被写入前停下");
            default:
                return QString();
            }
        }

        // CategoryKinds：类别序号 → 该类别下按显示顺序排列的模式值。
        QList<int> CategoryKinds(int category)
        {
            switch (category)
            {
            case 0:
                return {8};
            case 1:
                return {7, 6};
            case 2:
                return {3, 4, 5, 9};
            default:
                return {};
            }
        }
    }

    // 构造两级下拉与开发者分区；默认“启动程序并停在入口”，与原页面默认模式一致。
    WatchSiteSelector::WatchSiteSelector(QWidget* parent) : QWidget(parent)
    {
        auto* form = new QFormLayout(this); // 自然高度表单，留白由外层参数分区负责。
        form->setContentsMargins(0, 0, 0, 0);
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        form->setLabelAlignment(Qt::AlignVCenter | Qt::AlignLeft);
        m_category = new QComboBox(this);
        m_category->setObjectName(QStringLiteral("behavior_analysis_watch_site_kind"));
        for (int category = 0; category < 3; ++category)
        {
            m_category->addItem(QString(), category); // 文字在 Retranslate 中写入。
        }
        m_variant = new QComboBox(this);
        m_variant->setObjectName(QStringLiteral("behavior_analysis_watch_site_variant"));
        m_categoryLabel = new QLabel(this);
        m_categoryLabel->setBuddy(m_category);
        m_variantLabel = new QLabel(this);
        m_variantLabel->setBuddy(m_variant);
        form->addRow(m_categoryLabel, m_category);
        form->addRow(m_variantLabel, m_variant);

        // 开发者分区：只对按约定导出数据的配合测试程序有效，默认不启用。
        m_developer = new QGroupBox(this);
        m_developer->setObjectName(QStringLiteral("behavior_analysis_watch_developer"));
        // 标题只在构造时写一次：宿主折叠后标题归折叠按钮所有，重复写会在正文里多出一行标题。
        m_developer->setTitle(sourceText(QStringLiteral("开发者选项")));
        auto* developerLayout = new QVBoxLayout(m_developer); // 复选框、方式与说明纵向排列。
        m_useDeveloper = new QCheckBox(m_developer);
        m_developerKind = new QComboBox(m_developer);
        for (int kind = 0; kind <= 2; ++kind)
        {
            m_developerKind->addItem(QString(), kind);
        }
        m_developerKind->setEnabled(false);
        m_developerHint = new QLabel(m_developer);
        m_developerHint->setWordWrap(true);
        ks::ui::StyleParameterSecondaryText(m_developerHint);
        developerLayout->addWidget(m_useDeveloper);
        developerLayout->addWidget(m_developerKind);
        developerLayout->addWidget(m_developerHint);
        ks::ui::StyleParameterSection(m_developer);

        // 类别变化重建方式；方式或开发者选项变化直接通知宿主。
        connect(m_category, &QComboBox::currentIndexChanged, this, [this] {
            if (m_updating)
            {
                return;
            }
            fillVariants(-1);
            emitChanged();
        });
        connect(m_variant, &QComboBox::currentIndexChanged, this, [this] { emitChanged(); });
        connect(m_developerKind, &QComboBox::currentIndexChanged, this, [this] { emitChanged(); });
        connect(m_useDeveloper, &QCheckBox::toggled, this, [this](bool developer) {
            m_developerKind->setEnabled(developer && m_useDeveloper->isEnabled());
            m_category->setEnabled(!developer && m_useDeveloper->isEnabled());
            m_variant->setEnabled(!developer && m_useDeveloper->isEnabled());
            emitChanged();
        });
        Retranslate();
        SetKind(8);
    }

    // 开发者方式优先；否则返回当前类别下所选方式的模式值。
    int WatchSiteSelector::Kind() const
    {
        if (m_useDeveloper->isChecked())
        {
            return m_developerKind->currentData().toInt();
        }
        return m_variant->count() > 0 ? m_variant->currentData().toInt() : 8;
    }

    // 程序设置：开发者方式勾选复选框，其它方式定位类别与方式；全程屏蔽通知。
    void WatchSiteSelector::SetKind(int kind)
    {
        if (Kind() == kind && m_variant->count() > 0)
        {
            return; // 已是同一模式，避免重复重建下拉。
        }
        m_updating = true;
        const QSignalBlocker categoryBlock(m_category);
        const QSignalBlocker variantBlock(m_variant);
        const QSignalBlocker developerBlock(m_developerKind);
        const QSignalBlocker useBlock(m_useDeveloper);
        const int category = categoryOf(kind); // 所属类别，开发者方式为 -1。
        if (category < 0)
        {
            m_useDeveloper->setChecked(true);
            m_developerKind->setCurrentIndex(m_developerKind->findData(kind));
        }
        else
        {
            m_useDeveloper->setChecked(false);
            m_category->setCurrentIndex(category);
            fillVariants(kind);
        }
        const bool enabled = m_useDeveloper->isEnabled(); // 活会话禁用状态保持不变。
        m_developerKind->setEnabled(enabled && m_useDeveloper->isChecked());
        m_category->setEnabled(enabled && !m_useDeveloper->isChecked());
        m_variant->setEnabled(enabled && !m_useDeveloper->isChecked());
        m_updating = false;
    }

    // 重建方式下拉；只有一个方式的类别隐藏“方式”行。
    void WatchSiteSelector::fillVariants(int preferred)
    {
        const QSignalBlocker variantBlock(m_variant);
        const auto kinds = CategoryKinds(m_category->currentData().toInt()); // 当前类别的方式列表。
        m_variant->clear();
        for (const int kind : kinds)
        {
            m_variant->addItem(sourceText(KindText(kind)), kind);
        }
        const int index = m_variant->findData(preferred); // 尽量保留原模式。
        m_variant->setCurrentIndex(index >= 0 ? index : 0);
        if (auto* form = qobject_cast<QFormLayout*>(layout()))
        {
            form->setRowVisible(m_variant, kinds.size() > 1);
        }
    }

    int WatchSiteSelector::categoryOf(int kind)
    {
        for (int category = 0; category < 3; ++category)
        {
            if (CategoryKinds(category).contains(kind))
            {
                return category;
            }
        }
        return -1;
    }

    void WatchSiteSelector::emitChanged()
    {
        if (!m_updating && changed)
        {
            changed();
        }
    }

    // 活会话期间整体禁用；结束后恢复与开发者复选框一致的可用状态。
    void WatchSiteSelector::SetActive(bool active)
    {
        m_useDeveloper->setEnabled(!active);
        m_developerKind->setEnabled(!active && m_useDeveloper->isChecked());
        m_category->setEnabled(!active && !m_useDeveloper->isChecked());
        m_variant->setEnabled(!active && !m_useDeveloper->isChecked());
    }

    // 只改文字，选项索引与数据不变，语言切换不打断编辑。
    void WatchSiteSelector::Retranslate()
    {
        m_categoryLabel->setText(sourceText(QStringLiteral("监视对象")));
        m_variantLabel->setText(sourceText(QStringLiteral("方式")));
        m_category->setItemText(0, sourceText(QStringLiteral("启动程序并停在入口")));
        m_category->setItemText(1, sourceText(QStringLiteral("在已运行进程的模块位置下断点")));
        m_category->setItemText(2, sourceText(QStringLiteral("监视进程内存地址（写入或执行）")));
        m_category->setToolTip(sourceText(QStringLiteral("先选要做什么，再在下方填写对应的程序、进程或地址。")));
        for (int index = 0; index < m_variant->count(); ++index)
        {
            m_variant->setItemText(index, sourceText(KindText(m_variant->itemData(index).toInt())));
        }
        for (int index = 0; index < m_developerKind->count(); ++index)
        {
            m_developerKind->setItemText(index, sourceText(KindText(m_developerKind->itemData(index).toInt())));
        }
        m_useDeveloper->setText(sourceText(QStringLiteral("改用配合测试程序的监视方式")));
        m_developerHint->setText(sourceText(QStringLiteral("只适用于按约定导出数据的测试程序；普通程序请使用上方的监视对象。")));
    }

    void WatchSiteSelector::FocusSelector()
    {
        (m_useDeveloper->isChecked() ? static_cast<QWidget*>(m_developerKind) : static_cast<QWidget*>(m_category))
            ->setFocus(Qt::OtherFocusReason);
    }
}
