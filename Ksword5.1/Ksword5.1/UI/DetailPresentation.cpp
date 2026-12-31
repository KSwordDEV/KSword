#include "./DetailPresentation.h"
#include "./DetailFieldProjectionWidgets.h"
#include "./MainSurfaceStyle.h"
#include "./ParameterWorkspace.h"
#include "ThemeBinding.h"
#include "../theme.h"

#include <QEvent>
#include <QFontMetrics>
#include <QFormLayout>
#include <QLabel>
#include <QPointer>
#include <QScrollArea>
#include <QTimer>
#include <QVBoxLayout>
#include <QHBoxLayout>
#include <QPainter>

namespace
{
    // 卡片实底由自身绘制，避免祖先滚动区QSS/透明兼容规则在圆角内外叠出色块。
    class DetailCard final : public QWidget
    {
    public:
        explicit DetailCard(QWidget* parent) : QWidget(parent)
        {
            setAutoFillBackground(false);
        }
    protected:
        void paintEvent(QPaintEvent*) override
        {
            QPainter painter(this);
            painter.setRenderHint(QPainter::Antialiasing);
            painter.setPen(Qt::NoPen);
            painter.setBrush(KswordTheme::SurfaceColor());
            painter.drawRoundedRect(QRectF(rect()), 8, 8);
        }
    };

    // 只观察明确登记的侧栏及其顶层窗口；首显同步定宽，连续缩放合并更新。
    class DetailSidebarSizing final : public QObject
    {
    public:
        DetailSidebarSizing(QScrollArea* sidebar, int maximumWidth)
            : QObject(sidebar), m_sidebar(sidebar), m_window(sidebar->window()), m_maximum(maximumWidth)
        {
            sidebar->installEventFilter(this);
            m_window->installEventFilter(this);
            apply();
        }
    protected:
        bool eventFilter(QObject* source, QEvent* event) override
        {
            if (m_applying)
            {
                return QObject::eventFilter(source, event);
            }
            const QEvent::Type type = event->type(); // 当前事件只来自已登记侧栏或详情根。
            if (type == QEvent::Show || (type == QEvent::Resize && m_window && !m_window->isVisible()))
            {
                // 恢复窗口几何后、首帧绘制前使用最终宽度；旧排队请求不得再改一次布局。
                ++m_scheduleRevision;
                m_pending = false;
                const QPointer<DetailSidebarSizing> lifetime(this); // 定宽可触发业务布局事件。
                const QPointer<QObject> receiver(source); // 接收者销毁时不得继续转发当前事件。
                apply();
                if (!lifetime || !receiver)
                {
                    return receiver.isNull(); // 只销毁控制器时，仍让存活窗口处理自己的 Show。
                }
            }
            else if (type == QEvent::Resize || type == QEvent::FontChange
                || type == QEvent::ApplicationFontChange)
            {
                if (!m_pending)
                {
                    m_pending = true;
                    const quint64 revision = ++m_scheduleRevision; // 区分同步首显消费前后的请求。
                    QTimer::singleShot(0, this, [this, revision]()
                    {
                        if (!m_pending || revision != m_scheduleRevision)
                        {
                            return;
                        }
                        m_pending = false;
                        apply();
                    });
                }
            }
            return QObject::eventFilter(source, event);
        }
    private:
        void apply()
        {
            if (!m_sidebar || !m_window)
            {
                return;
            }
            const int minimum = qMin(m_maximum, qMax(140, QFontMetrics(m_sidebar->font()).height() * 10));
            const int width = qBound(minimum, m_window->width() / 5, m_maximum);
            if (m_sidebar->minimumWidth() != width || m_sidebar->maximumWidth() != width)
            {
                m_applying = true; // 自己定宽产生的Resize不另排第二次同步/异步更新。
                const QPointer<DetailSidebarSizing> lifetime(this); // 业务布局回调可能关闭详情窗口。
                m_sidebar->setFixedWidth(width);
                if (lifetime)
                {
                    lifetime->m_applying = false;
                }
            }
        }
        QPointer<QScrollArea> m_sidebar; // 保留原导航滚动区。
        QPointer<QWidget> m_window; // 详情顶层窗口提供可用宽度。
        int m_maximum = 240; // 宽屏时的侧栏宽度上限。
        bool m_pending = false; // 避免Resize反馈重复安排布局。
        bool m_applying = false; // 隔离自身定宽产生的布局事件。
        quint64 m_scheduleRevision = 0; // 首显同步更新使此前排队请求失效。
    };

    // CreateSummaryIcon 作用：创建摘要头左侧的固定边长图标位。
    // 调用方式：创建摘要头时（有图标）或首次更新出图标时调用；返回的标签尚未加入布局。
    // 传入：header 为摘要头；size 为图标逻辑边长（像素）。
    QLabel* CreateSummaryIcon(QWidget* header, int size)
    {
        auto* image = new QLabel(header); // 图标位，按 objectName 供更新函数查找。
        image->setObjectName(QLatin1String("ksword_detail_summary_icon"));
        image->setFixedSize(size, size);
        return image;
    }

    // ApplySummaryIcon 作用：把对象图标按摘要头约定的边长写入图标位，并记下图标身份。
    // 调用方式：创建或更新摘要头图标时调用；同一图标再次写入时直接返回，不重新生成位图。
    // 传入：image 为图标位；icon 为非空图标；size 为图标逻辑边长（像素）。
    void ApplySummaryIcon(QLabel* image, const QIcon& icon, int size)
    {
        const qint64 key = icon.cacheKey(); // 图标身份；同一 QIcon 的副本保持不变。
        if (image->property("ksword_detail_summary_icon_key").toLongLong() == key && !image->pixmap().isNull())
        {
            return;
        }
        image->setPixmap(icon.pixmap(size, size));
        image->setProperty("ksword_detail_summary_icon_key", key);
    }
}

namespace ks::ui
{
    // IsMainSurfaceDetailPane 作用：见头文件声明；只看 widget 自身的卡片标记与所属顶层窗口。
    // 调用方式：投影取画布色时逐层调用、DetailCanvasColor 沿祖先查找时调用。
    // 传入：widget 可为空。返回：widget 是主工作区窗口（主窗口、ADS 浮动窗、右侧详情面板）里的卡片详情视图时为 true。
    bool IsMainSurfaceDetailPane(const QWidget* widget)
    {
        if (!widget || !widget->property(kDetailCardPaneProperty).toBool())
        {
            return false;
        }
        // 主窗口（含透明背景模式）、ADS 浮动窗和右侧详情面板的顶层都带这一标记；独立详情窗口不带。
        return widget->window()->property("ksword_main_surface_hierarchy").isValid();
    }

    // DetailCanvasColor 作用：见头文件声明；返回摘要头与卡片画布共用的底色。
    // 调用方式：主题回调与绘制时调用，不缓存。传入：widget 可为空。返回：主工作区数据面色或 WindowColor。
    QColor DetailCanvasColor(const QWidget* widget)
    {
        // 沿父链查找卡片详情视图，到所属顶层窗口为止，不跨窗口推测别处的表面。
        for (const QWidget* current = widget; current; current = current->parentWidget())
        {
            if (IsMainSurfaceDetailPane(current))
            {
                // 主工作区数据面色：与表格、右侧详情面板同一层，主题种子变化时实时求值。
                return MainWindowSurfaceColors().content;
            }
            if (current->isWindow())
            {
                break;
            }
        }
        return KswordTheme::WindowColor();
    }

    // CreateDetailSummaryHeader 作用：创建全宽对象摘要头（图标、标题、副标题），右侧可继续添加业务控件。
    // 调用方式：详情窗口或卡片详情视图创建时调用一次；之后用 UpdateDetailSummaryHeader 更新内容。
    // 传入：parent 父控件；title/subtitle 已翻译文字；icon 可为空；headerStyle 尺寸档位。返回：摘要头控件。
    QWidget* CreateDetailSummaryHeader(QWidget* parent, const QString& title,
        const QString& subtitle, const QIcon& icon, const DetailSummaryHeaderStyle headerStyle)
    {
        const bool compact = headerStyle == DetailSummaryHeaderStyle::Compact; // 列表页详情区使用紧凑尺寸。
        const int iconSize = compact ? 32 : 48; // 图标边长；更新函数懒建图标位时沿用同一尺寸。
        auto* header = new QWidget(parent);
        header->setProperty("ksword_detail_header", true);
        header->setProperty("ksword_detail_header_icon_size", iconSize);
        header->setAttribute(Qt::WA_StyledBackground);
        header->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
        auto* row = new QHBoxLayout(header);
        if (compact)
        {
            row->setContentsMargins(16, 10, 16, 10);
            row->setSpacing(12);
        }
        else
        {
            row->setContentsMargins(20, 16, 20, 16);
            row->setSpacing(14);
        }
        if (!icon.isNull())
        {
            // 图标位固定在布局第 0 项；FileDock 等调用方在异步取到图标后按此位置替换位图。
            QLabel* image = CreateSummaryIcon(header, iconSize);
            ApplySummaryIcon(image, icon, iconSize);
            row->addWidget(image, 0, Qt::AlignTop);
        }
        auto* identity = new QWidget(header);
        identity->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        auto* text = new QVBoxLayout(identity);
        text->setContentsMargins(0, 0, 0, 0);
        text->setSpacing(compact ? 2 : 4);
        // 标题与副标题都可能是无空格的长文件名/路径：使用可任意位置换行的值标签，窄窗下不被裁掉。
        auto* name = new ks::ui::detail_cards::ValueLabel(identity);
        name->setObjectName(QLatin1String("ksword_detail_summary_title"));
        name->setWordWrap(true);
        name->setTextFormat(Qt::PlainText);
        name->setTextInteractionFlags(Qt::TextSelectableByMouse);
        name->setProperty("ks_i18n_preserve_data_text", true);
        name->setText(title);
        QFont heading = name->font(); // 标题字体：加粗并按尺寸档位适度放大。
        heading.setBold(true);
        if (heading.pixelSize() > 0)
        {
            heading.setPixelSize(compact ? qMax(15, heading.pixelSize() + 1) : qMax(18, heading.pixelSize() + 3));
        }
        else
        {
            heading.setPointSizeF(compact ? qMax(11.0, heading.pointSizeF() + 1.0) : qMax(12.0, heading.pointSizeF() + 2.0));
        }
        name->setFont(heading);
        text->addWidget(name);
        auto* description = new ks::ui::detail_cards::ValueLabel(identity);
        description->setObjectName(QLatin1String("ksword_detail_summary_subtitle"));
        description->setText(subtitle);
        description->setTextFormat(Qt::PlainText);
        description->setTextInteractionFlags(Qt::TextSelectableByMouse);
        description->setWordWrap(true);
        description->setMinimumWidth(0);
        description->setProperty("ks_i18n_preserve_data_text", true);
        description->setVisible(!subtitle.isEmpty());
        text->addWidget(description);
        row->addWidget(identity, 1);
        const QPointer<QWidget> safe(header);
        const QPointer<QLabel> safeDescription(description);
        BindWidgetTheme(header, [safe, safeDescription]()
        {
            if (!safe)
            {
                return;
            }
            // 画布底色：主工作区里的卡片详情与卡片画布同用数据面色，详情窗口仍是 WindowColor（取值与原来相同）。
            const QColor canvas = DetailCanvasColor(safe.data());
            const QString style = QStringLiteral(
                "QWidget[ksword_detail_header=\"true\"]{background:%1;color:%2;border:0;border-bottom:1px solid %3;}"
                "QLabel{background:transparent;color:%2;border:0;}")
                .arg(KswordTheme::ThemeColorName(canvas), KswordTheme::TextPrimaryHex(),
                    KswordTheme::BlendColors(canvas, KswordTheme::BorderColor(), 70).name());
            if (safe->styleSheet() != style)
            {
                safe->setStyleSheet(style);
            }
            if (safeDescription)
            {
                const QString descriptionStyle = QStringLiteral("color:%1;background:transparent;")
                    .arg(KswordTheme::TextSecondaryHex());
                if (safeDescription->styleSheet() != descriptionStyle)
                {
                    safeDescription->setStyleSheet(descriptionStyle);
                }
            }
        });
        return header;
    }

    // UpdateDetailSummaryHeader 作用：更新 CreateDetailSummaryHeader 创建的摘要头（契约见头文件声明）。
    // 调用方式：对象切换或异步图标就绪时调用；header 不是摘要头时直接返回。
    // 传入：title/subtitle 已翻译文字（副标题为空时隐藏该行）；icon 为空时隐藏图标位。无返回值。
    void UpdateDetailSummaryHeader(QWidget* header, const QString& title,
        const QString& subtitle, const QIcon& icon)
    {
        if (!header || !header->property("ksword_detail_header").toBool())
        {
            return;
        }
        // 标题与副标题只在文字变化时写入，无变化的周期刷新不触发重新排版。
        if (auto* name = header->findChild<QLabel*>(QLatin1String("ksword_detail_summary_title"))) // name：标题标签。
        {
            if (name->text() != title)
            {
                name->setText(title);
            }
        }
        if (auto* description = header->findChild<QLabel*>(QLatin1String("ksword_detail_summary_subtitle"))) // description：副标题标签。
        {
            if (description->text() != subtitle)
            {
                description->setText(subtitle);
            }
            const bool hideDescription = subtitle.isEmpty(); // 没有副标题时不占行高。
            if (description->isHidden() != hideDescription)
            {
                description->setVisible(!hideDescription);
            }
        }

        // 图标位按需创建：首次出现图标时插到最左侧；图标为空时只隐藏，不删除控件。
        QLabel* image = header->findChild<QLabel*>(QLatin1String("ksword_detail_summary_icon"),
            Qt::FindDirectChildrenOnly); // 已有图标位；从未有过图标时为空。
        if (icon.isNull())
        {
            if (image && !image->isHidden())
            {
                image->hide();
            }
            return;
        }
        const int storedSize = header->property("ksword_detail_header_icon_size").toInt(); // 创建时记录的图标边长。
        const int size = storedSize > 0 ? storedSize : 48; // 旧版摘要头没有记录时按标准尺寸。
        if (!image)
        {
            auto* row = qobject_cast<QHBoxLayout*>(header->layout()); // 摘要头的横向主布局。
            if (!row)
            {
                return;
            }
            image = CreateSummaryIcon(header, size);
            row->insertWidget(0, image, 0, Qt::AlignTop);
        }
        ApplySummaryIcon(image, icon, size);
        if (image->isHidden())
        {
            image->show();
        }
    }

    QWidget* CreateDetailCard(const QString& title, QWidget* parent)
    {
        auto* card = new DetailCard(parent);
        card->setProperty("ksword_detail_card", true);
        card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Maximum);
        auto* layout = new QVBoxLayout(card);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(10);
        auto* heading = new QLabel(title, card);
        QFont headingFont = heading->font(); // 初始字体已与最终主题一致，不在首显后改变标题几何。
        headingFont.setWeight(QFont::DemiBold);
        heading->setFont(headingFont);
        heading->setProperty("ksword_detail_card_heading", true);
        heading->setWordWrap(true);
        heading->setTextFormat(Qt::PlainText);
        heading->setVisible(!title.isEmpty());
        layout->addWidget(heading);
        const QPointer<QWidget> safeCard(card); // 主题变化只重绘现有卡片，不重建字段。
        BindWidgetTheme(card, [safeCard]()
        {
            if (!safeCard)
            {
                return;
            }
            const QString style = QStringLiteral(
                "QWidget[ksword_detail_card=\"true\"]{background:transparent;border:0;}"
                "QLabel{background:transparent;border:0;}"
                "QLabel[ksword_detail_card_heading=\"true\"]{background:transparent;color:%1;font-weight:600;}")
                .arg(KswordTheme::TextPrimaryHex());
            if (safeCard->styleSheet() != style)
            {
                safeCard->setStyleSheet(style);
            }
            safeCard->update();
        });
        return card;
    }

    void ConfigureDetailForm(QFormLayout* form)
    {
        if (!form)
        {
            return;
        }
        form->setContentsMargins(0, 0, 0, 0);
        form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
        form->setFormAlignment(Qt::AlignTop);
        form->setHorizontalSpacing(16);
        form->setVerticalSpacing(6);
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
    }

    void AddDetailFieldColumns(QWidget* card, QFormLayout*& first, QFormLayout*& second)
    {
        auto* layout = qobject_cast<QVBoxLayout*>(card ? card->layout() : nullptr);
        if (!layout)
        {
            first = nullptr;
            second = nullptr;
            return;
        }
        auto* firstPane = new QWidget(card);
        auto* secondPane = new QWidget(card);
        // 布局面板只承载字段，圆角实底归唯一外卡片；不再生成独立矩形背景。
        for (auto* pane : {firstPane, secondPane})
        {
            pane->setAutoFillBackground(false);
            pane->setProperty("ksword_detail_field_pane", true);
            pane->setStyleSheet(QStringLiteral("QWidget[ksword_detail_field_pane=\"true\"]{background:transparent;border:0;}"));
        }
        first = new QFormLayout(firstPane);
        second = new QFormLayout(secondPane);
        ConfigureDetailForm(first);
        ConfigureDetailForm(second);
        layout->addWidget(firstPane);
        layout->addWidget(secondPane);
        // 复用已有的响应式分栏布局，只重排这两个明确字段面板，不建立第二层滚动区。
        ArrangeParameterColumns(layout, {firstPane}, {secondPane}, 300);
    }

    void InstallDetailSidebarSizing(QScrollArea* sidebar, int maximumWidth)
    {
        if (!sidebar || sidebar->property("ksword_detail_sidebar_sizing").toBool())
        {
            return;
        }
        sidebar->setProperty("ksword_detail_sidebar_sizing", true);
        new DetailSidebarSizing(sidebar, qMax(140, maximumWidth));
    }
}
