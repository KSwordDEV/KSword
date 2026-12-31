// ============================================================
// DetailCardPane.cpp
// 作用：
// - 实现 DetailCardPane.h：把列表页详情的 StructuredFieldView 原地改成
//   “全宽对象摘要头 + 分组卡片”，与属性页同一套外观；
// - 摘要头显示图标、标题、副标题和判定（判定文字按等级着色，颜色在绘制时取当前主题）；
// - 为另一个顶层窗口（主窗口右侧伸出的详情面板）提供镜像：镜像自带摘要头和卡片投影，
//   随原视图的文档变化与摘要更新自动同步。
// 实现要点：
// - 安装步骤与共享详情框架的受管面板一致（只保留规范文档 → 删除旧布局 → 零最小尺寸 + Ignored →
//   新纵向布局放入摘要头和嵌入式投影），原视图在分隔器中的父子关系与身份不变，
//   DetailLayoutHost 的绑定、搜索、复制、导出都继续走原视图；
// - 控制器是原视图的子 QObject（不使用 Q_OBJECT），按 objectName 查找后 dynamic_cast 取回，
//   页面头文件无需新增成员；
// - 对象身份变化时把卡片滚回顶部（投影在 document-only 模式下不会自己重置滚动位置）；
// - 换对象时摘要头暂缓，等该处投影把新文档显示到卡片上（投影公布已接纳的文档代次）再与卡片一起切换，
//   因此页面应先 setDocument 再 SetDetailCardSummary；
// - 主工作区窗口里的卡片视图打上标记，摘要头与卡片画布改用主工作区数据面色，与表格、右侧详情面板同层。
// ============================================================

#include "DetailCardPane.h"

#include "DetailPresentation.h"
#include "StructuredFieldView.h"
#include "../theme.h"

#include <QBoxLayout>
#include <QEvent>
#include <QFont>
#include <QHBoxLayout>
#include <QLabel>
#include <QLayout>
#include <QPainter>
#include <QPointer>
#include <QScrollArea>
#include <QScrollBar>
#include <QVariant>
#include <QVBoxLayout>
#include <QVector>

namespace
{
    // kControllerObjectName：控制器的 objectName；HasDetailCardPane 等入口按它在原视图的直接子对象中查找。
    constexpr char kControllerObjectName[] = "ksword_detail_card_pane_controller";

    // kMirrorObjectName：镜像字段视图的 objectName，便于诊断时区分原视图与镜像。
    constexpr char kMirrorObjectName[] = "ksword_detail_card_mirror";

    // ============================================================
    // VerdictLabel
    // 作用：摘要头右侧的判定文字（如“可疑”“签名无效”）。
    // - 文字由页面按当前语言给出，这里不再翻译；
    // - 颜色在绘制时按判定等级取当前主题色，并按摘要头底色校准对比度，换肤后自动跟随。
    // 调用方式：InstallCardLayout 创建并加入摘要头横向布局；setVerdict 更新文字与等级。
    // ============================================================
    class VerdictLabel final : public QLabel
    {
    public:
        // 输入摘要头作为父控件；初始没有判定文字，由调用方隐藏。
        explicit VerdictLabel(QWidget* parent) : QLabel(parent)
        {
            setObjectName(QLatin1String("ksword_detail_summary_verdict"));
            setTextFormat(Qt::PlainText);
            setAlignment(Qt::AlignRight | Qt::AlignVCenter);
            setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Preferred);
            // 判定文字已由页面翻译，运行时全树翻译不得再改写它。
            setProperty("ks_i18n_preserve_data_text", true);
            QFont verdictFont = font(); // 判定用半粗字重，与标题区分又不抢标题层级。
            verdictFont.setWeight(QFont::DemiBold);
            setFont(verdictFont);
        }

        // setVerdict 作用：更新判定文字与等级；未变化的部分不写控件，文字为空时隐藏自身。
        // 传入：verdictText 为已翻译的判定短文本；level 为判定等级（决定颜色）。
        void setVerdict(const QString& verdictText, ks::ui::VerdictLevel level)
        {
            if (text() != verdictText)
            {
                setText(verdictText);
            }
            if (m_level != level)
            {
                m_level = level;
                update();
            }
            const bool hideVerdict = verdictText.isEmpty(); // 没有判定时不占摘要头宽度。
            if (isHidden() != hideVerdict)
            {
                setVisible(!hideVerdict);
            }
        }

    protected:
        // 绘制判定文字：颜色在此刻按等级与摘要头底色求值，不缓存到成员里。
        void paintEvent(QPaintEvent*) override
        {
            QPainter painter(this); // 判定标签自身的绘制上下文。
            const QColor color = KswordTheme::EnsureTextContrast(
                ks::ui::VerdictTextColor(m_level), ks::ui::DetailCanvasColor(this), 4.5); // 摘要头实际底色上的可读判定色。
            painter.setPen(color);
            painter.setFont(font());
            painter.drawText(contentsRect(), alignment().toInt(), text());
        }

        // 调色板、样式变化后重绘，使判定颜色立即跟随新主题。
        void changeEvent(QEvent* event) override
        {
            QLabel::changeEvent(event);
            const QEvent::Type type = event->type(); // 当前变化类型。
            if (type == QEvent::PaletteChange
                || type == QEvent::ApplicationPaletteChange
                || type == QEvent::StyleChange)
            {
                update();
            }
        }

    private:
        ks::ui::VerdictLevel m_level = ks::ui::VerdictLevel::NotChecked; // 当前判定等级，绘制时取色。
    };

    // CardPaneParts 作用：一处卡片视图（原视图或镜像）的摘要头、判定位与投影控件。
    struct CardPaneParts
    {
        QPointer<ks::ui::StructuredFieldView> view; // view：字段视图（原视图或镜像视图）。
        QPointer<QWidget> header;                   // header：全宽对象摘要头。
        QPointer<VerdictLabel> verdict;             // verdict：摘要头右侧的判定文字。
        QPointer<QWidget> projection;               // projection：分组卡片投影，内部持有正文滚动区。
        bool summaryPending = false;                // summaryPending：换了对象而卡片尚未显示新文档，摘要头暂缓切换。
    };

    // InstallCardLayout 作用：把字段视图原地改成“摘要头 + 分组卡片投影”，返回新建的各部件。
    // 调用方式：InstallDetailCardPane 安装原视图、CreateDetailCardMirror 安装镜像时调用一次。
    // 传入：view 为字段视图；compact 为紧凑摘要头（列表页详情区）。
    // 返回：各部件的弱指针；投影创建失败时 projection 为空。
    CardPaneParts InstallCardLayout(ks::ui::StructuredFieldView* view, bool compact)
    {
        CardPaneParts parts; // 本次安装生成的部件。
        parts.view = view;

        // 1) 只保留规范文档：销毁旧树与格式下拉；必须在删除布局之前调用，避免旧树残留。
        view->setDocumentOnly();
        // 2) 删除旧布局：Qt 只删除布局项，原搜索框与复制/导出按钮仍归视图所有，稍后由投影接管。
        delete view->layout();
        // 3) 零最小尺寸 + Ignored：分隔器与详情宿主按自身比例分配高度，不被卡片内容撑开。
        view->setMinimumSize(0, 0);
        view->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Ignored);
        auto* body = new QVBoxLayout(view); // 视图的新根布局：摘要头在上，投影占满其余空间。
        body->setContentsMargins(0, 0, 0, 0);
        body->setSpacing(0);
        // 卡片视图标记：位于主工作区窗口时，摘要头与卡片画布据此改用主工作区数据面色（取色时实时判断所属窗口）。
        // 必须在创建摘要头与投影之前写入，二者首次套用主题时就能读到。
        view->setProperty(ks::ui::kDetailCardPaneProperty, true);

        // 4) 摘要头：初始没有对象，先隐藏，等页面写入摘要后再显示。
        const ks::ui::DetailSummaryHeaderStyle headerStyle = compact
            ? ks::ui::DetailSummaryHeaderStyle::Compact
            : ks::ui::DetailSummaryHeaderStyle::Standard; // 摘要头尺寸档位。
        QWidget* header = ks::ui::CreateDetailSummaryHeader(view, QString(), QString(), QIcon(), headerStyle);
        header->hide();
        auto* verdict = new VerdictLabel(header); // 判定文字放在摘要头最右侧。
        verdict->hide();
        if (auto* row = qobject_cast<QHBoxLayout*>(header->layout()))
        {
            row->addWidget(verdict, 0, Qt::AlignVCenter);
        }
        body->addWidget(header);

        // 5) 嵌入式投影：父控件就是视图本身，视图保持原身份与可见性，宿主绑定不受影响。
        QWidget* projection = ks::ui::CreateDetailFieldProjection(view, view, true);
        if (projection)
        {
            // 工具行与四周留白也铺投影自身的底色，与卡片画布连成一块，不露出页面底板。
            projection->setAttribute(Qt::WA_StyledBackground, true);
            if (QLayout* inner = projection->layout())
            {
                // 卡片紧贴画布左右边缘绘制，留白由投影外边距提供（详情窗口由正文边距提供）。
                if (compact)
                {
                    inner->setContentsMargins(12, 10, 12, 10);
                }
                else
                {
                    inner->setContentsMargins(16, 12, 16, 12);
                }
                auto* box = qobject_cast<QBoxLayout*>(inner); // 投影根布局：工具行 + 正文。
                if (box && compact && !view->property("ksword_complex_report_source").toBool())
                {
                    box->setSpacing(8);
                }
            }
            body->addWidget(projection, 1);
        }
        // 与共享详情框架约定：已投影的源不再被框架重复接管（投影构造时也会设置）。
        view->setProperty("ksword_detail_projection_source", true);

        parts.header = header;
        parts.verdict = verdict;
        parts.projection = projection;
        return parts;
    }

    // ApplySummary 作用：把对象摘要写入一处卡片视图的摘要头；标题为空时隐藏整个摘要头。
    // 调用方式：控制器更新摘要、创建镜像时调用；内容未变化的部分不重写控件。
    void ApplySummary(const CardPaneParts& parts, const ks::ui::DetailCardSummary& summary)
    {
        if (!parts.header)
        {
            return;
        }
        ks::ui::UpdateDetailSummaryHeader(parts.header, summary.title, summary.subtitle, summary.icon);
        if (parts.verdict)
        {
            parts.verdict->setVerdict(summary.verdictText, summary.verdictLevel);
        }
        const bool hideHeader = summary.title.isEmpty(); // 没有对象（如未选中行）时不显示空摘要头。
        if (parts.header->isHidden() != hideHeader)
        {
            parts.header->setVisible(!hideHeader);
        }
    }

    // ScrollCardsToTop 作用：把一处卡片视图的正文滚回顶部。
    // 调用方式：对象身份变化时调用；投影在 document-only 模式下不会自行重置滚动位置。
    void ScrollCardsToTop(const CardPaneParts& parts)
    {
        if (!parts.projection)
        {
            return;
        }
        // 投影的正文滚动区是它的直接子控件；嵌入外部滚动区的投影没有自己的滚动区。
        auto* scroll = parts.projection->findChild<QScrollArea*>(QString(), Qt::FindDirectChildrenOnly);
        if (scroll && scroll->verticalScrollBar()->value() != 0)
        {
            scroll->verticalScrollBar()->setValue(0);
        }
    }

    // ============================================================
    // DetailCardPaneController
    // 作用：挂在原视图上的卡片控制器（原视图的子 QObject，随原视图销毁）。
    // - 保存原视图的摘要头部件、当前摘要与全部镜像；
    // - 原视图 documentChanged 时把同一份规范文档交给每个镜像；
    // - 摘要更新时同步写入原视图与全部镜像的摘要头；换对象时每一处摘要头暂缓，
    //   等该处投影把新文档显示到卡片上（投影公布已接纳的文档代次）再与卡片一起切换并滚回顶部。
    // 调用方式：只由本文件的公开函数创建与访问。
    // ============================================================
    class DetailCardPaneController final : public QObject
    {
    public:
        // 输入原视图、外观选项与已安装的部件；控制器成为原视图的子对象。
        DetailCardPaneController(ks::ui::StructuredFieldView* source,
            const ks::ui::DetailCardPaneOptions& options,
            const CardPaneParts& parts)
            : QObject(source)
            , m_source(source)
            , m_options(options)
            , m_parts(parts)
        {
            setObjectName(QLatin1String(kControllerObjectName));
            // 观察原视图投影公布的文档代次，新文档显示到卡片上时切换暂缓的摘要头。
            watchProjection(m_parts);
            // 文档每个事件轮最多通知一次；镜像只接收隐式共享的同一份节点，不复制数据。
            connect(source, &ks::ui::StructuredFieldView::documentChanged, this, [this]()
            {
                syncMirrorDocuments();
            });
        }

        // setSummary 作用：更新原视图与全部镜像的摘要头。
        // - 同一对象（周期刷新、图标提取完成）立即写入，不改变阅读位置；
        // - 换了对象时，卡片已显示当前文档的那一处立即切换并滚回顶部；
        //   卡片仍是旧文档的那一处暂缓，等投影显示新文档时与卡片一起切换，避免摘要头与卡片短暂对不上。
        // 传入：summary 为页面给出的摘要（title 为空表示没有对象）。
        void setSummary(const ks::ui::DetailCardSummary& summary)
        {
            const bool identityChanged = !m_hasSummary
                || summary.identityKey != m_summary.identityKey; // 换了对象才重置阅读位置。
            m_summary = summary;
            m_hasSummary = true;
            pruneMirrors();
            updateParts(m_parts, identityChanged);
            for (CardPaneParts& mirror : m_mirrors)
            {
                updateParts(mirror, identityChanged);
            }
        }

        // createMirror 作用：为另一个窗口创建同一详情的镜像（摘要头 + 卡片投影）。
        // 传入：mirrorParent 为镜像父控件。返回：镜像字段视图（镜像根控件）。
        QWidget* createMirror(QWidget* mirrorParent)
        {
            auto* mirror = new ks::ui::StructuredFieldView(mirrorParent); // 镜像自己的规范文档持有者。
            mirror->setObjectName(QLatin1String(kMirrorObjectName));
            // 先安装成 document-only，再写入文档，避免为即将删除的旧树先构建一遍。
            const CardPaneParts parts = InstallCardLayout(mirror, m_options.compactHeader); // 镜像的摘要头与投影。
            if (m_source)
            {
                mirror->setDocument(m_source->document());
            }
            watchProjection(parts);
            pruneMirrors();
            m_mirrors.append(parts);
            if (m_hasSummary)
            {
                // 新镜像的卡片还没显示任何文档：按换了对象处理，摘要头与第一批卡片一起出现。
                updateParts(m_mirrors.last(), true);
            }
            return mirror;
        }

    protected:
        // eventFilter 作用：接收各处投影的属性变化事件；投影公布新的文档代次时切换暂缓的摘要头。
        // 传入：watched 为被观察的投影；event 为当前事件。返回：始终交给默认处理，不拦截事件。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (event->type() == QEvent::DynamicPropertyChange
                && static_cast<QDynamicPropertyChangeEvent*>(event)->propertyName()
                    == ks::ui::kDetailProjectionRevisionProperty)
            {
                flushPendingSummaries();
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        // watchProjection 作用：观察一处卡片视图的投影；投影销毁时 Qt 自动移除观察。
        // 传入：parts 为刚安装的卡片部件；投影创建失败时不观察。
        void watchProjection(const CardPaneParts& parts)
        {
            if (parts.projection)
            {
                parts.projection->installEventFilter(this);
            }
        }

        // showsCurrentDocument 作用：判断一处卡片视图的卡片是否已经显示原视图当前的规范文档。
        // 规则：投影公布的代次等于该处字段视图的当前代次，且（镜像）该处文档与原视图文档相同。
        // 传入：parts 为一处卡片部件。返回：true 表示可以立即写入摘要头；没有可等待的投影时也返回 true。
        bool showsCurrentDocument(const CardPaneParts& parts) const
        {
            if (!parts.view || !parts.projection || !m_source)
            {
                return true;
            }
            // 复杂报告正文不经过卡片快照，不公布代次，没有可等待的时机。
            if (parts.view->property("ksword_complex_report_source").toBool())
            {
                return true;
            }
            const QVariant shownRevision =
                parts.projection->property(ks::ui::kDetailProjectionRevisionProperty); // 投影已显示的文档代次。
            if (!shownRevision.isValid() || shownRevision.toULongLong() != parts.view->documentRevision())
            {
                return false;
            }
            // 镜像的文档在原视图通知后才同步；两份文档隐式共享时比较只需比对数据指针。
            return parts.view == m_source || parts.view->document() == m_source->document();
        }

        // updateParts 作用：把当前摘要写入一处卡片视图，或在卡片尚未显示新文档时暂缓。
        // 传入：parts 为一处卡片部件（暂缓状态写回其中）；identityChanged 表示这次摘要换了对象。
        void updateParts(CardPaneParts& parts, bool identityChanged)
        {
            if (identityChanged)
            {
                parts.summaryPending = true;
            }
            if (parts.summaryPending && !showsCurrentDocument(parts))
            {
                // 仍是旧文档的卡片保留旧摘要头；同一对象的后续更新也继续等待，只更新待写入的摘要。
                return;
            }
            const bool switchedObject = parts.summaryPending; // 这次写入是否完成了一次对象切换。
            parts.summaryPending = false;
            ApplySummary(parts, m_summary);
            if (switchedObject)
            {
                ScrollCardsToTop(parts);
            }
        }

        // flushPendingSummaries 作用：逐处检查暂缓的摘要头，卡片已显示新文档的那一处立即切换。
        // 调用方式：投影公布新代次、镜像同步文档之后调用。
        void flushPendingSummaries()
        {
            if (!m_hasSummary)
            {
                return;
            }
            pruneMirrors();
            if (m_parts.summaryPending)
            {
                updateParts(m_parts, false);
            }
            for (CardPaneParts& mirror : m_mirrors)
            {
                if (mirror.summaryPending)
                {
                    updateParts(mirror, false);
                }
            }
        }

        // syncMirrorDocuments 作用：把原视图当前的规范文档交给每个仍存在的镜像。
        void syncMirrorDocuments()
        {
            pruneMirrors();
            if (!m_source)
            {
                return;
            }
            for (const CardPaneParts& mirror : m_mirrors)
            {
                if (mirror.view)
                {
                    mirror.view->setDocument(m_source->document());
                }
            }
            // 镜像文档与原视图相同、没有产生新代次时，投影不会再次公布，这里补查一次暂缓的摘要头。
            flushPendingSummaries();
        }

        // pruneMirrors 作用：移除已被销毁的镜像，镜像销毁即自动解除同步。
        void pruneMirrors()
        {
            for (qsizetype index = m_mirrors.size() - 1; index >= 0; --index)
            {
                if (!m_mirrors.at(index).view)
                {
                    m_mirrors.removeAt(index);
                }
            }
        }

        QPointer<ks::ui::StructuredFieldView> m_source; // 原视图：规范文档、搜索、复制、导出的唯一来源。
        ks::ui::DetailCardPaneOptions m_options;        // 安装时的外观选项，镜像沿用同一选项。
        CardPaneParts m_parts;                          // 原视图的摘要头与投影部件（含暂缓状态）。
        ks::ui::DetailCardSummary m_summary;            // 最近一次收到的摘要；暂缓的摘要头切换时写入它。
        bool m_hasSummary = false;                      // 是否已经收到过摘要（区分首次写入与身份变化）。
        QVector<CardPaneParts> m_mirrors;               // 全部镜像的部件；镜像销毁后由弱指针识别并移除。
    };

    // ControllerFor 作用：取回原视图上的卡片控制器；未安装时返回 nullptr。
    // 说明：控制器类没有 Q_OBJECT，不能用 findChild<控制器*> 按类型查找，改为按 objectName 查找后 dynamic_cast。
    DetailCardPaneController* ControllerFor(const ks::ui::StructuredFieldView* source)
    {
        if (!source)
        {
            return nullptr;
        }
        QObject* object = source->findChild<QObject*>(QLatin1String(kControllerObjectName),
            Qt::FindDirectChildrenOnly); // 同名直接子对象，必须再确认真实类型。
        return dynamic_cast<DetailCardPaneController*>(object);
    }
}

namespace ks::ui
{
    // InstallDetailCardPane 作用：把 source 原地改成“摘要头 + 分组卡片”（契约见 DetailCardPane.h）。
    // 调用方式：页面登记 DetailLayoutHost 之后调用一次；已安装或 source 已被重挂进其它投影时返回 false。
    // 传入：source 为列表页详情字段视图；options 为外观选项。返回：true 表示本次完成安装。
    bool InstallDetailCardPane(StructuredFieldView* source, const DetailCardPaneOptions& options)
    {
        if (!source || ControllerFor(source))
        {
            return false;
        }
        // 源视图已被其它路径重挂进投影内部（非嵌入式投影）时，不能再原地安装，否则会形成父子环。
        QWidget* parent = source->parentWidget(); // 源视图当前的父控件（通常是分隔器）。
        if (source->property("ksword_detail_projection_source").toBool()
            && parent
            && parent->property("ksword_detail_projection").toBool())
        {
            return false;
        }
        const CardPaneParts parts = InstallCardLayout(source, options.compactHeader); // 原视图的摘要头与投影。
        new DetailCardPaneController(source, options, parts); // 控制器归原视图所有，随原视图销毁。
        return true;
    }

    // HasDetailCardPane 作用：判断 source 是否已经安装卡片视图（右侧详情面板据此选择卡片镜像）。
    // 调用方式：任意时刻调用。传入：source 可为空。返回：已安装时为 true。
    bool HasDetailCardPane(const StructuredFieldView* source)
    {
        return ControllerFor(source) != nullptr;
    }

    // SetDetailCardSummary 作用：更新 source 及其全部镜像的摘要头；未安装卡片视图时不做任何事。
    // 调用方式：页面每次刷新详情时调用，换对象时先 setDocument 再调用，摘要头才能与新卡片同时切换。
    // 传入：source 为原视图；summary.title 为空表示没有对象（摘要头隐藏）。无返回值。
    void SetDetailCardSummary(StructuredFieldView* source, const DetailCardSummary& summary)
    {
        if (DetailCardPaneController* controller = ControllerFor(source)) // controller：source 上的卡片控制器。
        {
            controller->setSummary(summary);
        }
    }

    // CreateDetailCardMirror 作用：为另一个窗口创建同一详情的镜像（契约见 DetailCardPane.h）。
    // 调用方式：右侧详情面板首次显示前调用；镜像随 source 的文档与摘要同步，销毁即解除同步。
    // 传入：source 为已安装卡片视图的原视图；parent 为镜像父控件。返回：镜像根控件，未安装时为 nullptr。
    QWidget* CreateDetailCardMirror(StructuredFieldView* source, QWidget* parent)
    {
        DetailCardPaneController* controller = ControllerFor(source); // 未安装卡片视图时为空。
        if (!controller)
        {
            return nullptr;
        }
        return controller->createMirror(parent);
    }
}
