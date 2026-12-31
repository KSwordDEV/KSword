// 详情卡片宽度/滚动回归：运行真实投影与分栏实现，检查静止收敛和字段裁切。
#include "UI/DetailCardPane.h"
#include "UI/DetailPresentation.h"
#include "UI/StructuredFieldView.h"
#include "UI/ThemeBinding.h"
#include "UI/DetailFieldProjectionWidgets.h"
#include "UI/MainSurfaceStyle.h"
#include "theme.h"
#include <QApplication>
#include <QDir>
#include <QEventLoop>
#include <QFontDatabase>
#include <QLabel>
#include <QLayout>
#include <QLineEdit>
#include <QPaintEvent>
#include <QScrollArea>
#include <QScrollBar>
#include <QTextDocument>
#include <QThreadPool>
#include <QTimer>
#include <QVBoxLayout>
#include <cstdio>

namespace
{
    int failures = 0; // 累计失败数量，交给进程退出码报告。
    int checks = 0; // 已执行断言数量。

    // 输入被测投影；记录其可见子树的空闲绘制和布局，区分几何稳定与后台仍在抖动。
    class IdleEvents final : public QObject
    {
    public:
        explicit IdleEvents(QWidget* projection) : m_projection(projection) {}
        int layouts = 0; // 当前采样期内已收到的布局请求。
        int paints = 0; // 当前采样期内已收到的绘制事件。
        QMap<QString, int> paintedWidgets; // 诊断重绘来源，区分输入光标与字段卡片。
    protected:
        // 输入Qt事件接收者与事件；只计数被测子树，返回false保持原生分发。
        bool eventFilter(QObject* target, QEvent* event) override
        {
            auto* widget = qobject_cast<QWidget*>(target); // 只观察当前投影中的真实窗口控件。
            if (widget && (widget == m_projection || m_projection->isAncestorOf(widget)))
            {
                layouts += event->type() == QEvent::LayoutRequest;
                paints += event->type() == QEvent::Paint;
                if (event->type() == QEvent::Paint)
                    ++paintedWidgets[QString::fromLatin1(widget->metaObject()->className())
                        + QLatin1Char(':') + widget->objectName()
                        + (qobject_cast<QLabel*>(widget) ? QLatin1Char(':') + qobject_cast<QLabel*>(widget)->text() : QString())];
            }
            return false;
        }
    private:
        QWidget* m_projection; // 生命周期由main中的窗口覆盖本观察器。
    };

    // 只在动态滚动采样时观察原生事件，不调用grab/render或主动请求重绘。
    class ScrollPaintEvents final : public QObject
    {
    public:
        explicit ScrollPaintEvents(QWidget* projection) : m_projection(projection) {}
        bool active = false; // 只在连续滚动区间启用，排除构造/缩放的正常绘制。
        int layouts = 0; // 滚动导致的布局请求总数。
        int cardResizes = 0, cardMoves = 0; // 卡片自身移动/缩放，不包括正文原生滚动。
        int cardPaints = 0, broadCardPaints = 0; // 卡片绘制数及覆盖视口80%以上的绘制数。
        int shows = 0, hides = 0, styles = 0; // 字段可见性和样式变化次数。
        // 无输入输出；开始同一宽度的新一组动态采样。
        void reset()
        {
            layouts = cardResizes = cardMoves = cardPaints = broadCardPaints = shows = hides = styles = 0;
        }
    protected:
        bool eventFilter(QObject* target, QEvent* event) override
        {
            auto* widget = qobject_cast<QWidget*>(target); // 事件实际接收者，不遍历控件树。
            if (!active || !widget || !m_projection->isAncestorOf(widget)) return false;
            layouts += event->type() == QEvent::LayoutRequest;
            shows += event->type() == QEvent::Show;
            hides += event->type() == QEvent::Hide;
            styles += event->type() == QEvent::StyleChange;
            if (widget->property("ksword_detail_card").toBool())
            {
                cardResizes += event->type() == QEvent::Resize;
                cardMoves += event->type() == QEvent::Move;
                if (event->type() == QEvent::Paint)
                {
                    ++cardPaints;
                    auto* viewport = m_projection->findChild<QScrollArea*>()->viewport(); // 统一绘制面积的参照系。
                    const QRegion region = static_cast<QPaintEvent*>(event)->region().translated(widget->mapTo(viewport, QPoint()))
                        .intersected(viewport->rect());
                    qint64 area = 0; // 裁到视口后的实际脏区面积，不使用巨大逻辑卡片的总面积。
                    for (const QRect& rect : region) area += qint64(rect.width()) * rect.height();
                    broadCardPaints += area * 10 >= qint64(viewport->width()) * viewport->height() * 8;
                }
            }
            return false;
        }
    private:
        QWidget* m_projection; // main持有的被测投影，寿命覆盖本观察器。
    };

    // 输入断言结果与描述；失败时输出说明，不中断其它宽度检查。
    void check(bool passed, const char* description)
    {
        ++checks;
        if (!passed)
        {
            ++failures;
            std::fprintf(stderr, "FAIL %s\n", description);
        }
    }

    // 输入需要运行的毫秒数；让原生布局、异步投影和分片任务自然运行。
    void settle(int milliseconds)
    {
        QEventLoop loop; // 只服务测试的有限事件循环。
        QTimer::singleShot(milliseconds, &loop, &QEventLoop::quit);
        loop.exec();
    }

    // 输入实际投影；返回所有可见字段几何，便于发现静止时重复重排。
    QString geometrySnapshot(QWidget* projection)
    {
        QString result; // 按字段身份记录矩形，而非依赖临时控件地址。
        for (QLabel* label : projection->findChildren<QLabel*>())
        {
            if (!label->isVisible())
            {
                continue;
            }
            const QRect bounds(label->mapTo(projection, QPoint()), label->size()); // 投影内统一坐标。
            result += label->text() + QStringLiteral("=%1,%2,%3,%4;")
                .arg(bounds.x()).arg(bounds.y()).arg(bounds.width()).arg(bounds.height());
        }
        return result;
    }

    // 输入投影；以字段身份记录视口中央实际可见值的正文坐标，便于比较连续滚动中的跳动。
    QMap<QString, QRect> visibleValueGeometry(QWidget* projection)
    {
        QMap<QString, QRect> result; // 字段身份到不受原生滚动平移影响的正文坐标。
        auto* scroll = projection->findChild<QScrollArea*>(); // 被测正文及唯一视口。
        const QRect interior = scroll->viewport()->rect().adjusted(0, 30, 0, -30); // 排除正常进入/离开视口的边缘文字。
        for (QLabel* label : projection->findChildren<QLabel*>())
        {
            if (!label->isVisible() || !label->property("ksword_detail_field_value").toBool())
            {
                continue;
            }
            const QRect visible(label->mapTo(scroll->viewport(), QPoint()), label->size()); // 当前视口中的真实字段矩形。
            if (!interior.contains(visible))
            {
                continue;
            }
            const QString identity = QStringLiteral("%1:%2")
                .arg(label->property("ksword_card_section").toInt())
                .arg(label->property("ksword_card_field").toInt()); // 不依赖回收后变化的控件地址。
            result.insert(identity, QRect(label->mapTo(scroll->widget(), QPoint()), label->size()));
            label->setObjectName(identity); // 失败诊断只按稳定字段身份查找当前真实控件。
        }
        return result;
    }

    // 输入字段和正文；返回本轮祖先几何及布局高度，供连续帧前后对照，不参与布局。
    QString hostSnapshot(QWidget* field, QWidget* body)
    {
        QString result; // 从字段到虚拟卡片的每层局部位置。
        for (QWidget* host = field; host && host != body; host = host->parentWidget())
        {
            const QRect rect = host->geometry(); // 当前宿主在其父级中的实际矩形。
            result += QStringLiteral(" [%1 %2,%3,%4,%5 hint=%6 hfw=%7]")
                .arg(QString::fromLatin1(host->metaObject()->className()))
                .arg(rect.x()).arg(rect.y()).arg(rect.width()).arg(rect.height())
                .arg(host->sizeHint().height()).arg(host->heightForWidth(host->width()));
            if (host->layout())
            {
                // 记录前几个布局项，区分前缀占位、原生行距与外卡片偏移。
                for (int itemIndex = 0; itemIndex < qMin(3, host->layout()->count()); ++itemIndex)
                {
                    const auto* item = host->layout()->itemAt(itemIndex); // 首个占位或文字行。
                    result += QStringLiteral(" item%1:y%2,h%3,hint%4")
                        .arg(itemIndex).arg(item->geometry().y()).arg(item->geometry().height()).arg(item->sizeHint().height());
                }
            }
        }
        return result;
    }

    // 输入投影；核对视口内的字段文字不被自身高度截断，也不与其它行重叠。
    void checkRows(QWidget* projection)
    {
        QVector<QRect> values; // 比较名称和值的矩形，正常同行的两块文字也不应重叠。
        QScrollArea* scroll = projection->findChild<QScrollArea*>(); // 实际正文滚动区。
        for (QLabel* label : projection->findChildren<QLabel*>())
        {
            if (!label->isVisible() || (!label->property("ksword_detail_field_value").toBool()
                && !label->property("ksword_detail_field_label").toBool()))
            {
                continue;
            }
            const QRect bounds(label->mapTo(scroll->viewport(), QPoint()), label->size()); // 视口内位置。
            if (!bounds.intersects(scroll->viewport()->rect()))
            {
                continue;
            }
            // 独立测量器，不继承被测控件的固定高度，避免断言自证；
            // 换行规则与生产值标签相同（词边界优先，放不下时任意位置断开）。
            ks::ui::detail_cards::ValueLabel natural(nullptr);
            natural.setFont(label->font());
            natural.setWordWrap(true);
            natural.setTextFormat(Qt::PlainText);
            natural.setTextInteractionFlags(label->textInteractionFlags());
            natural.setText(label->text());
            const int needed = label->property("ksword_detail_field_label").toBool()
                ? qMax(label->fontMetrics().height(), label->fontMetrics().boundingRect(
                    QRect(0, 0, label->width(), 1000000), Qt::TextWordWrap | Qt::TextWrapAnywhere, label->text()).height())
                : qMax(natural.fontMetrics().height(), natural.heightForWidth(label->width())); // 无旧约束的文字高度。
            if (label->height() < needed)
            {
                std::fprintf(stderr, "CLIPPED width=%d text=%s actual=%d needed=%d\n",
                    projection->width(), qPrintable(label->text()), label->height(), needed);
            }
            check(label->height() >= needed, "visible field text is clipped");
            if (label->property("ksword_detail_field_value").toBool())
            {
                // 窄宽度下无空格的长值必须在标签宽度内换行：内部文档最宽一行不得超出可用宽度。
                (void)label->heightForWidth(label->width()); // 让生产标签完成本轮排版并套用换行规则。
                const auto* valueDocument = label->findChild<QTextDocument*>(); // 生产标签的内部文档。
                const bool fits = !valueDocument
                    || valueDocument->idealWidth() <= label->contentsRect().width() + 1; // 最宽一行在可用宽度内。
                if (!fits)
                {
                    std::fprintf(stderr, "OVERFLOW width=%d text=%s ideal=%.1f available=%d\n",
                        projection->width(), qPrintable(label->text()), valueDocument->idealWidth(),
                        label->contentsRect().width());
                }
                check(fits, "visible value text overflows its width");
            }
            // 自身高度足够仍可能被上层表单/虚拟卡片截断；视口裁剪则属于正常滚动。
            for (QWidget* ancestor = label->parentWidget(); ancestor && ancestor != scroll->widget();
                ancestor = ancestor->parentWidget())
            {
                const int top = label->mapTo(ancestor, QPoint()).y(); // 在当前祖先中的完整文字范围。
                check(top >= 0 && top + label->height() <= ancestor->height(), "field is clipped by its layout host");
            }
            for (const QRect& previous : values)
            {
                if (previous.intersects(bounds))
                    std::fprintf(stderr, "OVERLAP width=%d text=%s rect=%d,%d,%d,%d previous=%d,%d,%d,%d\n",
                        projection->width(), qPrintable(label->text()), bounds.x(), bounds.y(), bounds.width(), bounds.height(),
                        previous.x(), previous.y(), previous.width(), previous.height());
                check(!previous.intersects(bounds), "visible value rows overlap");
            }
            values.append(bounds);
        }
    }

    // 输入卡片详情根控件；返回其中的全宽摘要头，找不到时返回 nullptr。
    QWidget* findSummaryHeader(QWidget* root)
    {
        if (!root)
        {
            return nullptr;
        }
        for (QWidget* child : root->findChildren<QWidget*>())
        {
            if (child->property("ksword_detail_header").toBool())
            {
                return child;
            }
        }
        return nullptr;
    }

    // 输入摘要头中的文字标签；返回其内部文档最宽一行是否在标签可用宽度内。
    bool labelTextFits(QLabel* label)
    {
        if (!label)
        {
            return false;
        }
        (void)label->heightForWidth(label->width()); // 让生产标签完成本轮排版并套用换行规则。
        const auto* labelDocument = label->findChild<QTextDocument*>(); // 可选中标签的内部文档。
        return !labelDocument || labelDocument->idealWidth() <= label->contentsRect().width() + 1;
    }
}

// 无额外输入；构造与令牌快照同形的80字段，输出宽度/滚动收敛回归结果。
int main(int argc, char** argv)
{
    QApplication application(argc, argv); // 真实Qt布局和字体度量所需的应用。
    // 静止采样排除输入光标的周期闪动；仍完整统计搜索栏、背景和字段的真实绘制事件。
    application.setCursorFlashTime(0);
    const QString fontPath = qEnvironmentVariable("WINDIR", QStringLiteral("C:/Windows"))
        + QStringLiteral("/Fonts/msyh.ttc"); // offscreen不枚举Windows字体，显式装入生产中文字体。
    const int fontId = QFontDatabase::addApplicationFont(fontPath); // 当前进程注册的真实字体身份。
    check(fontId >= 0, "Windows UI font is available");
    application.setFont(QFont(QStringLiteral("Microsoft YaHei UI"), 10));
    const QDir evidence(argc > 1 ? QString::fromLocal8Bit(argv[1]) : QDir::tempPath()); // 可选首参数指定截图输出目录。
    QWidget window; // 模拟共享投影所在的正文区域。
    auto* layout = new QVBoxLayout(&window); // 正文零额外留白。
    layout->setContentsMargins(0, 0, 0, 0);
    auto* source = new ks::ui::StructuredFieldView(&window); // 唯一规范文档源。
    ks::ui::FieldDocument document; // 长字段名、原始字节、短失败信息混排。
    document.section(QStringLiteral("All TokenInformationClass Snapshot"));
    const QStringList names = {QStringLiteral("TokenUser"), QStringLiteral("TokenGroups"),
        QStringLiteral("TokenRestrictedDeviceClaimAttributes"), QStringLiteral("TokenAppContainerNumber"),
        QStringLiteral("TokenSecurityAttributes"), QStringLiteral("TokenIsLessPrivilegedAppContainer")}; // 长短名称混排触发实际标签列宽调整。
    for (int index = 1; index <= 80; ++index)
    {
        // 实际快照既有24字节预览，也有4字节值和查询失败；不能用同长度文本代替。
        const QString value = index > 51 ? QStringLiteral("queryFailed(87)")
            : index % 3 ? QStringLiteral("size=1640, raw=88 30 10 5F 6E 02 00 00 38 32 10 5F 6E 02 00 00 38 32 10 5F 6E 02 00 00 ...")
                        : QStringLiteral("size=4, raw=00 00 00 00"); // 当前字段的原始预览。
        document.field(QStringLiteral("[%1] %2").arg(index).arg(names.at((index - 1) % names.size())), value);
    }
    source->setDocument(document);
    QWidget* projection = ks::ui::CreateDetailFieldProjection(source, &window); // 被测真实共享实现。
    IdleEvents idleEvents(projection); // 只用于静止采样，不参与生产布局。
    application.installEventFilter(&idleEvents);
    layout->addWidget(projection);
    window.resize(916, 570);
    window.show();
    const bool scrollPaintOnly = application.arguments().contains(QStringLiteral("--scroll-paint-only")); // 快速对照仅跑动态区间。
    ScrollPaintEvents scrollPaint(projection); // 真实事件诊断，不调用grab强制绘制。
    application.installEventFilter(&scrollPaint);

    // 围绕单/双列临界点以及截图宽度往返，避免只验证初次布局；360/340/320 对应右侧详情面板的窄宽度。
    if (!scrollPaintOnly)
    for (int width : {916, 670, 666, 665, 664, 663, 662, 661, 660, 659, 658, 650, 648, 644, 800, 920, 1100, 480, 360, 340, 320, 916})
    {
        window.resize(width, 570);
        settle(350);
        auto* scroll = projection->findChild<QScrollArea*>(); // 每轮重新取得当前正文宿主。
        for (int position : {0, scroll->verticalScrollBar()->maximum() / 3, scroll->verticalScrollBar()->maximum()})
        {
            scroll->verticalScrollBar()->setValue(position);
            settle(250);
            QString previous = geometrySnapshot(projection); // 静止后应保持稳定的首份几何。
            int changes = 0; // 观察窗口内几何变化次数。
            idleEvents.layouts = 0;
            idleEvents.paints = 0;
            idleEvents.paintedWidgets.clear();
            for (int sample = 0; sample < 5; ++sample)
            {
                settle(30);
                const QString current = geometrySnapshot(projection); // 当前事件轮结束后的字段几何。
                changes += current != previous;
                previous = current;
            }
            std::printf("WIDTH=%d SCROLL=%d CHANGES=%d\n", width, position, changes);
            if (idleEvents.paints)
                std::fprintf(stderr, "IDLE width=%d scroll=%d layouts=%d paints=%d widgets=%s\n", width, position,
                    idleEvents.layouts, idleEvents.paints, qPrintable(idleEvents.paintedWidgets.keys().join(QLatin1Char('|'))));
            check(changes == 0, "stationary card geometry does not converge");
            check(idleEvents.layouts == 0, "stationary projection keeps requesting layout");
            check(idleEvents.paints == 0, "stationary projection keeps repainting");
            checkRows(projection);
            if (position == 0)
            {
                projection->grab().save(evidence.filePath(QStringLiteral("width-%1.png").arg(width)));
            }
        }
    }
    // 连续小步滚动时，仍在视口中央的同一字段应只随原生滚动平移，不能改变列宽或正文位置。
    int scrollJumps = 0; // 滚动窗口变化引起的可见字段重新排版数量。
    for (int width : {916, 665, 650, 480})
    {
        window.resize(width, 570);
        auto* scroll = projection->findChild<QScrollArea*>(); // 本轮唯一正文滚动区。
        scroll->verticalScrollBar()->setValue(0);
        settle(400);
        std::printf("SCROLL_CANVAS width=%d opaque=%d autofill=%d styled=%d\n", width,
            scroll->widget()->testAttribute(Qt::WA_OpaquePaintEvent), scroll->widget()->autoFillBackground(),
            scroll->widget()->testAttribute(Qt::WA_StyledBackground));
        QMap<QString, QRect> previous = visibleValueGeometry(projection); // 上一帧仍在视口中央的字段。
        QMap<QString, QString> previousHosts; // 上一帧宿主链，定位正文坐标变化来自哪一层。
        const int jumpsBeforeWidth = scrollJumps; // 区分各个窗口宽度的失败范围。
        scrollPaint.reset();
        scrollPaint.active = true;
        for (int direction : {1, -1})
        {
            for (int frame = 0; frame < 80; ++frame)
            {
                scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->value() + direction * 19);
                settle(16);
                const auto current = visibleValueGeometry(projection); // 本轮16毫秒事件分发后的几何。
                for (auto entry = current.cbegin(); entry != current.cend(); ++entry)
                {
                    const auto before = previous.constFind(entry.key()); // 同一字段在上一帧的正文位置。
                    if (before != previous.cend() && before.value() != entry.value())
                    {
                        if (scrollJumps - jumpsBeforeWidth < 2)
                        {
                            std::fprintf(stderr, "SCROLL_JUMP width=%d field=%s old=%d,%d,%d,%d new=%d,%d,%d,%d\n",
                                width, qPrintable(entry.key()), before->x(), before->y(), before->width(), before->height(),
                                entry->x(), entry->y(), entry->width(), entry->height());
                            auto* field = projection->findChild<QLabel*>(entry.key()); // 同一字段的当前原生表单。
                            std::fprintf(stderr, "  BEFORE%s\n  AFTER%s\n",
                                qPrintable(previousHosts.value(entry.key())),
                                qPrintable(hostSnapshot(field, scroll->widget())));
                        }
                        ++scrollJumps;
                    }
                }
                previous = current;
                previousHosts.clear();
                for (auto entry = current.cbegin(); entry != current.cend(); ++entry)
                {
                    previousHosts.insert(entry.key(), hostSnapshot(projection->findChild<QLabel*>(entry.key()), scroll->widget()));
                }
            }
        }
        std::printf("SCROLL_WIDTH=%d JUMPS=%d\n", width, scrollJumps - jumpsBeforeWidth);
        scrollPaint.active = false;
        std::printf("SCROLL_PAINT width=%d layouts=%d card_resizes=%d card_moves=%d card_paints=%d broad_card_paints=%d shows=%d hides=%d styles=%d\n",
            width, scrollPaint.layouts, scrollPaint.cardResizes, scrollPaint.cardMoves, scrollPaint.cardPaints,
            scrollPaint.broadCardPaints, scrollPaint.shows, scrollPaint.hides, scrollPaint.styles);
        check(scrollPaint.cardResizes == 0 && scrollPaint.cardMoves == 0, "scroll resizes or moves the virtual card frame");
        check(scrollPaint.broadCardPaints < 40, "scroll repeatedly invalidates most of the viewport");

        // 已物化窗口内的1px往返不应再清空表单或触发大面积绘制；排除窗口边缘补行。
        scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->maximum() / 2);
        settle(180);
        scrollPaint.reset();
        scrollPaint.active = true;
        for (int frame = 0; frame < 20; ++frame)
        {
            scroll->verticalScrollBar()->setValue(scroll->verticalScrollBar()->value() + (frame % 2 ? -1 : 1));
            settle(16);
        }
        scrollPaint.active = false;
        std::printf("SCROLL_REUSE width=%d layouts=%d broad_card_paints=%d styles=%d\n", width,
            scrollPaint.layouts, scrollPaint.broadCardPaints, scrollPaint.styles);
        check(scrollPaint.layouts == 0 && scrollPaint.styles == 0, "cached scrolling rebuilds layout or styles");
        check(scrollPaint.broadCardPaints == 0, "cached scrolling clears most of the viewport");
    }
    std::printf("CONTINUOUS_SCROLL_JUMPS=%d\n", scrollJumps);
    check(scrollJumps == 0, "continuous scrolling changes visible field layout");
    if (scrollPaintOnly)
    {
        QThreadPool::globalInstance()->waitForDone();
        return failures ? 1 : 0;
    }

    // 搜索必须保留规范文档，同时能从孤立短结果恢复到完整长字段布局。
    auto* search = projection->findChild<QLineEdit*>(); // 复用生产搜索框，触发真实异步过滤。
    check(search != nullptr, "canonical search control is present");
    // 选区使字段越过物化窗口后仍保活；返回原位置和搜索恢复不能替换原控件。
    window.resize(665, 570);
    auto* selectionScroll = projection->findChild<QScrollArea*>(); // 使用同一个生产滚动区。
    selectionScroll->verticalScrollBar()->setValue(0);
    settle(400);
    QPointer<QLabel> selectedValue; // 弱指针检测误回收，不延长被测标签寿命。
    for (QLabel* label : projection->findChildren<QLabel*>())
        if (label->property("ksword_detail_field_value").toBool()
            && label->property("ksword_card_field").toInt() == 0) selectedValue = label;
    check(bool(selectedValue), "first field can be selected");
    if (selectedValue)
    {
        selectedValue->setSelection(0, 9);
        const QString selectedText = selectedValue->selectedText(); // 保留原始选区内容。
        const QPoint initialPosition = selectedValue->mapTo(selectionScroll->widget(), QPoint());
        selectionScroll->verticalScrollBar()->setValue(selectionScroll->verticalScrollBar()->maximum());
        settle(250);
        check(selectedValue && selectedValue->selectedText() == selectedText, "scrolling retires a selected value");
        search->setText(QStringLiteral("no-such-field"));
        settle(350);
        check(selectedValue && selectedValue->selectedText() == selectedText, "filtering destroys a selected value");
        search->clear();
        settle(350);
        selectionScroll->verticalScrollBar()->setValue(0);
        settle(250);
        check(selectedValue && selectedValue->selectedText() == selectedText, "returning replaces selected value");
        check(selectedValue && selectedValue->mapTo(selectionScroll->widget(), QPoint()) == initialPosition,
            "selected value does not return to its original position");
        if (selectedValue) selectedValue->setSelection(0, 0);
        checkRows(projection);
    }
    // 自绘画布只在实际alpha255时拥有opaque声明；热切换必须同步撤销和恢复。
    ks::ui::detail_cards::Canvas canvas(nullptr); // 检查生产类的实际属性，不模拟其判断。
    for (int alpha : {255, 192, 0, 255})
    {
        canvas.setCanvasColor(QColor(20, 30, 40, alpha));
        check(canvas.testAttribute(Qt::WA_OpaquePaintEvent) == (alpha == 255),
            "canvas opaque attribute does not match actual alpha");
    }
    for (int pointSize : {10, 14})
    {
        window.setFont(QFont(QStringLiteral("Microsoft YaHei UI"), pointSize));
        for (int width : {480, 665, 916})
        {
            window.resize(width, 570);
            for (const QString& query : {QStringLiteral("RestrictedDevice"), QStringLiteral("queryFailed"), QStringLiteral("no-such-field"), QString()})
            {
                search->setText(query);
                settle(400);
                const QString before = geometrySnapshot(projection); // 搜索和字体变化收敛后的几何。
                settle(150);
                check(before == geometrySnapshot(projection), "filtered card geometry does not converge");
                checkRows(projection);
                check(source->document().nodes.first().children.size() == 80, "search preserves canonical fields");
            }
        }
    }
    // 共享投影还用于短卡片、长附注及窄窗全宽字段；补充真实文档组合与深浅主题切换。
    ks::ui::FieldDocument mixed; // 多段文档仍由同一规范源搜索和导出。
    mixed.section(QStringLiteral("Object header / service dependency summary"));
    mixed.field(QStringLiteral("Address"), QStringLiteral("0xFFFF800012345678"));
    mixed.field(QStringLiteral("Type"), QStringLiteral("Token"));
    // 无空格的长路径与哈希：窄宽度下必须在值标签内任意位置换行，不能被右侧裁掉。
    const QString longPath = QStringLiteral(
        "C:\\Windows\\System32\\DriverStore\\FileRepository\\ksword_long_unbroken_package_amd64_0123456789abcdef\\svchost.exe");
    mixed.field(QStringLiteral("Image path"), longPath);
    mixed.field(QStringLiteral("SHA256"), QStringLiteral("E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855"));
    mixed.note(QStringLiteral("Evidence note: a complete full-width explanation with enough text to wrap over multiple lines. ").repeated(5));
    mixed.section(QStringLiteral("All TokenInformationClass Snapshot with a deliberately long heading to exercise title wrapping"));
    for (int index = 0; index < 24; ++index)
    {
        mixed.field(names.at(index % names.size()), QStringLiteral("size=4, raw=00 00 00 00"));
    }
    mixed.note(QStringLiteral("Full-width raw note: 00 01 02 03 04 05 06 07 08 09 0A 0B 0C 0D 0E 0F ").repeated(5));
    mixed.section(QStringLiteral("No fields"));
    mixed.note(QStringLiteral("Only a note is available."));
    source->setDocument(mixed);
    for (bool dark : {true, false})
    {
        KswordTheme::SetDarkModeEnabled(dark);
        QPalette palette = application.palette(); // 使用共享主题角色构造当前应用的真实调色板。
        palette.setColor(QPalette::Window, KswordTheme::WindowColor());
        palette.setColor(QPalette::Base, KswordTheme::SurfaceColor());
        palette.setColor(QPalette::Text, KswordTheme::TextPrimaryColor());
        palette.setColor(QPalette::WindowText, KswordTheme::TextPrimaryColor());
        palette.setColor(QPalette::ButtonText, KswordTheme::TextPrimaryColor());
        // 名称QSS读取placeholder-text；漏设此角色会把Windows默认浅色前景带入深色夹具。
        palette.setColor(QPalette::PlaceholderText, KswordTheme::TextSecondaryColor());
        application.setPalette(palette);
        ks::ui::RefreshWidgetThemeBindings();
        for (int width : {340, 480, 665, 916})
        {
            window.resize(width, 570);
            settle(400);
            auto* scroll = projection->findChild<QScrollArea*>(); // 此轮真实滚动容器。
            for (int position : {0, scroll->verticalScrollBar()->maximum() / 2, scroll->verticalScrollBar()->maximum()})
            {
                scroll->verticalScrollBar()->setValue(position);
                settle(180);
                checkRows(projection);
                for (QLabel* label : projection->findChildren<QLabel*>())
                {
                    if (label->isVisible() && label->property("ksword_detail_field_label").toBool())
                    {
                        // 校验最终QSS解析后的实际绘制前景，防止自绘名称绕过主题或夹具漏配角色。
                        check(KswordTheme::ContrastRatio(label->palette().color(label->foregroundRole()),
                            KswordTheme::SurfaceColor()) >= 4.5, "field name foreground contrast is insufficient");
                    }
                }
                const QString before = geometrySnapshot(projection); // 主题和跨卡片物化后的稳定正文。
                settle(80);
                check(before == geometrySnapshot(projection), "mixed document geometry is unstable");
            }
            projection->grab().save(evidence.filePath(QStringLiteral("mixed-%1-%2.png").arg(dark).arg(width)));
        }
    }
    window.hide();

    // 值标签在 setText 之后再改对齐或重建内部文本控件，仍保持任意位置换行，不退回按词换行。
    {
        const QString unbroken = QStringLiteral("0123456789ABCDEF").repeated(8); // 无任何换行机会的长值（如哈希）。
        ks::ui::detail_cards::ValueLabel wrapped(nullptr); // 被测值标签，与卡片字段值同样配置。
        wrapped.setWordWrap(true);
        wrapped.setTextFormat(Qt::PlainText);
        wrapped.setTextInteractionFlags(Qt::TextSelectableByMouse);
        wrapped.setText(unbroken);
        wrapped.resize(120, 40);
        const int expected = wrapped.heightForWidth(120); // 任意位置换行后的多行高度。
        check(expected > wrapped.fontMetrics().height() * 2, "unbroken value wraps anywhere");
        wrapped.setAlignment(Qt::AlignRight | Qt::AlignTop);
        check(wrapped.heightForWidth(120) == expected, "value label keeps anywhere wrap after an alignment change");
        wrapped.setTextInteractionFlags(Qt::NoTextInteraction);
        wrapped.setTextInteractionFlags(Qt::TextSelectableByMouse);
        check(wrapped.heightForWidth(120) == expected, "value label keeps anywhere wrap after its text control is rebuilt");
    }

    // 列表页卡片详情：安装后摘要头随标题显隐，镜像随原视图同步文档与摘要，换对象时卡片滚回顶部。
    QWidget paneWindow; // 模拟主窗口中的列表页详情区。
    auto* paneLayout = new QVBoxLayout(&paneWindow); // 详情区零留白根布局。
    paneLayout->setContentsMargins(0, 0, 0, 0);
    auto* paneSource = new ks::ui::StructuredFieldView(&paneWindow); // 列表页详情的规范文档源。
    paneLayout->addWidget(paneSource);
    paneSource->setDocument(document);
    check(ks::ui::InstallDetailCardPane(paneSource), "card pane installs on a plain field view");
    check(!ks::ui::InstallDetailCardPane(paneSource), "card pane installs only once");
    check(ks::ui::HasDetailCardPane(paneSource), "installed card pane is found again");
    check(!ks::ui::HasDetailCardPane(source), "plain projection is not reported as a card pane");
    check(paneSource->parentWidget() == &paneWindow, "card pane keeps the field view in its original parent");
    QWidget mirrorWindow; // 模拟主窗口右侧伸出的详情面板。
    mirrorWindow.setProperty("ksword_main_surface_hierarchy", true); // 与右侧详情面板相同的主工作区层级标记。
    auto* mirrorLayout = new QVBoxLayout(&mirrorWindow); // 面板正文零留白根布局。
    mirrorLayout->setContentsMargins(0, 0, 0, 0);
    QPointer<QWidget> mirrorRoot = ks::ui::CreateDetailCardMirror(paneSource, &mirrorWindow); // 被测镜像。
    check(bool(mirrorRoot), "card pane mirror is created");
    check(ks::ui::CreateDetailCardMirror(source, &mirrorWindow) == nullptr, "mirror requires an installed card pane");
    if (mirrorRoot)
    {
        mirrorLayout->addWidget(mirrorRoot);
    }
    paneWindow.resize(340, 520);
    mirrorWindow.resize(360, 520);
    paneWindow.show();
    mirrorWindow.show();
    settle(400);
    QWidget* paneHeader = findSummaryHeader(paneSource); // 原视图的摘要头。
    QWidget* mirrorHeader = findSummaryHeader(mirrorRoot); // 镜像的摘要头。
    check(paneHeader && !paneHeader->isVisible(), "empty summary hides the header");
    check(mirrorHeader && !mirrorHeader->isVisible(), "empty summary hides the mirror header");
    // 取色来源：普通窗口里的卡片视图沿用窗口底色；带主工作区层级标记的窗口里使用数据面色（与表格同层）。
    check(ks::ui::DetailCanvasColor(paneHeader) == KswordTheme::WindowColor(),
        "card pane outside the main surface keeps the window canvas");
    check(ks::ui::DetailCanvasColor(mirrorHeader) == ks::ui::MainWindowSurfaceColors().content,
        "card pane in a main-surface window uses the data surface");
    ks::ui::DetailCardSummary summary; // 与进程页同形的摘要：名称 · PID、映像路径、判定。
    summary.identityKey = QStringLiteral("p:1234");
    summary.title = QStringLiteral("svchost.exe  \u00B7  PID 1234");
    summary.subtitle = longPath;
    summary.verdictText = QStringLiteral("Suspicious");
    summary.verdictLevel = ks::ui::VerdictLevel::Suspicious;
    ks::ui::SetDetailCardSummary(paneSource, summary);
    settle(250);
    check(paneHeader && paneHeader->isVisible(), "summary title shows the header");
    check(mirrorHeader && mirrorHeader->isVisible(), "mirror header follows the summary");
    QLabel* mirrorTitle = mirrorHeader
        ? mirrorHeader->findChild<QLabel*>(QStringLiteral("ksword_detail_summary_title")) : nullptr; // 镜像标题。
    check(mirrorTitle && mirrorTitle->text() == summary.title, "mirror header shows the same title");
    QLabel* paneSubtitle = paneHeader
        ? paneHeader->findChild<QLabel*>(QStringLiteral("ksword_detail_summary_subtitle")) : nullptr; // 原视图副标题。
    check(paneSubtitle && paneSubtitle->isVisible(), "summary subtitle is shown");
    check(labelTextFits(paneSubtitle), "long subtitle overflows the summary header");
    QLabel* paneVerdict = paneHeader
        ? paneHeader->findChild<QLabel*>(QStringLiteral("ksword_detail_summary_verdict")) : nullptr; // 摘要头判定。
    check(paneVerdict && paneVerdict->isVisible() && paneVerdict->text() == summary.verdictText,
        "summary verdict is shown");

    // 同一对象的周期刷新保留阅读位置；换对象时原视图与镜像都滚回顶部。
    auto* paneScroll = paneSource->findChild<QScrollArea*>(); // 原视图卡片正文滚动区。
    auto* mirrorScroll = mirrorRoot ? mirrorRoot->findChild<QScrollArea*>() : nullptr; // 镜像卡片正文滚动区。
    check(paneScroll && mirrorScroll, "card pane and mirror own a card scroll area");
    if (paneScroll && mirrorScroll)
    {
        paneScroll->verticalScrollBar()->setValue(paneScroll->verticalScrollBar()->maximum());
        mirrorScroll->verticalScrollBar()->setValue(mirrorScroll->verticalScrollBar()->maximum());
        settle(200);
        check(paneScroll->verticalScrollBar()->value() > 0 && mirrorScroll->verticalScrollBar()->value() > 0,
            "card pane and mirror can scroll");
        ks::ui::SetDetailCardSummary(paneSource, summary);
        check(paneScroll->verticalScrollBar()->value() > 0, "same identity keeps the reading position");
        summary.identityKey = QStringLiteral("p:5678");
        summary.title = QStringLiteral("explorer.exe  \u00B7  PID 5678");
        ks::ui::SetDetailCardSummary(paneSource, summary);
        check(paneScroll->verticalScrollBar()->value() == 0, "identity change scrolls the card pane to the top");
        check(mirrorScroll->verticalScrollBar()->value() == 0, "identity change scrolls the mirror to the top");
    }

    // 镜像随原视图文档同步；换对象时两处摘要头各自等自己的卡片显示新文档后再切换；窄宽度下长值不被裁切。
    paneSource->setDocument(mixed);
    const QString previousTitle = summary.title; // 上一个对象（卡片仍在显示）的标题。
    summary.identityKey = QStringLiteral("p:9000");
    summary.title = QStringLiteral("lsass.exe  \u00B7  PID 9000");
    ks::ui::SetDetailCardSummary(paneSource, summary);
    QLabel* paneTitle = paneHeader
        ? paneHeader->findChild<QLabel*>(QStringLiteral("ksword_detail_summary_title")) : nullptr; // 原视图标题。
    check(paneTitle && paneTitle->text() == previousTitle, "card pane header waits for the new cards");
    check(mirrorTitle && mirrorTitle->text() == previousTitle, "mirror header waits for the new cards");
    settle(400);
    check(paneTitle && paneTitle->text() == summary.title, "card pane header switches with the new cards");
    check(mirrorTitle && mirrorTitle->text() == summary.title, "mirror header switches with the new cards");
    auto* mirrorView = qobject_cast<ks::ui::StructuredFieldView*>(mirrorRoot.data()); // 镜像的规范文档持有者。
    check(mirrorView && mirrorView->document() == paneSource->document(), "mirror follows the source document");
    checkRows(paneSource);
    if (mirrorRoot)
    {
        checkRows(mirrorRoot);
    }

    // 没有对象时摘要头隐藏；镜像销毁后原视图继续更新，不访问已销毁的镜像。
    summary = ks::ui::DetailCardSummary();
    ks::ui::SetDetailCardSummary(paneSource, summary);
    settle(100);
    check(paneHeader && !paneHeader->isVisible(), "cleared summary hides the header");
    check(mirrorHeader && !mirrorHeader->isVisible(), "cleared summary hides the mirror header");
    delete mirrorRoot.data();
    paneSource->setDocument(document);
    summary.identityKey = QStringLiteral("p:4");
    summary.title = QStringLiteral("System  \u00B7  PID 4");
    ks::ui::SetDetailCardSummary(paneSource, summary);
    // 新文档的卡片尚未显示：摘要头保持上一次（无对象）的隐藏状态，不提前显示新标题。
    check(paneHeader && !paneHeader->isVisible(), "summary waits for the new object's cards");
    settle(200);
    check(paneHeader && paneHeader->isVisible(), "card pane keeps updating after its mirror is destroyed");
    check(paneTitle && paneTitle->text() == summary.title, "card pane header shows the new object with its cards");
    paneWindow.hide();
    mirrorWindow.hide();
    QThreadPool::globalInstance()->waitForDone();
    std::printf("DETAIL_CARD_RESIZE_CHECKS=%d FAILURES=%d\n", checks, failures);
    return failures ? 1 : 0;
}
