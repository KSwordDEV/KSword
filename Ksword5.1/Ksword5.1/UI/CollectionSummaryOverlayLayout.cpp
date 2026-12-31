#include "CollectionSummaryOverlayLayout.h"

// ============================================================
// CollectionSummaryOverlayLayout.cpp
// 作用：采集摘要覆盖层的无状态辅助函数实现（几何与锚点、取色铺底、ⓘ 图形、提示与复制文本、淡变节拍）。
// 底色约束：主窗口透明模式下 Dock 内全部 QFrame（含 QLabel）的 QSS 底色会被祖先样式表
//          清成透明，应用级 QSS 压不过它，因此底色在绘制时现场取色自绘。
// ============================================================

#include "FloatingScrollbars.h"
#include "MainSurfaceStyle.h"

#include "../Internationalization/LanguageManager.h"
#include "../theme.h"

#include <QAbstractItemView>
#include <QColor>
#include <QFontMetrics>
#include <QIcon>
#include <QLabel>
#include <QMargins>
#include <QModelIndex>
#include <QPainter>
#include <QPixmap>
#include <QPoint>
#include <QPointF>
#include <QScreen>
#include <QSize>
#include <QSizeF>
#include <QTableView>
#include <QTextDocument>
#include <QWidget>

#include <algorithm>
#include <cmath>

namespace
{
    // 资源路径只用于加载图标，不属于用户可见文本。
    constexpr char kInfoIconResource[] = ":/Icon/summary_info.svg"; // ⓘ 单色源图，绘制时按底色校准后着色。

    // 几何常量（逻辑像素）：与悬浮滚动条 10px 命中带、8px 圆角补片保持间隔。
    constexpr int kLeftInsetPx = 8;            // 左侧内缩，不压到左下角圆角补片；也是 ⓘ 锚点的左边。
    constexpr int kRightGapPx = 12;            // 右侧留白，不压到纵向悬浮条。
    constexpr int kFloatingBottomInsetPx = 12; // 悬浮滚动条启用时的底部留白，不压横向悬浮条。
    constexpr int kNativeBottomInsetPx = 6;    // 原生滚动条时视口已扣除滚动条，只留常规间隔。
    constexpr int kIconGlyphPx = 16;           // ⓘ 图形边长，沿用紧凑图标尺寸。
    constexpr int kMinLineWidthPx = 64;        // 摘要行最小可用宽度，再窄只保留图标。
    constexpr int kTextSlackPx = 1;            // 自然宽度的取整余量，避免单行文字被意外折行。
    constexpr int kMeasureExtentPx = 100000;   // 测量自然宽度时使用的不折行画布边长。
    constexpr qreal kBackdropRadius = 5.0;     // 底色圆角，与独立按钮/输入的 5px 一致。
    constexpr double kGlyphContrastRatio = 3.0; // ⓘ 图形与所在底色的最低对比度（主要图形按 3:1 校准）。
    constexpr int kMinTransparentBackdropAlpha = 230; // 透明模式下底色的最低不透明度：覆盖层压在数据行上，行文字透出不超过约一成。

    // MirrorInside 作用：把左到右布局下的矩形按 content 水平镜像，用于从右到左界面。
    // 传入：rect 为左到右坐标下的矩形；content 为镜像参照区域。返回：镜像后的矩形。
    QRect MirrorInside(const QRect& rect, const QRect& content)
    {
        const int mirroredLeft = content.left() + content.right() - rect.right(); // mirroredLeft：镜像后的左边。
        return QRect(mirroredLeft, rect.top(), rect.width(), rect.height());
    }

    // NaturalLineWidth 作用：摘要文字不折行时摘要行所需宽度（含全局 QSS 内边距）。
    // 传入：line 为摘要行，text 为当前文字。返回：逻辑像素宽度。
    int NaturalLineWidth(const QLabel* line, const QString& text)
    {
        const QFontMetrics metrics = line->fontMetrics(); // metrics：已套用状态色规则字重后的字体度量。
        const int flags = static_cast<int>(Qt::AlignLeft) | static_cast<int>(Qt::AlignTop)
            | static_cast<int>(Qt::TextExpandTabs); // flags：与 QLabel 一致的不折行测量方式。
        const QRect bounds = metrics.boundingRect(
            QRect(0, 0, kMeasureExtentPx, kMeasureExtentPx), flags, text); // bounds：多行时取最宽一行。
        const QMargins margins = line->contentsMargins(); // margins：QFrame 按 QSS 内边距写入的内容边距。
        return bounds.width() + margins.left() + margins.right() + 2 * line->margin() + kTextSlackPx;
    }

    // BackdropColor 作用：覆盖层底色，绘制时现场求值，换肤或改控件衬底透明度后下一次绘制即生效。
    // 传入：widget 为摘要行或图标。返回：主窗口/ADS 浮动窗内取工具带层；透明或背景图模式下
    //       透明度取“用户控件衬底透明度”与最低值中的较大者，独立窗口取主题次级表面色。
    // 说明：覆盖层盖在表格行上而不是壁纸上，跟随用户设置降到很低时摘要文字会直接压在行文字上。
    QColor BackdropColor(const QWidget* widget)
    {
        if (ks::ui::UsesTransparentMainSurface(widget))
        {
            QColor color = ks::ui::MainWindowSurfaceColors().toolbar; // color：工具带层色，下面只改透明度。
            color.setAlpha(std::max(ks::ui::MainDataSurfaceAlpha(), kMinTransparentBackdropAlpha));
            return color;
        }
        if (ks::ui::UsesMainSurfaceHierarchy(widget))
        {
            return ks::ui::MainWindowSurfaceColors().toolbar;
        }
        return KswordTheme::SurfaceAltColor();
    }

    // IconBackdropColor 作用：ⓘ 图标的底色，绘制时现场求值。
    // 传入：icon 为图标控件；hovered/pressed 为悬停与按下状态。
    // 返回：常态与摘要行相同；悬停/按下取“中性底、强调色图形”按钮的悬停/按下表面色，
    //       透明或背景图模式下沿用与常态相同的不透明度下限。
    QColor IconBackdropColor(const QWidget* icon, const bool hovered, const bool pressed)
    {
        if (!hovered && !pressed)
        {
            return BackdropColor(icon);
        }
        QColor color = pressed
            ? KswordTheme::PrimaryBlueSurfacePressedColor()
            : KswordTheme::PrimaryBlueSubtleColor(); // color：按下或悬停的表面色，下面只按模式改透明度。
        if (ks::ui::UsesTransparentMainSurface(icon))
        {
            color.setAlpha(std::max(ks::ui::MainDataSurfaceAlpha(), kMinTransparentBackdropAlpha));
        }
        return color;
    }

    // FillRoundedBackdrop 作用：用 color 在 widget 整个矩形里铺一层 5px 圆角底色。
    // 传入：painter 为已在 widget 上开始的画笔；widget 提供矩形；color 为底色。
    void FillRoundedBackdrop(QPainter& painter, const QWidget* widget, const QColor& color)
    {
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.setPen(Qt::NoPen);
        painter.setBrush(color);
        painter.drawRoundedRect(QRectF(widget->rect()), kBackdropRadius, kBackdropRadius);
    }
}

namespace ks::ui::summary_overlay
{
    // ComputeOverlayPlan 作用：按视口矩形算出摘要行几何与 ⓘ 图标锚点（完整说明见头文件）。
    // 调用方式：覆盖层控制器重排时调用。传入：宿主表格、当前视口、摘要行。返回：本次几何计划。
    OverlayPlan ComputeOverlayPlan(const QAbstractItemView* view, const QWidget* viewport, const QLabel* line)
    {
        OverlayPlan plan; // plan：本次重排的几何结果，默认没有文字、摘要行零尺寸、没有锚点。
        if (view == nullptr || viewport == nullptr || line == nullptr)
        {
            return plan;
        }

        // ---- 视口矩形换算到表格坐标；底部留白避开悬浮横向条 ----
        const QRect content(viewport->mapTo(view, QPoint(0, 0)), viewport->size()); // content：视口在表格内的矩形。
        const int bottomInset = ks::ui::HasFloatingScrollbars(view)
            ? kFloatingBottomInsetPx
            : kNativeBottomInsetPx;                         // bottomInset：底部留白。
        const int left = content.left() + kLeftInsetPx;    // left：覆盖层左边，也是摘要文字起点与图标锚点的左边。
        const int bottom = content.bottom() - bottomInset; // bottom：覆盖层底边（含）。
        plan.lineRect = QRect(left, bottom, 0, 0);
        const QString text = line->text(); // text：当前摘要文字。
        if (content.isEmpty() || text.trimmed().isEmpty())
        {
            return plan;
        }
        plan.hasText = true;

        // ---- 摘要行宽度与折行高度：图标在文字起点上方显示，不再占用文字右侧的宽度 ----
        const int available = content.width() - kLeftInsetPx - kRightGapPx; // available：摘要行的可用宽度。
        if (available >= kMinLineWidthPx)
        {
            const int lineWidth = std::min(NaturalLineWidth(line, text), available); // lineWidth：摘要行宽度。
            int lineHeight = line->heightForWidth(lineWidth);                        // lineHeight：折行后的高度。
            if (lineHeight <= 0)
            {
                lineHeight = line->sizeHint().height();
            }
            // 折行后超过视口一半高度时不再盖住数据，只保留图标提供完整摘要。
            if (lineHeight > 0 && lineHeight <= content.height() / 2)
            {
                plan.lineRect = QRect(left, bottom - lineHeight + 1, lineWidth, lineHeight);
                plan.textFits = true;
            }
        }

        // ---- 图标锚点：摘要起点、底部单行带内纵向居中（折行时落在最后一行开头，行数变化也不跳） ----
        const QMargins margins = line->contentsMargins(); // margins：QFrame 按 QSS 内边距写入的内容边距。
        const int rowHeight = line->fontMetrics().height() + margins.top() + margins.bottom()
            + 2 * line->margin();                         // rowHeight：单行摘要的高度（含上下内边距）。
        const int iconTop = std::min(
            bottom - rowHeight + 1 + (rowHeight - kIconBoxPx) / 2,
            bottom - kIconBoxPx + 1);                     // iconTop：锚点顶边；行高小于图标时底边对齐覆盖层底边。
        const bool iconRoom = plan.textFits
            || (available >= kIconBoxPx && content.height() >= kIconBoxPx * 2 + bottomInset); // iconRoom：放得下图标。
        if (iconRoom)
        {
            plan.iconRect = QRect(left, iconTop, kIconBoxPx, kIconBoxPx);
        }

        // ---- 从右到左界面：摘要与锚点一起镜像到右侧起点 ----
        if (view->layoutDirection() == Qt::RightToLeft)
        {
            plan.lineRect = MirrorInside(plan.lineRect, content);
            if (!plan.iconRect.isEmpty())
            {
                plan.iconRect = MirrorInside(plan.iconRect, content);
            }
        }
        return plan;
    }

    // CurrentRowBand 作用：当前行在表格坐标下横跨视口的整行矩形。
    // 调用方式：覆盖判定时调用。传入：宿主、当前视口、当前索引。返回：行不可见时为空矩形。
    QRect CurrentRowBand(const QAbstractItemView* view, const QWidget* viewport, const QModelIndex& current)
    {
        if (view == nullptr || viewport == nullptr || !current.isValid())
        {
            return QRect();
        }
        int top = -1;   // top：行顶部在视口内的纵坐标。
        int height = 0; // height：行高。
        if (const auto* table = qobject_cast<const QTableView*>(view))
        {
            // 表格按行求位置，当前列被隐藏时也能定位整行；行被隐藏时返回 -1。
            top = table->rowViewportPosition(current.row());
            height = table->rowHeight(current.row());
        }
        else
        {
            // 树等视图按单元格定位；当前列不可见时退回首列。
            QRect cell = view->visualRect(current); // cell：当前单元格。
            if (cell.isEmpty() && current.column() != 0)
            {
                cell = view->visualRect(current.siblingAtColumn(0));
            }
            if (!cell.isEmpty())
            {
                top = cell.top();
                height = cell.height();
            }
        }
        if (top < 0 || height <= 0)
        {
            return QRect();
        }
        return QRect(viewport->mapTo(view, QPoint(0, top)), QSize(viewport->width(), height));
    }

    // PaintOverlayBackdrop 作用：在控件自身绘制之前铺一层圆角底色。
    // 调用方式：摘要行的 Paint 事件过滤器里调用。传入：widget 为摘要行。无返回值。
    void PaintOverlayBackdrop(QWidget* widget)
    {
        if (widget == nullptr || widget->rect().isEmpty())
        {
            return;
        }
        QPainter painter(widget); // painter：只在本函数内存在，结束后控件再创建自己的画笔。
        FillRoundedBackdrop(painter, widget, BackdropColor(widget));
    }

    // PaintOverlayIconFace 作用：画 ⓘ 图标的底色与图形（完整说明见头文件）。
    // 调用方式：图标 paintEvent 里调用。传入：icon 为图标控件；hovered/pressed 为当前状态。无返回值。
    void PaintOverlayIconFace(QWidget* icon, const bool hovered, const bool pressed)
    {
        if (icon == nullptr || icon->rect().isEmpty())
        {
            return;
        }
        const QColor background = IconBackdropColor(icon, hovered, pressed); // background：本次状态的底色。
        QPainter painter(icon); // painter：图标自身的画笔，底色与图形都由它绘制。
        FillRoundedBackdrop(painter, icon, background);

        // ---- 图形：单色源图按控件实际 DPR 取像素，再整体替换成按底色校准过的强调色 ----
        QColor opaqueBackground = background; // opaqueBackground：对比度按不透明底色计算。
        opaqueBackground.setAlpha(255);
        const QColor glyphColor = KswordTheme::EnsureTextContrast(
            KswordTheme::PrimaryAccentColor(), opaqueBackground, kGlyphContrastRatio); // glyphColor：图形颜色。
        QPixmap glyph = QIcon(QString::fromLatin1(kInfoIconResource)).pixmap(
            QSize(kIconGlyphPx, kIconGlyphPx), icon->devicePixelRatioF()); // glyph：源图轮廓（保留透明度）。
        if (glyph.isNull())
        {
            return;
        }
        {
            QPainter tint(&glyph); // tint：只保留源图透明度、替换颜色的着色画笔。
            tint.setCompositionMode(QPainter::CompositionMode_SourceIn);
            tint.fillRect(glyph.rect(), glyphColor);
        }
        const QSizeF glyphSize = glyph.deviceIndependentSize(); // glyphSize：图形的逻辑尺寸。
        const QPointF glyphTopLeft(
            (static_cast<qreal>(icon->width()) - glyphSize.width()) / 2.0,
            (static_cast<qreal>(icon->height()) - glyphSize.height()) / 2.0); // glyphTopLeft：居中后的左上角。
        painter.drawPixmap(glyphTopLeft, glyph);
    }

    // ComposeOverlayPlainText 作用：拼出要复制的纯文本（完整摘要 + 空行 + 诊断细节）。
    // 调用方式：单击图标复制、拼接悬停提示时调用。传入：line 为摘要行，可为空。返回：纯文本或空串。
    QString ComposeOverlayPlainText(const QLabel* line)
    {
        if (line == nullptr)
        {
            return QString();
        }
        // 页面一直对摘要行调用 setToolTip，这里每次都读最新值。
        QString plainText = line->text().trimmed();          // plainText：拼接后的纯文本。
        const QString details = line->toolTip().trimmed();   // details：页面写在摘要行上的诊断细节。
        if (!details.isEmpty())
        {
            if (!plainText.isEmpty())
            {
                plainText += QStringLiteral("\n\n");
            }
            plainText += details;
        }
        return plainText;
    }

    // ComposeOverlayToolTip 作用：拼出 ⓘ 的悬停提示（复制内容 + 空行 + “单击复制摘要”）。
    // 调用方式：图标收到提示事件时调用。传入：line 为摘要行，可为空。返回：已转义的段落文本或空串。
    QString ComposeOverlayToolTip(const QLabel* line)
    {
        QString plainText = ComposeOverlayPlainText(line); // plainText：与复制内容相同的正文。
        if (plainText.isEmpty())
        {
            return QString();
        }
        plainText += QStringLiteral("\n\n");
        plainText += ks::i18n::sourceText(QStringLiteral("单击复制摘要"));
        // 统一转义成段落：空行变成段落间隔，单个换行保留为换行。
        return Qt::convertFromPlainText(plainText, Qt::WhiteSpaceNormal);
    }

    // EaseOutCubic 作用：OutCubic 缓动。调用方式：淡变每帧调用。传入：0..1 时间进度。返回：0..1 缓动值。
    qreal EaseOutCubic(const qreal progress)
    {
        const qreal inverse = 1.0 - progress; // inverse：剩余时间比例。
        return 1.0 - inverse * inverse * inverse;
    }

    // StartFadeChannel 作用：记录起点值、起点时刻与按剩余距离缩放的时长，并置为运行中。
    // 调用方式：控制器开始一次淡变时调用。传入：channel 为通道；target 为目标透明度；nowMs 为当前时刻。
    void StartFadeChannel(FadeChannel& channel, const qreal target, const qint64 nowMs)
    {
        channel.target = target;
        channel.from = channel.value;
        channel.startMs = nowMs;
        channel.durationMs = std::max(1, static_cast<int>(std::lround(
            static_cast<qreal>(kFadeDurationMs) * std::abs(target - channel.value))));
        channel.running = true;
    }

    // StepFadeChannel 作用：按经过时间与 OutCubic 曲线求本帧透明度；进度到 1 时落在目标值并停止运行。
    // 调用方式：帧定时器每帧调用。传入：channel 为通道；nowMs 为本帧时刻。返回：本帧透明度（同时写入 value）。
    qreal StepFadeChannel(FadeChannel& channel, const qint64 nowMs)
    {
        const qint64 elapsedMs = nowMs - channel.startMs; // elapsedMs：本次淡变已经过的毫秒数。
        const qreal progress = std::clamp(
            static_cast<qreal>(elapsedMs) / static_cast<qreal>(std::max(1, channel.durationMs)),
            0.0,
            1.0); // progress：时间进度。
        if (progress >= 1.0)
        {
            channel.running = false;
            channel.value = channel.target;
            return channel.value;
        }
        channel.value = channel.from + (channel.target - channel.from) * EaseOutCubic(progress);
        return channel.value;
    }

    // OverlayFrameIntervalMs 作用：按所在屏幕刷新率求淡变帧间隔。
    // 调用方式：开始淡变与每帧推进时调用。传入：widget 为摘要行，可为空。返回：4..33 毫秒。
    int OverlayFrameIntervalMs(const QWidget* widget)
    {
        const QScreen* const screen = widget != nullptr ? widget->screen() : nullptr; // screen：所在屏幕。
        const qreal refreshRate = screen != nullptr ? screen->refreshRate() : 60.0;   // refreshRate：屏幕刷新率。
        // interval：未夹取的帧间隔。
        const int interval = static_cast<int>(std::lround(1000.0 / std::max<qreal>(30.0, refreshRate)));
        return std::clamp(interval, 4, 33);
    }
}
