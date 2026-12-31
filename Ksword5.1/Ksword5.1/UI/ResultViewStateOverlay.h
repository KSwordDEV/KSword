#pragma once

// ============================================================
// ResultViewStateOverlay.h
// 作用：
// 1) 在结果表 / 树的视口里直接显示“读取失败”或“没有结果”状态，
//    取代只在底部状态栏写一行、表格本身空着的做法；
// 2) 失败态：标题写发生了什么，说明写原因、怎么办和末尾错误码，下方给“重试”按钮；
// 3) 空态：只显示一行次级文字，与失败态在外观上明确区分。
// 约束：
// - 覆盖层挂在视图（QAbstractScrollArea）上，按视口几何水平居中摆放，只占内容所需大小，
//   视口其余区域的点击、右键菜单照常落到视图；覆盖层自身收到的右键转给视口；
// - 不使用 Q_OBJECT：按对象名在视图的直接子对象里查找唯一实例；
// - 文字由调用方的内容提供函数生成，语言切换时重新调用它，状态文字随界面语言更新；
// - 颜色只走共享入口（语义状态色、参数区次级文字），本组件不写颜色样式。
// 调用方式：
//   auto* overlay = ks::ui::ResultViewStateOverlay::ensure(table);
//   overlay->showState(ks::ui::ResultViewStateKind::Failed, provider, retryHandler);
//   overlay->clearState();   // 开始重新读取或已有结果时
// ============================================================

#include <QPointer>
#include <QString>
#include <QWidget>

#include <functional>

class QAbstractScrollArea;
class QContextMenuEvent;
class QEvent;
class QLabel;
class QPushButton;

namespace ks::ui
{
    // ResultViewStateContent：一次状态显示的全部文字，均已按当前界面语言翻译。
    struct ResultViewStateContent
    {
        QString title;        // title：标题，写“发生了什么”；为空时不显示标题行。
        QString detail;       // detail：说明，失败态写原因、怎么办和末尾错误码；空态写空结果说明。
        QString retryText;    // retryText：重试按钮文字；为空时不显示按钮。
        QString retryToolTip; // retryToolTip：重试按钮的悬停释义。
    };

    // ResultViewStateKind：覆盖层当前所处的状态。
    enum class ResultViewStateKind
    {
        Hidden, // Hidden：不显示（正在读取，或视图里已有结果）。
        Empty,  // Empty：读取成功，但没有任何结果。
        Failed  // Failed：读取失败。
    };

    // ============================================================
    // ResultViewStateOverlay
    // 说明：每个视图最多一个实例，以视图为 Qt 父对象，随视图一起销毁。
    // ============================================================
    class ResultViewStateOverlay final : public QWidget
    {
    public:
        // ContentProvider：生成当前语言下状态文字的函数；显示时与语言切换时调用。
        using ContentProvider = std::function<ResultViewStateContent()>;

        // ensure：
        // - 作用：返回 view 上唯一的状态覆盖层，首次调用时创建；
        // - 传入 view：结果表或树（QTableView / QTreeView 等 QAbstractScrollArea 子类）；
        // - 返回：覆盖层指针；view 为空时返回 nullptr。
        static ResultViewStateOverlay* ensure(QAbstractScrollArea* view);

        // showState：
        // - 作用：显示空态或失败态；kind 为 Hidden 时等同 clearState；
        // - 传入 kind：要显示的状态；
        // - 传入 provider：生成状态文字的函数（为空时等同 clearState）；
        // - 传入 retryHandler：点击“重试”时调用的回调；为空时不显示按钮；
        // - 返回：无。
        void showState(ResultViewStateKind kind, ContentProvider provider, std::function<void()> retryHandler = {});

        // clearState：
        // - 作用：隐藏覆盖层，并丢弃内容提供函数与重试回调；
        // - 调用方式：开始重新读取、或视图里已有结果时调用；
        // - 返回：无。
        void clearState();

        // state：返回覆盖层当前所处的状态。
        ResultViewStateKind state() const;

    protected:
        // eventFilter：视图或视口尺寸变化时重新摆放覆盖层。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // changeEvent：界面语言切换时重新生成状态文字。
        void changeEvent(QEvent* event) override;
        // contextMenuEvent：覆盖层盖住的那块视口仍弹出视图自己的右键菜单。
        void contextMenuEvent(QContextMenuEvent* event) override;

    private:
        // 构造函数私有：只能通过 ensure 创建，保证每个视图只有一个实例。
        explicit ResultViewStateOverlay(QAbstractScrollArea* view);

        // renderContent：调用内容提供函数，把文字写进标签和按钮，并刷新几何。
        void renderContent();
        // updatePlacement：按当前视口几何计算覆盖层的宽高与位置。
        void updatePlacement();
        // watchViewport：视口被替换时，把事件过滤器装到新视口上。
        void watchViewport();

        QPointer<QAbstractScrollArea> m_view;      // m_view：承载覆盖层的结果视图。
        QPointer<QWidget> m_watchedViewport;       // m_watchedViewport：已安装事件过滤器的视口。
        QLabel* m_titleLabel = nullptr;            // m_titleLabel：标题行（发生了什么）。
        QLabel* m_detailLabel = nullptr;           // m_detailLabel：说明行（原因、怎么办、错误码）。
        QPushButton* m_retryButton = nullptr;      // m_retryButton：“重试”按钮。
        ResultViewStateKind m_kind = ResultViewStateKind::Hidden; // m_kind：当前状态。
        ContentProvider m_provider;                // m_provider：生成状态文字的函数。
        std::function<void()> m_retryHandler;      // m_retryHandler：点击“重试”时的回调。
    };
}
