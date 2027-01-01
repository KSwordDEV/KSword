#pragma once

// ============================================================
// DriverUnavailableNotice.h
// 作用：
// 1) 把 KswordARK 设备打不开（IoResult.deviceOpenFailed）翻译成用户能看懂的一句话，
//    代替页面状态栏里原样拼出的 “CreateFileW(KswordARK) failed ...” 英文诊断；
// 2) 提供页面状态区共用的“加载驱动”按钮：只在驱动没有运行时显示，点击后走主窗口
//    现有的 R0 启用流程，驱动启动后自动回调页面重新读取。
// 调用方式：
// - 失败分支先调用 DriverAccessIssueStatusText(io)；返回非空就显示它，空串表示失败与
//   打开设备无关，页面保持原有失败文字；
// - 页面工具行创建一个 DriverStartButton，结果回到界面线程后调用 showForResult(io)。
// ============================================================

#include <QPushButton>
#include <QString>

#include <functional>

class QEvent;
class QWidget;

namespace ksword::ark
{
    struct IoResult;
}

namespace ks::ui
{
    // DriverAccessIssue 作用：区分“打不开驱动设备”的几种情形，决定提示文字与是否给出“加载驱动”入口。
    enum class DriverAccessIssue
    {
        None,         // None：设备已打开，失败发生在后续请求里（保持页面原有失败处理）。
        NotRunning,   // NotRunning：驱动服务没有运行（错误 2 / 3），可以直接加载驱动。
        AccessDenied, // AccessDenied：当前进程没有权限打开设备（错误 5 / 740 / 1300 / 1314），需要管理员身份。
        OpenFailed    // OpenFailed：其它打开失败，只给出说明与错误码。
    };

    // ClassifyDriverAccessIssue 作用：按“是否打不开设备”与 Win32 错误码归类。
    // - 调用方式：页面拿不到完整 IoResult 时（例如只保存了两个字段）直接传入；
    // - 入参 deviceOpenFailed：IoResult.deviceOpenFailed；win32Error：IoResult.win32Error；
    // - 返回：对应的 DriverAccessIssue；deviceOpenFailed 为假时恒为 None。
    DriverAccessIssue ClassifyDriverAccessIssue(bool deviceOpenFailed, unsigned long win32Error);

    // ClassifyDriverAccessIssue 作用：同上，直接读取 IoResult 的两个关键字段。
    // - 入参 io：ArkDriverClient 返回的统一结果；返回：对应的 DriverAccessIssue。
    DriverAccessIssue ClassifyDriverAccessIssue(const ksword::ark::IoResult& io);

    // DriverAccessIssueText 作用：返回一句已翻译的说明（先说发生了什么，再说怎么做，错误码放最后括号里）。
    // - 调用方式：详情区、摘要表等不带“状态：”前缀的位置调用；
    // - 入参 deviceOpenFailed / win32Error：同 ClassifyDriverAccessIssue；
    // - 返回：已翻译文字；情形为 None 时返回空串，调用方继续使用原有失败文字。
    QString DriverAccessIssueText(bool deviceOpenFailed, unsigned long win32Error);

    // DriverAccessIssueText 作用：同上，直接读取 IoResult。入参 io：统一结果；返回：已翻译文字或空串。
    QString DriverAccessIssueText(const ksword::ark::IoResult& io);

    // DriverAccessIssueStatusText 作用：返回带“状态：”前缀的同一句说明，供工具行状态标签直接显示。
    // - 入参 deviceOpenFailed / win32Error：同 ClassifyDriverAccessIssue；
    // - 返回：已翻译文字；情形为 None 时返回空串。
    QString DriverAccessIssueStatusText(bool deviceOpenFailed, unsigned long win32Error);

    // DriverAccessIssueStatusText 作用：同上，直接读取 IoResult。入参 io：统一结果；返回：已翻译文字或空串。
    QString DriverAccessIssueStatusText(const ksword::ark::IoResult& io);

    // RequestDriverStart 作用：沿页面父链找到主窗口，调用主窗口现有的 R0 启用流程（与首页“加载驱动”同一条路径）。
    // - 调用方式：界面线程调用；DriverStartButton 点击时内部使用，其它入口也可直接调用；
    // - 入参 origin：发起请求的控件（用于找主窗口）；
    // - 返回：找到主窗口并已提交请求为 true；找不到主窗口为 false（不做任何事）。
    bool RequestDriverStart(QWidget* origin);

    // ============================================================
    // DriverStartButton
    // 作用：页面状态区的“加载驱动”按钮，默认隐藏，只在结果为“驱动没有运行”时显示。
    // 调用方式：
    // 1) 页面初始化时 new DriverStartButton(parent, 回调)，放在工具行状态标签后面；
    // 2) 每次查询结果回到界面线程后调用 showForResult(io)（或 showForState），由按钮自行决定显隐；
    // 3) 驱动启动（无论从本按钮、标题栏 R0 按钮还是首页）且按钮正在显示时，调用构造时传入的回调重新读取。
    // 说明：不声明 Q_OBJECT，不新增信号，只用 lambda 连接，避免额外 moc 登记。
    // ============================================================
    class DriverStartButton final : public QPushButton
    {
    public:
        // 构造函数 作用：创建隐藏的“加载驱动”按钮并接上点击入口。
        // - 入参 parent：父控件（页面或工具行所在控件）；
        // - 入参 onDriverStarted：驱动启动后要执行的页面动作（通常是重新查询），可为空。
        DriverStartButton(QWidget* parent, std::function<void()> onDriverStarted);

        // showForResult 作用：按本次查询结果更新显隐；只有“驱动没有运行”时显示。
        // - 入参 io：本次查询的统一结果；无返回值。
        void showForResult(const ksword::ark::IoResult& io);

        // showForState 作用：同上，供只保存了两个关键字段的页面使用。
        // - 入参 deviceOpenFailed / win32Error：同 ClassifyDriverAccessIssue；无返回值。
        void showForState(bool deviceOpenFailed, unsigned long win32Error);

        // findIn 作用：在页面子树里找回本页的“加载驱动”按钮（页面不新增成员时使用）。
        // - 入参 scope：页面根控件；返回：找到的按钮，找不到为 nullptr。
        static DriverStartButton* findIn(QWidget* scope);

    protected:
        // changeEvent 作用：语言切换时重写按钮文字与悬停释义。
        void changeEvent(QEvent* event) override;

    private:
        // retranslate 作用：按当前语言写入按钮文字与悬停释义；构造和语言切换时调用。
        void retranslate();

        // ensureStartedHook 作用：首次需要时把主窗口的“驱动已启动”通知接到本按钮（每个按钮只接一次）。
        void ensureStartedHook();

        // m_onDriverStarted：驱动启动后要执行的页面动作，按钮显示期间收到启动通知时调用。
        std::function<void()> m_onDriverStarted;

        // m_startedHookInstalled：是否已经接上主窗口的“驱动已启动”通知，避免重复连接。
        bool m_startedHookInstalled = false;
    };
}
