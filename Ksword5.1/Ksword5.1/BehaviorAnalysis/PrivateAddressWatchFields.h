#pragma once

#include <QString>
#include <QWidget>
#include <cstdint>
#include <functional>
#include <optional>

class QLabel;
class QLineEdit;

namespace ks::ui
{
    class ProcessSelector;
}

namespace ks::behavior_analysis
{
    // 输入严格ASCII正十进制uint64页数，成功输出不溢出的4KiB字节数；失败不修改输出。
    bool ParsePrivateExecutionPageBytes(const QString& text, std::uint64_t& bytes);
    // 启动点击时冻结的实例与地址；不包含任何进程或线程控制句柄。
    struct PrivateAddressWatchTarget
    {
        std::uint32_t pid = 0; // 用户明确选择的进程编号。
        std::uint64_t creation = 0; // 进程创建FILETIME，防止PID复用。
        std::uint64_t address = 0; // 本轮选择的单个私有关注地址。
        std::uint64_t rangeBytes = 0; // 零为单地址DR0；非零为明确选择的整页NX范围，无固定页数上限。
    };

    // 写入停点页的已有实例参数行；分区和滚动由宿主ParameterWorkspace拥有。
    // 目标进程用共享进程选择器选择，PID 与启动时间自动带出，用户不再手填 FILETIME。
    class PrivateAddressWatchFields final : public QWidget
    {
    public:
        explicit PrivateAddressWatchFields(QWidget* parent);
        // 仅解析草稿；成功返回冻结值，失败返回false，不查询或附加进程。
        bool Prepare(PrivateAddressWatchTarget& target, bool pageExecution = false, bool requireAddress = true) const;
        // MissingReason：返回 Prepare 失败的原因（人话），参数齐全时返回空串；入参含义与 Prepare 相同。
        QString MissingReason(bool pageExecution = false, bool requireAddress = true) const;
        // 切换地址提示，不改写地址草稿；整页模式明确要求4KiB对齐并说明保护变化。
        void SetPageExecutionMode(bool pageExecution, bool imageExecution = false, bool imageWritePages = false);
        void SetActive(bool active); // 活会话只读，保留下一轮之前的原始输入。
        void LoadDraft(const PrivateAddressWatchTarget& target); // 显式回填保存的实例与范围草稿，不查询系统。
        // ProcessName：返回当前所选进程的进程名（候选行名称或同实例现场查询），未知返回空串。
        QString ProcessName() const;
        // ProcessImagePath：返回当前所选候选行的映像路径，未选候选行或读取失败时返回空串。
        QString ProcessImagePath() const;
        // SetAddressText：把地址草稿写成十六进制文本（如“0x7ff6a000”），供“命中页/栈顶”等快捷填入；不触发执行。
        void SetAddressText(std::uint64_t address);
        std::function<void()> changed; // 草稿变化通知宿主页重算启动资格。

    private:
        // resolveIdentity：输入变化后重新解析 PID 与启动时间，刷新身份行；不访问调试会话。
        void resolveIdentity();
        // notifyChanged：转发草稿变化给宿主页。
        void notifyChanged();

        ks::ui::ProcessSelector* m_process = nullptr; // 共享进程选择器：候选下拉 + 刷新。
        QLabel* m_identity = nullptr; // 已锁定的进程身份“进程名 (PID) · 启动于 …”或无法锁定的原因。
        QWidget* m_addressRow = nullptr; // 地址输入与解析回显所在的行容器，用于整行显隐。
        QLineEdit* m_address = nullptr; // 地址输入，默认十六进制，可带 0x。
        QLabel* m_addressEcho = nullptr; // 地址解析回显“= 0x…”。
        QLineEdit* m_pageCount = nullptr; // 严格十进制uint64页数，默认1，不自动扩大目标范围。
        std::uint32_t m_resolvedPid = 0; // 当前输入解析出的 PID，0 表示无法确定。
        std::uint64_t m_resolvedCreation = 0; // 与 m_resolvedPid 配对的创建时间，0 表示读不到。
        std::uint32_t m_draftPid = 0; // LoadDraft 载入的历史实例 PID；用户改动进程后清零。
        std::uint64_t m_draftCreation = 0; // LoadDraft 载入的历史实例创建时间，优先于现场查询。
        bool m_loading = false; // 程序回填期间为 true，避免把回填当成用户改动而清掉历史实例。
    };

    // 解析模块RVA草稿：默认十六进制，可带 0x 前缀；零、非法字符或超过 32 位返回空，不访问映像或目标进程。
    std::optional<std::uint32_t> ParseImageExecutionRva(const QString& text);
}
