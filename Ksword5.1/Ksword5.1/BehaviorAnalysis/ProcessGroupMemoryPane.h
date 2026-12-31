#pragma once

#include "ProcessGroupSession.h"
#include <QWidget>
#include <functional>
#include <optional>

class QLineEdit;
class QLabel;
class QPushButton;
class QLayout;
class QComboBox;
class QGroupBox;
namespace ks::ui { struct FieldDocument; }

namespace ks::behavior_analysis
{
    // 只管理内存范围草稿和显式动作，不持原生group；执行仍交原页面串行session。
    class ProcessGroupMemoryPane final : public QWidget
    {
    public:
        // nativeStop用于原写入/步进单会话文案，默认仍为集合选中成员。
        // nativeStop 为 true 时分区默认折叠，“保存到”改为当前项目 +“更改”菜单。
        explicit ProcessGroupMemoryPane(QWidget* parent, bool nativeStop = false, bool sharedProject = false);
        void SetSharedAvailable(bool read, bool save); // 集合原项目模式只更新两个显式动作，不创建或重配writer。
        std::function<void(bool save)> execute; // 点击读/保存，由父页冻结当前精确成员。
        std::wstring ProjectDirectory() const; // Configure点击时冻结的可选新项目目录。
        bool OpenExistingProject() const; // 原生控制页显式选择已有项目，新建采样而不复用历史停止令牌。
        // 从已保存定义载入同一项目草稿；输入核验过的清单/目录路径，不打开文件，不创建采样。
        bool SetExistingProjectDraft(const QString& path);
        // SetCurrentProject：传入当前打开项目的清单路径与标题（空串表示没有项目）。
        // 用户没有通过“更改”另选时，默认保存到该项目；活会话期间只更新显示，不改冻结的目标。
        void SetCurrentProject(const QString& manifestPath, const QString& title);
        // SetQuickFill：传入当前停点的命中地址与栈顶（没有则为空），启用“命中页/栈顶”快捷填入；
        // 起始地址为空或仍是上次自动预填的值时，自动预填命中地址所在页与 4096 字节。
        void SetQuickFill(std::optional<std::uint64_t> hitAddress, std::optional<std::uint64_t> stackPointer);
        // SetSectionExpanded：展开或收起本分区（仅折叠分区有效），例如目标停下时自动展开。
        void SetSectionExpanded(bool expanded);
        // RangeProblem：检查起始地址与字节数草稿，返回无效原因（已翻译）；有效时返回空串。只读，不改错误提示。
        QString RangeProblem() const;
        bool Prepare(const ProcessGroupSessionSnapshot& shown,
            const process_group_native::ProcessGroupTarget& target, ProcessGroupRequest& request);
        // 写入／步进页复用相同范围草稿，输入原控制回执，仅构造值请求不访问原owner。
        bool PrepareNative(const process_group_native::NativeControlResult& displayed, ProcessGroupRequest& request);
        // 将读/保存动作移入页面固定动作栏，参数正文滚动时仍可执行；布局由调用者共享Flow拥有。
        void MoveExecutionActions(QLayout* actions);
        void Update(const ProcessGroupSessionSnapshot& shown, bool oneSelected, bool configured);
        static void Append(ks::ui::FieldDocument& document, const ProcessGroupSessionSnapshot& shown);
        // 输入原读取纯值，将身份、停点、页状态和字节预览追加到同一规范字段文档，不访问控件。
        static void AppendCapture(ks::ui::FieldDocument& document,
            const process_group_native::ProcessMemorySnapshotResult& read);
    private:
        // refreshSaveTarget：按当前项目方式与目录刷新“保存到”文字。
        void refreshSaveTarget();
        // chooseSaveTarget：弹出“更改”菜单，让用户改为当前项目、其它已有项目、新项目或不保存。
        void chooseSaveTarget();
        // setSaveTarget：写入项目方式与目录草稿；userChoice 为 true 时记住用户已手动选择。
        void setSaveTarget(bool openExisting, const QString& directory, bool userChoice);
        // chooseNewProjectDirectory：选择父文件夹并生成新的项目文件夹路径；取消返回空串。
        QString chooseNewProjectDirectory();

        QGroupBox* m_section = nullptr; // 参数分区，原生页面下经折叠包装。
        QLineEdit* m_directory = nullptr; // 全新或已有项目路径，空表示仅读取、不保存。
        QComboBox* m_projectMode = nullptr; // 原生页的新建/打开草稿；集合旧入口保持只新建。
        QLabel* m_saveTarget = nullptr; // 原生页“保存到：项目 X”显示。
        QPushButton* m_changeProject = nullptr; // 原生页“更改”入口。
        QLineEdit* m_base = nullptr; // 起始地址草稿，默认十六进制，可带 0x。
        QLabel* m_baseEcho = nullptr; // 起始地址解析回显“= 0x…”。
        QLineEdit* m_bytes = nullptr; // 所选范围字节长度（十进制，或带 0x 的十六进制），不是整个进程dump。
        QPushButton* m_fillHit = nullptr; // 快捷填入命中地址所在页。
        QPushButton* m_fillStack = nullptr; // 快捷填入栈顶附近一页。
        QLabel* m_error = nullptr; // 范围输入错误，不覆盖原内存结果。
        QPushButton* m_read = nullptr; // Held模式只读当前精确停点。
        QPushButton* m_save = nullptr; // 将显示的实际成功页提交raw-memory lane。
        QPushButton* m_browse = nullptr; // 集合页选择新项目位置，不立即写入。
        QString m_currentManifest; // 当前打开项目的清单路径，空表示没有项目。
        QString m_currentTitle; // 当前打开项目的标题。
        std::optional<std::uint64_t> m_hitAddress; // 当前停点命中地址，用于快捷填入。
        std::optional<std::uint64_t> m_stackPointer; // 当前停点栈顶，用于快捷填入。
        QString m_autoFilledBase; // 上次自动预填的起始地址文本；用户改过后不再覆盖。
        bool m_nativeStop = false; // 是否为断点页的单会话模式。
        bool m_projectOverridden = false; // 用户是否通过“更改”手动选择过保存位置。
        bool m_configured = false; // 最近一次 Update 是否处于活会话（项目已冻结）。
    };
}
