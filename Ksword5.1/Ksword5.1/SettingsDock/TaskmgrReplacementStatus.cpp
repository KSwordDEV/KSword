#include "TaskmgrReplacementStatus.h"

// ============================================================
// TaskmgrReplacementStatus.cpp
// 作用：读取 taskmgr.exe 映像劫持的 Debugger 值，判断任务管理器入口当前由谁接管，并显示在设置页。
// 说明：
// - 注册表位置与值名取自持久化清单 sys_taskmgr_ifeo 条目（与“持久化内容管理”同一来源），
//   清单缺失或格式意外时退回固定位置；
// - 刷新只做一次注册表读取与一次文件存在检查，在界面线程同步完成；
// - 刷新触发器是一个不进布局的事件过滤对象，挂在状态标签下，随标签销毁。
// ============================================================

#include "../Framework.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ThemeStatusRole.h"
#include "../ksword/persist/persist_catalog.h"

#include <QCoreApplication>
#include <QDir>
#include <QEvent>
#include <QFileInfo>
#include <QLabel>
#include <QPointer>
#include <QPushButton>
#include <QWidget>

#include <string>
#include <vector>

namespace taskmgr_replacement_status
{
    namespace
    {
        // kCatalogEntryId：持久化清单里“用 KSword 替代任务管理器”条目的稳定 ID。
        constexpr const char* kCatalogEntryId = "sys_taskmgr_ifeo";

        // kFallbackKeyPath / kFallbackValueName：清单不可用时使用的固定位置（HKLM 下的相对路径）与值名。
        constexpr const wchar_t* kFallbackKeyPath =
            L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Image File Execution Options\\taskmgr.exe";
        constexpr const wchar_t* kFallbackValueName = L"Debugger";

        // kKswordProgramName：KSword 主程序文件名（小写，比较时不区分大小写），用来识别替代程序是不是 KSword。
        const QString kKswordProgramName = QStringLiteral("ksword5.1.exe");

        // resolveRegistryLocation 作用：从持久化清单取得注册表相对路径与值名。
        // 出参 keyPathOut：HKLM 下的相对路径；valueNameOut：值名。两者都先填入固定位置，清单可用时覆盖。
        void resolveRegistryLocation(std::wstring* const keyPathOut, std::wstring* const valueNameOut)
        {
            *keyPathOut = kFallbackKeyPath;
            *valueNameOut = kFallbackValueName;

            const ks::persist::EntryDef* const entry = ks::persist::FindEntry(kCatalogEntryId);
            if (entry == nullptr)
            {
                return;
            }

            // 清单位置形如 HKLM\SOFTWARE\...\taskmgr.exe（只有一段）；只接受这种形状，其它情况保留固定位置。
            const std::wstring hklmPrefix = L"HKLM\\";
            if (entry->pattern != nullptr)
            {
                const std::wstring pattern(entry->pattern);
                if (pattern.rfind(hklmPrefix, 0) == 0 && pattern.find(L';') == std::wstring::npos)
                {
                    *keyPathOut = pattern.substr(hklmPrefix.size());
                }
            }

            // 值名清单形如 Debugger;：取第一段。
            if (entry->valueNames != nullptr)
            {
                const std::wstring valueNames(entry->valueNames);
                const std::wstring firstName = valueNames.substr(0, valueNames.find(L';'));
                if (!firstName.empty())
                {
                    *valueNameOut = firstName;
                }
            }
        }

        // systemErrorText 作用：把系统错误码转换成系统提供的说明文字（去掉末尾换行）；取不到时返回空串。
        QString systemErrorText(const unsigned long errorCode)
        {
            wchar_t* messageBuffer = nullptr; // messageBuffer：FormatMessageW 分配的说明缓冲区，用完 LocalFree。
            const DWORD length = ::FormatMessageW(
                FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                nullptr,
                errorCode,
                0,
                reinterpret_cast<LPWSTR>(&messageBuffer),
                0,
                nullptr);
            QString message; // message：整理后的说明文字。
            if (length > 0 && messageBuffer != nullptr)
            {
                message = QString::fromWCharArray(messageBuffer, static_cast<qsizetype>(length)).trimmed();
            }
            if (messageBuffer != nullptr)
            {
                ::LocalFree(messageBuffer);
            }
            return message;
        }

        // extractProgramPath 作用：从 Debugger 命令行里取出程序路径。
        // 规则：带引号时取第一对引号内的内容；否则取到第一个 .exe 结尾；都没有时取第一个空格前的部分。
        QString extractProgramPath(const QString& command)
        {
            const QString trimmed = command.trimmed();
            if (trimmed.startsWith(QLatin1Char('"')))
            {
                const qsizetype closingQuote = trimmed.indexOf(QLatin1Char('"'), 1);
                return closingQuote > 1 ? trimmed.mid(1, closingQuote - 1) : trimmed.mid(1);
            }
            const qsizetype exeEnd = trimmed.indexOf(QStringLiteral(".exe"), 0, Qt::CaseInsensitive);
            if (exeEnd >= 0)
            {
                return trimmed.left(exeEnd + 4);
            }
            const qsizetype firstSpace = trimmed.indexOf(QLatin1Char(' '));
            return firstSpace > 0 ? trimmed.left(firstSpace) : trimmed;
        }

        // statusRoleForState 作用：按状态选择文字颜色语义：未替代为中性、KSword 为成功、其它程序为警告、失败或程序丢失为错误。
        ks::ui::StatusRole statusRoleForState(const State& state)
        {
            switch (state.kind)
            {
            case StateKind::NotReplaced:
                return ks::ui::StatusRole::Idle;
            case StateKind::ReplacedByKsword:
                return state.programMissing ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Success;
            case StateKind::ReplacedByOther:
                return state.programMissing ? ks::ui::StatusRole::Error : ks::ui::StatusRole::Warning;
            case StateKind::ReadFailed:
                break;
            }
            return ks::ui::StatusRole::Error;
        }

        // refreshLabel 作用：重新读取状态并写入标签文字、悬停说明与颜色语义。
        void refreshLabel(QLabel* const label)
        {
            if (label == nullptr)
            {
                return;
            }
            const State state = readState();
            label->setText(describeState(state));
            ks::ui::ApplyStatusRole(label, statusRoleForState(state));
        }

        // StatusRefresher 作用：状态标签的刷新触发器（事件过滤对象，不进布局，父对象为标签）。
        // 监听三类事件：标签显示、替代按钮从禁用变为可用（脚本结束）、所在窗口重新获得焦点。
        class StatusRefresher final : public QObject
        {
        public:
            // 构造函数：label 为状态标签（同时作为父对象）；installButton 为替代按钮，可为空。
            StatusRefresher(QLabel* const label, QPushButton* const installButton)
                : QObject(label)
                , m_label(label)
                , m_installButton(installButton)
            {
                label->installEventFilter(this);
                if (installButton != nullptr)
                {
                    installButton->installEventFilter(this);
                }
            }

        protected:
            // eventFilter 作用：按事件来源决定是否重新读取；始终返回 false，不拦截任何事件。
            bool eventFilter(QObject* const watched, QEvent* const event) override
            {
                if (event == nullptr || m_label.isNull())
                {
                    return false;
                }

                // 标签显示（切到“启动”页或打开设置窗口）：重新读取，并在首次显示时开始监听所在窗口。
                if (watched == m_label.data() && event->type() == QEvent::Show)
                {
                    watchWindow();
                    refreshLabel(m_label);
                    return false;
                }

                // 替代/恢复脚本运行期间两个按钮被禁用，结束后恢复可用：此时重新读取。
                if (watched == m_installButton.data()
                    && event->type() == QEvent::EnabledChange
                    && !m_installButton.isNull()
                    && m_installButton->isEnabled())
                {
                    refreshLabel(m_label);
                    return false;
                }

                // 设置窗口重新获得焦点（例如在其它管理员窗口里完成了操作）：标签可见时重新读取。
                if (watched == m_window.data() && event->type() == QEvent::WindowActivate && m_label->isVisible())
                {
                    refreshLabel(m_label);
                }
                return false;
            }

        private:
            // watchWindow 作用：在标签所在的顶层窗口上安装同一个过滤器（只装一次）。
            void watchWindow()
            {
                QWidget* const topLevel = m_label->window();
                if (topLevel == nullptr || topLevel == m_window.data())
                {
                    return;
                }
                if (!m_window.isNull())
                {
                    m_window->removeEventFilter(this);
                }
                m_window = topLevel;
                m_window->installEventFilter(this);
            }

            QPointer<QLabel> m_label;               // m_label：状态标签。
            QPointer<QPushButton> m_installButton;  // m_installButton：替代按钮，用于感知脚本结束。
            QPointer<QWidget> m_window;             // m_window：标签所在的顶层窗口（设置窗口）。
        };
    }

    State readState()
    {
        State state; // state：本次读取结果，默认未替代。
        std::wstring keyPath;   // keyPath：HKLM 下的相对路径。
        std::wstring valueName; // valueName：Debugger 值名。
        resolveRegistryLocation(&keyPath, &valueName);

        // 只读打开 64 位视图；键不存在即未替代。
        HKEY keyHandle = nullptr;
        const LSTATUS openStatus = ::RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            keyPath.c_str(),
            0,
            KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &keyHandle);
        if (openStatus == ERROR_FILE_NOT_FOUND)
        {
            return state;
        }
        if (openStatus != ERROR_SUCCESS)
        {
            state.kind = StateKind::ReadFailed;
            state.errorCode = static_cast<unsigned long>(openStatus);
            return state;
        }

        // 先取长度再取内容；值不存在即未替代。只限定 REG_SZ：未带 RRF_NOEXPAND 时 REG_EXPAND_SZ 会被展开后按 REG_SZ 返回
        // （与持久化清单的注册表读取同一写法）。
        DWORD byteCount = 0; // byteCount：值内容的字节数（含结尾空字符）。
        LSTATUS queryStatus = ::RegGetValueW(
            keyHandle, nullptr, valueName.c_str(),
            RRF_RT_REG_SZ, nullptr, nullptr, &byteCount);
        std::vector<wchar_t> buffer; // buffer：值内容缓冲区。
        if (queryStatus == ERROR_SUCCESS && byteCount > 0)
        {
            buffer.assign(byteCount / sizeof(wchar_t) + 2, L'\0');
            DWORD bufferBytes = static_cast<DWORD>(buffer.size() * sizeof(wchar_t)); // bufferBytes：缓冲区字节数。
            queryStatus = ::RegGetValueW(
                keyHandle, nullptr, valueName.c_str(),
                RRF_RT_REG_SZ, nullptr, buffer.data(), &bufferBytes);
        }
        ::RegCloseKey(keyHandle);
        if (queryStatus == ERROR_FILE_NOT_FOUND)
        {
            return state;
        }
        if (queryStatus != ERROR_SUCCESS)
        {
            state.kind = StateKind::ReadFailed;
            state.errorCode = static_cast<unsigned long>(queryStatus);
            return state;
        }

        // 空值视同未替代；否则取出程序路径并判断是不是 KSword、文件是否还在。
        const QString command = buffer.empty() ? QString() : QString::fromWCharArray(buffer.data()).trimmed();
        const QString programPath = extractProgramPath(command);
        if (programPath.isEmpty())
        {
            return state;
        }
        const QFileInfo programInfo(programPath);
        state.programPath = QDir::toNativeSeparators(programPath);
        state.programMissing = programInfo.isAbsolute() && !programInfo.exists();
        state.kind = programInfo.fileName().compare(kKswordProgramName, Qt::CaseInsensitive) == 0
            ? StateKind::ReplacedByKsword
            : StateKind::ReplacedByOther;
        return state;
    }

    QString describeState(const State& state)
    {
        // detailText：状态本身的一句话；最后统一加上“当前状态：”前缀。
        QString detailText;
        switch (state.kind)
        {
        case StateKind::NotReplaced:
            detailText = ks::i18n::sourceText(
                QStringLiteral("未替代，打开任务管理器时启动系统自带的任务管理器。"));
            break;
        case StateKind::ReplacedByKsword:
            detailText = state.programMissing
                ? ks::i18n::sourceText(
                    QStringLiteral("已由 KSword 替代，但 %1 已不存在，任务管理器现在打不开。点“恢复系统任务管理器”可修复。"))
                    .arg(state.programPath)
                : ks::i18n::sourceText(
                    QStringLiteral("已由 KSword 替代，打开任务管理器时启动 %1。"))
                    .arg(state.programPath);
            break;
        case StateKind::ReplacedByOther:
            detailText = ks::i18n::sourceText(
                QStringLiteral("已被其它程序替代，打开任务管理器时启动 %1。"))
                .arg(state.programPath);
            break;
        case StateKind::ReadFailed:
        {
            // reasonText：系统给出的失败原因；取不到时只显示错误码。
            const QString reasonText = systemErrorText(state.errorCode);
            detailText = reasonText.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("读取替代状态失败（错误 %1）。")).arg(state.errorCode)
                : ks::i18n::sourceText(QStringLiteral("读取替代状态失败：%1（错误 %2）。"))
                    .arg(reasonText, QString::number(state.errorCode)); // 一次替换两个占位符，系统说明里的 % 不会被二次替换。
            break;
        }
        }
        return ks::i18n::sourceText(QStringLiteral("当前状态：%1")).arg(detailText);
    }

    QLabel* createStatusLabel(QWidget* const parent, QPushButton* const installButton)
    {
        // statusLabel：状态文字可换行、可选中复制路径；颜色由状态语义决定。
        auto* const statusLabel = new QLabel(parent);
        statusLabel->setObjectName(QStringLiteral("settings_taskmgr_replacement_status"));
        statusLabel->setWordWrap(true);
        statusLabel->setTextFormat(Qt::PlainText);
        statusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);

        // 首次读取一次，之后由刷新触发器在显示、脚本结束和窗口重新获得焦点时更新。
        refreshLabel(statusLabel);
        new StatusRefresher(statusLabel, installButton);
        return statusLabel;
    }
}
