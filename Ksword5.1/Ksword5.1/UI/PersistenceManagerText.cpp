// ============================================================
// UI/PersistenceManagerText.cpp
// 作用：持久化内容管理器的界面文字实现。
// - 把 ks::persist 的枚举、标志与行数据转成当前语言的文字；
// - 所有中文源文都经 ks::i18n::sourceText 翻译，英文在语言包里登记；
// - 只在 UI 线程调用；不拼接确认框整段文字（那部分在 PersistenceManagerPage.Actions.cpp）。
// ============================================================

#include "PersistenceManagerText.h"

#include "../Internationalization/LanguageManager.h"
#include "../ksword/network/network_format_tools.h"
#include "../ksword/persist/persist_catalog.h"

#include <QLatin1Char>
#include <QStringList>

#include <cstddef>
#include <vector>

namespace ks::ui::persistence_text
{
    namespace
    {
        // translated 作用：翻译一段中文源文的简写，让下面的文字表更紧凑。
        // 调用方式：translated(QStringLiteral("中文"))。传入：中文源文。传出：当前语言文字。
        QString translated(const QString& source)
        {
            return ks::i18n::sourceText(source);
        }

        // errorCodeText 作用：把 Win32 错误码或 HRESULT 写成 0x 开头的 8 位十六进制。
        // 传入：code 为错误码。传出：例如 "0x80070005"。
        QString errorCodeText(const std::uint32_t code)
        {
            // digits：大写十六进制数字，左侧补零到 8 位。
            const QString digits = QString::number(code, 16).toUpper().rightJustified(8, QLatin1Char('0'));
            return QStringLiteral("0x%1").arg(digits);
        }

        // processDisplayText 作用：占用者的显示文字（映像名，有 PID 时附带 PID）。
        // 传入：processName 为映像文件名，可为空；pid 为 0 表示未知。传出：空串表示两者都未知。
        QString processDisplayText(const std::wstring& processName, const std::uint32_t pid)
        {
            // name：映像文件名的 QString 形式。
            const QString name = QString::fromStdWString(processName);
            if (name.isEmpty())
            {
                return QString();
            }
            if (pid == 0)
            {
                return name;
            }
            return QStringLiteral("%1 (PID %2)").arg(name).arg(pid);
        }

        // processRunningText 作用：“%1 正在运行”；不知道是哪个程序时写“相关程序正在运行”。
        // 传入：processName/pid 同上。传出：已翻译文字。
        QString processRunningText(const std::wstring& processName, const std::uint32_t pid)
        {
            // process：占用者显示文字。
            const QString process = processDisplayText(processName, pid);
            if (process.isEmpty())
            {
                return translated(QStringLiteral("相关程序正在运行"));
            }
            return translated(QStringLiteral("%1 正在运行")).arg(process);
        }

        // tokenUserSid 作用：读令牌的用户 SID。
        // 调用方式：PSID sid = tokenUserSid(token, &buffer)。传入：token 需有 TOKEN_QUERY 权限；buffer 接收 TOKEN_USER，
        //           返回的 SID 指向 buffer 内部，buffer 销毁前有效。传出：读取失败返回 nullptr。
        PSID tokenUserSid(HANDLE token, std::vector<unsigned char>* buffer)
        {
            // needed：TOKEN_USER 所需字节数；第一次调用只取大小。
            DWORD needed = 0;
            ::GetTokenInformation(token, TokenUser, nullptr, 0, &needed);
            if (needed == 0 || buffer == nullptr)
            {
                return nullptr;
            }
            buffer->assign(static_cast<std::size_t>(needed), static_cast<unsigned char>(0));
            if (::GetTokenInformation(token, TokenUser, buffer->data(), needed, &needed) == FALSE)
            {
                return nullptr;
            }
            return reinterpret_cast<const TOKEN_USER*>(buffer->data())->User.Sid;
        }

        // recycleGoesToOtherAccount 作用：判断本进程移到回收站的文件是否进了别的账户的回收站。
        // 处理：比较本进程令牌用户与桌面外壳进程（资源管理器）的令牌用户，外壳进程的账户就是当前登录用户；
        //       同一账户（提权与否）总能只读打开自己的外壳进程与令牌，被拒绝访问说明本进程是另一个账户
        //       （他人凭据提权、runas 等），判为是；没有外壳窗口或外壳进程已退出时，本进程为 SYSTEM、本地服务或网络服务即判为是。
        // 传出：是返回 true；本进程令牌读不到时返回 false（沿用普通说明）。
        bool recycleGoesToOtherAccount()
        {
            // selfToken / selfBuffer / selfSid：本进程令牌、TOKEN_USER 缓冲区与用户 SID。
            HANDLE selfToken = nullptr;
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &selfToken) == FALSE || selfToken == nullptr)
            {
                return false;
            }
            std::vector<unsigned char> selfBuffer;
            const PSID selfSid = tokenUserSid(selfToken, &selfBuffer);
            ::CloseHandle(selfToken);
            if (selfSid == nullptr)
            {
                return false;
            }

            // shellPid：桌面外壳窗口所属进程 PID，取不到时为 0。
            DWORD shellPid = 0;
            const HWND shellWindow = ::GetShellWindow();
            if (shellWindow != nullptr)
            {
                ::GetWindowThreadProcessId(shellWindow, &shellPid);
            }
            // shellProcess / shellToken：只读打开外壳进程与它的令牌；openError：打开失败时的错误码。
            const HANDLE shellProcess = shellPid != 0
                ? ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, shellPid)
                : nullptr;
            DWORD openError = (shellPid != 0 && shellProcess == nullptr)
                ? ::GetLastError()
                : static_cast<DWORD>(ERROR_SUCCESS);
            HANDLE shellToken = nullptr;
            bool shellTokenOpened = false;
            if (shellProcess != nullptr)
            {
                shellTokenOpened = ::OpenProcessToken(shellProcess, TOKEN_QUERY, &shellToken) != FALSE && shellToken != nullptr;
                // 错误码要在 CloseHandle 之前读取，避免被覆盖。
                openError = shellTokenOpened ? static_cast<DWORD>(ERROR_SUCCESS) : ::GetLastError();
                ::CloseHandle(shellProcess);
            }
            // 外壳进程或令牌拒绝访问：其默认权限只授予它自己的账户、它的登录会话和 SYSTEM，本进程是另一个账户。
            if (openError == static_cast<DWORD>(ERROR_ACCESS_DENIED))
            {
                return true;
            }
            if (shellTokenOpened)
            {
                // shellBuffer / shellSid：外壳进程的 TOKEN_USER 缓冲区与用户 SID。
                std::vector<unsigned char> shellBuffer;
                const PSID shellSid = tokenUserSid(shellToken, &shellBuffer);
                ::CloseHandle(shellToken);
                if (shellSid != nullptr)
                {
                    return ::EqualSid(selfSid, shellSid) == FALSE;
                }
            }
            // 没有外壳窗口、外壳进程已退出或令牌读不到：按服务账户判断。
            return ::IsWellKnownSid(selfSid, WinLocalSystemSid) != FALSE
                || ::IsWellKnownSid(selfSid, WinLocalServiceSid) != FALSE
                || ::IsWellKnownSid(selfSid, WinNetworkServiceSid) != FALSE;
        }

        // kListedFailureLimit：删除回执状态行里部分删除项、未删除项各自最多列出的项数。
        constexpr std::size_t kListedFailureLimit = 3;

        // outcomeTitle 作用：删除回执对应条目的名称（按清单 ID 查定义，找不到时用 ID）。
        // 传入：outcome 为删除回执。传出：已翻译的条目名称。
        QString outcomeTitle(const ks::persist::RemoveOutcome& outcome)
        {
            const ks::persist::EntryDef* entry = ks::persist::FindEntry(outcome.entryId);
            return entry != nullptr ? EntryTitle(*entry) : QString::fromStdString(outcome.entryId);
        }

        // partialDetailText 作用：部分删除项的说明“已删除 X / Y 个位置 · N 个移到回收站 · 私钥未删除 · 原因”。
        // 传入：outcome 为部分删除的回执；locationCount 为该目标提交时的位置数。传出：已翻译文字。
        // 证书已删而私钥未删时，回执把同一位置同时计入已删除与失败；两者之和超过位置数的部分就是私钥残留。
        QString partialDetailText(const ks::persist::RemoveOutcome& outcome, const qulonglong locationCount)
        {
            // removedItems：已删除的位置数；totalItems：位置总数，不小于已删除数；countedItems：回执里已删除与失败之和。
            const qulonglong removedItems = static_cast<qulonglong>(outcome.removedItems);
            const qulonglong totalItems = locationCount > removedItems ? locationCount : removedItems;
            const qulonglong countedItems = removedItems + static_cast<qulonglong>(outcome.failedItems);
            // residueItems：已删除但私钥仍在的位置数。
            const qulonglong residueItems = countedItems > totalItems ? countedItems - totalItems : 0;
            // parts：说明片段，最后用“ · ”连接。
            QStringList parts;
            if (removedItems < totalItems)
            {
                parts << translated(QStringLiteral("已删除 %1 / %2 个位置")).arg(removedItems).arg(totalItems);
            }
            if (outcome.recycledItems > 0u)
            {
                // 已删除的位置里移到回收站的部分可以还原，单独写出。
                parts << translated(QStringLiteral("%1 个移到回收站")).arg(static_cast<qulonglong>(outcome.recycledItems));
            }
            if (residueItems > 0)
            {
                parts << translated(QStringLiteral("私钥未删除"));
            }
            // reason：剩余部分的首要原因（错误码在末尾）。
            const QString reason = FailureReasonText(outcome);
            if (!reason.isEmpty())
            {
                parts << reason;
            }
            return parts.join(QStringLiteral(" · "));
        }

        // ownerOrDefaultTip 作用：原页面处理的悬停说明；驱动服务走 R0 按钮提示，页面名称未知时给通用说明。
        // 传入：ownerKey 为导航键。传出：已翻译文字。
        QString ownerOrDefaultTip(const std::string& ownerKey)
        {
            if (ownerKey == "r0")
            {
                return translated(QStringLiteral("用标题栏的 R0 按钮停用驱动后再删除"));
            }
            // title：负责页面的名称。
            const QString title = OwnerPageTitle(ownerKey);
            if (title.isEmpty())
            {
                return translated(QStringLiteral("打开负责此项的页面，在那里还原或删除"));
            }
            return translated(QStringLiteral("在“%1”还原或删除")).arg(title);
        }

        // deletableTip 作用：“可删除”行的悬停说明，按删除方法写清后果。
        // 传入：removal 为本行删除方法。传出：已翻译文字。
        QString deletableTip(const ks::persist::Removal removal)
        {
            switch (removal)
            {
            case ks::persist::Removal::Recycle:
                return translated(QStringLiteral("删除时移到回收站"));
            case ks::persist::Removal::DeleteKey:
            case ks::persist::Removal::DeleteValues:
                return translated(QStringLiteral("删除注册表项后不能撤销"));
            case ks::persist::Removal::DeleteStoppedService:
                return translated(QStringLiteral("只删除已停止的驱动服务"));
            case ks::persist::Removal::DeleteCertificate:
                return translated(QStringLiteral("删除证书及其私钥"));
            case ks::persist::Removal::StopSession:
                return translated(QStringLiteral("停止这个遗留的会话"));
            case ks::persist::Removal::None:
            default:
                return QString();
            }
        }
    }

    // SourceText：见头文件。nullptr 或空串返回空 QString，其余按 UTF-8 解码后翻译。
    QString SourceText(const char* utf8Source)
    {
        if (utf8Source == nullptr || utf8Source[0] == '\0')
        {
            return QString();
        }
        return ks::i18n::sourceText(QString::fromUtf8(utf8Source));
    }

    // CategoryText：见头文件。Count 用作“全部类别”。
    QString CategoryText(const ks::persist::Category category)
    {
        switch (category)
        {
        case ks::persist::Category::Settings:
            return translated(QStringLiteral("设置"));
        case ks::persist::Category::ConfigFile:
            return translated(QStringLiteral("配置文件"));
        case ks::persist::Category::Layout:
            return translated(QStringLiteral("布局"));
        case ks::persist::Category::Log:
            return translated(QStringLiteral("日志"));
        case ks::persist::Category::Cache:
            return translated(QStringLiteral("缓存"));
        case ks::persist::Category::Dump:
            return translated(QStringLiteral("转储文件"));
        case ks::persist::Category::Temp:
            return translated(QStringLiteral("临时文件"));
        case ks::persist::Category::Registry:
            return translated(QStringLiteral("注册表"));
        case ks::persist::Category::Certificate:
            return translated(QStringLiteral("证书"));
        case ks::persist::Category::Service:
            return translated(QStringLiteral("服务"));
        case ks::persist::Category::SystemSetting:
            return translated(QStringLiteral("系统设置"));
        case ks::persist::Category::Other:
            return translated(QStringLiteral("其他"));
        case ks::persist::Category::Count:
        default:
            return translated(QStringLiteral("全部类别"));
        }
    }

    // NoticeText：见头文件。
    QString NoticeText(const ks::persist::Notice notice)
    {
        switch (notice)
        {
        case ks::persist::Notice::Silent:
            return translated(QStringLiteral("未告知"));
        case ks::persist::Notice::Partial:
            return translated(QStringLiteral("部分告知"));
        case ks::persist::Notice::OnRequest:
        default:
            return translated(QStringLiteral("已告知"));
        }
    }

    // ProgramText：见头文件。程序名是 ASCII 专名，语言包里登记恒等词条。
    QString ProgramText(const ks::persist::Program program)
    {
        switch (program)
        {
        case ks::persist::Program::Main:
            return translated(QStringLiteral("主程序"));
        case ks::persist::Program::SharedWithLight:
            return translated(QStringLiteral("主程序与 Light 共用"));
        case ks::persist::Program::Driver:
            return translated(QStringLiteral("驱动"));
        case ks::persist::Program::Taskbar:
            return translated(QStringLiteral("Taskbar"));
        case ks::persist::Program::Hud:
            return translated(QStringLiteral("KswordHUD"));
        case ks::persist::Program::Launcher:
            return translated(QStringLiteral("Launcher"));
        case ks::persist::Program::Light:
            return translated(QStringLiteral("KswordARKLight"));
        case ks::persist::Program::ApiMonitor:
            return translated(QStringLiteral("API 监控组件"));
        case ks::persist::Program::Setup:
            return translated(QStringLiteral("安装程序"));
        case ks::persist::Program::BuildScript:
            return translated(QStringLiteral("构建环境脚本"));
        case ks::persist::Program::Mcp:
            return translated(QStringLiteral("KSword MCP"));
        case ks::persist::Program::Count:
        default:
            return QString();
        }
    }

    // RowStateText：见头文件。
    QString RowStateText(const ks::persist::RowState state)
    {
        switch (state)
        {
        case ks::persist::RowState::Exists:
            return translated(QStringLiteral("存在"));
        case ks::persist::RowState::NotFound:
            return translated(QStringLiteral("未发现"));
        case ks::persist::RowState::InUse:
            return translated(QStringLiteral("被占用"));
        case ks::persist::RowState::Unreadable:
            return translated(QStringLiteral("无法读取"));
        case ks::persist::RowState::CannotCheck:
            return translated(QStringLiteral("无法检查"));
        case ks::persist::RowState::QueuedForExit:
            return translated(QStringLiteral("退出时删除"));
        case ks::persist::RowState::IsLink:
        default:
            return translated(QStringLiteral("位置是链接"));
        }
    }

    // HandlingText：见头文件。
    QString HandlingText(const ks::persist::Handling handling)
    {
        switch (handling)
        {
        case ks::persist::Handling::Deletable:
            return translated(QStringLiteral("可删除"));
        case ks::persist::Handling::ExitOnly:
            return translated(QStringLiteral("退出时删除"));
        case ks::persist::Handling::CloseAppFirst:
            return translated(QStringLiteral("先关闭程序"));
        case ks::persist::Handling::AfterRestart:
            return translated(QStringLiteral("重启后删除"));
        case ks::persist::Handling::OwnerPage:
            return translated(QStringLiteral("原页面处理"));
        case ks::persist::Handling::ViewOnly:
            return translated(QStringLiteral("仅查看"));
        case ks::persist::Handling::NeedsAdmin:
        default:
            return translated(QStringLiteral("需管理员"));
        }
    }

    // HandlingToolTip：见头文件。先按原因给说明，原因为空时按处理方式给说明。
    QString HandlingToolTip(const ks::persist::ScanRow& row)
    {
        // 未发现的行没有处理方式可解释。
        if (row.state == ks::persist::RowState::NotFound && row.reason == ks::persist::HandlingReason::None)
        {
            return QString();
        }
        switch (row.reason)
        {
        case ks::persist::HandlingReason::RebuiltOnExit:
            return translated(QStringLiteral("KSword 退出时会重写，只能在退出后删除"));
        case ks::persist::HandlingReason::CurrentSession:
            return translated(QStringLiteral("KSword 正在使用，只能在退出后删除"));
        case ks::persist::HandlingReason::ProcessRunning:
        {
            // process：占用者显示文字；不知道是哪个程序时用通用说明。
            const QString process = processDisplayText(row.blockingProcess, row.blockingPid);
            if (process.isEmpty())
            {
                return translated(QStringLiteral("相关程序正在使用，关闭后再删除"));
            }
            return translated(QStringLiteral("%1 正在使用，关闭后再删除")).arg(process);
        }
        case ks::persist::HandlingReason::SystemProcessLoaded:
            return translated(QStringLiteral("系统进程正在使用，注销或重启后才能删除"));
        case ks::persist::HandlingReason::OwnerPage:
            return ownerOrDefaultTip(row.ownerKey);
        case ks::persist::HandlingReason::DriverRunning:
            return translated(QStringLiteral("用标题栏的 R0 按钮停用驱动后再删除"));
        case ks::persist::HandlingReason::LightReenable:
            return translated(QStringLiteral("在 KswordARKLight 中重新启用后会自动清理"));
        case ks::persist::HandlingReason::SharedOwnership:
            return translated(QStringLiteral("无法确认由 KSword 写入，此页不修改"));
        case ks::persist::HandlingReason::VanishesOnRestart:
            return translated(QStringLiteral("重启后自动消失"));
        case ks::persist::HandlingReason::ServiceStillExists:
            return translated(QStringLiteral("驱动服务仍存在，此页不修改"));
        case ks::persist::HandlingReason::StorageControllerMode:
            return translated(QStringLiteral("驱动以存储控制器方式安装，需先在设备管理器中卸载"));
        case ks::persist::HandlingReason::TaskSchedulerFolder:
            return translated(QStringLiteral("可在 Windows 任务计划程序中删除此空文件夹"));
        case ks::persist::HandlingReason::NeedsAdmin:
            return translated(QStringLiteral("需要以管理员身份运行 KSword 才能删除"));
        case ks::persist::HandlingReason::Unreadable:
            return translated(QStringLiteral("无法读取，错误码 %1")).arg(errorCodeText(row.errorCode));
        case ks::persist::HandlingReason::NotDetectable:
            return translated(QStringLiteral("位置不固定，无法自动检查"));
        case ks::persist::HandlingReason::LinkRejected:
            return translated(QStringLiteral("位置经过链接，此页不删除"));
        case ks::persist::HandlingReason::None:
        default:
            break;
        }
        // 没有原因时按处理方式补一句说明。
        switch (row.handling)
        {
        case ks::persist::Handling::Deletable:
            return deletableTip(row.removal);
        case ks::persist::Handling::ExitOnly:
            return translated(QStringLiteral("KSword 退出时会重写，只能在退出后删除"));
        case ks::persist::Handling::CloseAppFirst:
            return translated(QStringLiteral("相关程序正在使用，关闭后再删除"));
        case ks::persist::Handling::AfterRestart:
            return translated(QStringLiteral("系统进程正在使用，注销或重启后才能删除"));
        case ks::persist::Handling::OwnerPage:
            return ownerOrDefaultTip(row.ownerKey);
        case ks::persist::Handling::ViewOnly:
            return translated(QStringLiteral("无法确认由 KSword 写入，此页不修改"));
        case ks::persist::Handling::NeedsAdmin:
        default:
            return translated(QStringLiteral("需要以管理员身份运行 KSword 才能删除"));
        }
    }

    // RemovalActionText：见头文件。
    QString RemovalActionText(const ks::persist::ScanRow& row)
    {
        switch (row.removal)
        {
        case ks::persist::Removal::Recycle:
            return translated(QStringLiteral("移到回收站"));
        case ks::persist::Removal::DeleteKey:
            return translated(QStringLiteral("删除注册表项"));
        case ks::persist::Removal::DeleteValues:
            return translated(QStringLiteral("删除注册表值"));
        case ks::persist::Removal::DeleteStoppedService:
            return translated(QStringLiteral("删除服务"));
        case ks::persist::Removal::DeleteCertificate:
            return translated(QStringLiteral("删除证书"));
        case ks::persist::Removal::StopSession:
            return translated(QStringLiteral("停止 ETW 会话"));
        case ks::persist::Removal::None:
        default:
            return QString();
        }
    }

    // SkipReasonText：见头文件。先看状态（已不存在、链接），再按处理方式给原因。
    QString SkipReasonText(const ks::persist::ScanRow& row)
    {
        if (row.state == ks::persist::RowState::NotFound)
        {
            return translated(QStringLiteral("已不存在"));
        }
        if (row.state == ks::persist::RowState::IsLink)
        {
            return RowStateText(row.state);
        }
        switch (row.handling)
        {
        case ks::persist::Handling::Deletable:
            // 可删除却不能立即删除：子项为空（例如全部仍在使用）或状态特殊。
            return row.items.empty() ? translated(QStringLiteral("已不存在")) : RowStateText(row.state);
        case ks::persist::Handling::ExitOnly:
            return translated(QStringLiteral("只能退出时删除"));
        case ks::persist::Handling::CloseAppFirst:
            return processRunningText(row.blockingProcess, row.blockingPid);
        case ks::persist::Handling::AfterRestart:
            return translated(QStringLiteral("注销或重启后才能删除"));
        case ks::persist::Handling::OwnerPage:
            return translated(QStringLiteral("需在原页面处理"));
        case ks::persist::Handling::NeedsAdmin:
            return translated(QStringLiteral("需要管理员"));
        case ks::persist::Handling::ViewOnly:
        default:
            return HandlingText(ks::persist::Handling::ViewOnly);
        }
    }

    // ExitSkipReasonText：见头文件。
    QString ExitSkipReasonText(const ks::persist::ScanRow& row)
    {
        if (row.state == ks::persist::RowState::NotFound)
        {
            return translated(QStringLiteral("已不存在"));
        }
        // 受信任的根证书删除时 Windows 会再确认，退出阶段无人应答，不进退出队列。
        if ((row.rowFlags & ks::persist::row_flag::TrustedRootStore) != 0u)
        {
            return translated(QStringLiteral("删除受信任的根证书时，Windows 会再确认一次。"));
        }
        // 可删除或先关闭程序、但清单标为大体积的行不进退出队列。
        if (!row.allowExitQueue
            && (row.handling == ks::persist::Handling::Deletable || row.handling == ks::persist::Handling::CloseAppFirst))
        {
            return translated(QStringLiteral("可能很大，只能立即删除"));
        }
        return SkipReasonText(row);
    }

    // FailureReasonText：见头文件。原始错误码一律放在末尾。
    QString FailureReasonText(const ks::persist::RemoveOutcome& outcome)
    {
        // reason：失败原因主体文字。
        QString reason;
        switch (outcome.failure)
        {
        case ks::persist::RemoveFailure::None:
            return QString();
        case ks::persist::RemoveFailure::NoLongerExists:
            reason = translated(QStringLiteral("已不存在"));
            break;
        case ks::persist::RemoveFailure::LocationChanged:
            reason = translated(QStringLiteral("位置已变化，请重新检查"));
            break;
        case ks::persist::RemoveFailure::IsLink:
            reason = RowStateText(ks::persist::RowState::IsLink);
            break;
        case ks::persist::RemoveFailure::ExitOnly:
            reason = translated(QStringLiteral("只能退出时删除"));
            break;
        case ks::persist::RemoveFailure::ProcessRunning:
            reason = processRunningText(outcome.blockingProcess, 0);
            break;
        case ks::persist::RemoveFailure::OwnerPage:
            reason = translated(QStringLiteral("需在原页面处理"));
            break;
        case ks::persist::RemoveFailure::NeedsAdmin:
            reason = translated(QStringLiteral("需要管理员"));
            break;
        case ks::persist::RemoveFailure::AfterRestart:
            reason = translated(QStringLiteral("注销或重启后才能删除"));
            break;
        case ks::persist::RemoveFailure::RecycleBinUnavailable:
            reason = translated(QStringLiteral("回收站不可用，未删除"));
            break;
        case ks::persist::RemoveFailure::ServiceRunning:
            reason = translated(QStringLiteral("服务正在运行"));
            break;
        case ks::persist::RemoveFailure::InUse:
            reason = translated(QStringLiteral("文件被占用"));
            break;
        case ks::persist::RemoveFailure::DeadlineReached:
        case ks::persist::RemoveFailure::OtherInstanceRunning:
            // 只在退出阶段出现；界面若收到，按“未删除”显示。
            reason = translated(QStringLiteral("未删除"));
            break;
        case ks::persist::RemoveFailure::UntrustedLocation:
            // 路径上某一级的所有者或权限允许其他账户改名、删除：拒绝删除。
            reason = translated(QStringLiteral("其他账户可修改此位置，未删除"));
            break;
        case ks::persist::RemoveFailure::Win32Error:
        default:
            return translated(QStringLiteral("错误码 %1")).arg(errorCodeText(outcome.errorCode));
        }
        // 有错误码时追加在末尾，便于排查。
        if (outcome.errorCode != 0)
        {
            reason += QStringLiteral(" · ") + translated(QStringLiteral("错误码 %1")).arg(errorCodeText(outcome.errorCode));
        }
        return reason;
    }

    // RemoveSummaryText：见头文件。全部删除、部分删除、未删除三类目标分别计数，各自最多列出 3 项。
    QString RemoveSummaryText(const std::vector<ks::persist::RemoveOutcome>& outcomes,
        const std::vector<std::uint32_t>& itemCounts)
    {
        // countsAligned：位置数与回执同序同数时才按下标对应；否则退回按回执计数估算位置总数。
        const bool countsAligned = itemCounts.size() == outcomes.size();
        // removedTargets / recycledTargets：全部删除的目标数与其中移到回收站的目标数。
        qulonglong removedTargets = 0;
        qulonglong recycledTargets = 0;
        // partials：部分删除项“名称: 说明”；partialTargets：部分删除的目标数。
        QStringList partials;
        qulonglong partialTargets = 0;
        // failures：未删除项“名称: 原因”；failedTargets：一处都没删除的目标数。
        QStringList failures;
        qulonglong failedTargets = 0;
        for (std::size_t index = 0; index < outcomes.size(); ++index)
        {
            const ks::persist::RemoveOutcome& outcome = outcomes[index];
            if (outcome.status == ks::persist::RemoveStatus::Removed)
            {
                ++removedTargets;
                if (outcome.recycledItems > 0u)
                {
                    ++recycledTargets;
                }
                continue;
            }
            if (outcome.status == ks::persist::RemoveStatus::PartlyRemoved)
            {
                ++partialTargets;
                if (static_cast<std::size_t>(partials.size()) < kListedFailureLimit)
                {
                    // locationCount：提交时的位置数；对不上时用回执里已删除与失败之和。
                    const qulonglong locationCount = countsAligned
                        ? static_cast<qulonglong>(itemCounts[index])
                        : static_cast<qulonglong>(outcome.removedItems) + static_cast<qulonglong>(outcome.failedItems);
                    partials << QStringLiteral("%1: %2").arg(outcomeTitle(outcome), partialDetailText(outcome, locationCount));
                }
                continue;
            }
            ++failedTargets;
            if (static_cast<std::size_t>(failures.size()) < kListedFailureLimit)
            {
                failures << QStringLiteral("%1: %2").arg(outcomeTitle(outcome), FailureReasonText(outcome));
            }
        }
        // text：先写全部删除的，再写部分删除的，最后写未删除的项与原因。
        QString text = translated(QStringLiteral("已删除 %1 项（%2 项移到回收站）")).arg(removedTargets).arg(recycledTargets);
        if (partialTargets > 0)
        {
            if (partialTargets > static_cast<qulonglong>(partials.size()))
            {
                partials << translated(QStringLiteral("等 %1 项"))
                    .arg(partialTargets - static_cast<qulonglong>(partials.size()));
            }
            text += QStringLiteral(" · ")
                + translated(QStringLiteral("部分删除 %1 项：%2")).arg(partialTargets).arg(partials.join(QStringLiteral(", ")));
        }
        if (failedTargets > 0)
        {
            if (failedTargets > static_cast<qulonglong>(failures.size()))
            {
                failures << translated(QStringLiteral("等 %1 项"))
                    .arg(failedTargets - static_cast<qulonglong>(failures.size()));
            }
            text += QStringLiteral(" · ")
                + translated(QStringLiteral("%1 项未删除：%2")).arg(failedTargets).arg(failures.join(QStringLiteral(", ")));
        }
        return text;
    }

    // RecycleRestoreText：见头文件。进程账户运行期间不变，判断结果缓存在函数内静态变量里。
    QString RecycleRestoreText()
    {
        // otherAccount：移到回收站的文件是否进了别的账户的回收站。
        static const bool otherAccount = recycleGoesToOtherAccount();
        if (otherAccount)
        {
            return translated(QStringLiteral("KSword 正以其他账户运行，文件会移到该账户的回收站，当前登录用户的回收站里看不到。"));
        }
        return translated(QStringLiteral("文件可从回收站还原。"));
    }

    // OwnerPageTitle：见头文件。名称沿用各页面已有的标题词条。
    QString OwnerPageTitle(const std::string& ownerKey)
    {
        if (ownerKey == "page:startup/startup.tab.overview")
        {
            return translated(QStringLiteral("启动项"));
        }
        if (ownerKey == "page:network/https")
        {
            return translated(QStringLiteral("HTTPS解析"));
        }
        if (ownerKey == "page:network/firewall")
        {
            return translated(QStringLiteral("防火墙"));
        }
        if (ownerKey == "page:network/qos")
        {
            return translated(QStringLiteral("QoS 管理"));
        }
        if (ownerKey == "page:misc/misc.boot")
        {
            return translated(QStringLiteral("引导"));
        }
        if (ownerKey == "page:misc/misc.cks")
        {
            return translated(QStringLiteral("CKS 管理"));
        }
        if (ownerKey == "page:memory/ddma")
        {
            // DDMA 为全大写缩写，各语言相同，不进语言包。
            return QStringLiteral("DDMA");
        }
        if (ownerKey == "page:misc/misc.shell")
        {
            return translated(QStringLiteral("Shell 关联管理"));
        }
        if (ownerKey == "settings")
        {
            return translated(QStringLiteral("设置"));
        }
        if (ownerKey == "plugins")
        {
            return translated(QStringLiteral("插件"));
        }
        if (ownerKey == "autostart")
        {
            return translated(QStringLiteral("开机自启"));
        }
        return QString();
    }

    // EntryTitle：见头文件。
    QString EntryTitle(const ks::persist::EntryDef& entry)
    {
        return SourceText(entry.titleSource);
    }

    // EntryWhenText：见头文件。
    QString EntryWhenText(const ks::persist::EntryDef& entry)
    {
        return SourceText(entry.whenSource);
    }

    // EntryAfterText：见头文件。
    QString EntryAfterText(const ks::persist::EntryDef& entry)
    {
        return SourceText(entry.afterSource);
    }

    // RowTitle：见头文件。没有清单定义时退回清单 ID，保证行总有名称。
    QString RowTitle(const ks::persist::ScanRow& row)
    {
        // title：条目标题。
        QString title = row.entry != nullptr ? EntryTitle(*row.entry) : QString::fromStdString(row.entryId);
        if (!row.instanceLabel.empty())
        {
            title += QStringLiteral(" · ") + QString::fromStdWString(row.instanceLabel);
        }
        return title;
    }

    // RowNoteText：见头文件。
    QString RowNoteText(const ks::persist::ScanRow& row)
    {
        // notes：逐条说明片段，最后用分隔符连接。
        QStringList notes;
        // flags：清单标志；没有定义时视为 0。
        const std::uint32_t flags = row.entry != nullptr ? row.entry->flags : 0u;
        if ((flags & ks::persist::flag::UniqueData) != 0u)
        {
            notes << translated(QStringLiteral("唯一副本，删除后无法恢复"));
        }
        // 含敏感信息：按三种敏感标志列出内容类别。
        if ((flags & ks::persist::flag::SensitiveMask) != 0u)
        {
            // kinds：敏感内容类别。
            QStringList kinds;
            if ((flags & ks::persist::flag::SensitiveApiKeys) != 0u)
            {
                kinds << translated(QStringLiteral("在线扫描密钥"));
            }
            if ((flags & ks::persist::flag::SensitivePrivateKeys) != 0u)
            {
                kinds << translated(QStringLiteral("私钥"));
            }
            if ((flags & ks::persist::flag::SensitiveAddresses) != 0u)
            {
                kinds << translated(QStringLiteral("访问过的地址"));
            }
            notes << translated(QStringLiteral("含敏感信息：%1")).arg(kinds.join(QStringLiteral(" / ")));
        }
        // 写入程序：主程序是默认值，只在其它程序写入时说明。
        if (row.entry != nullptr && row.entry->program != ks::persist::Program::Main)
        {
            notes << translated(QStringLiteral("写入程序：%1")).arg(ProgramText(row.entry->program));
        }
        // 注册表值行：列出清单登记的值名，说明删除或交原页面处理都只涉及这些值，所在键与其它值不动
        // （例如环境变量行只涉及 KSWORD_QT_DIR 与 KSWORD_QT_MSBUILD）。
        if (row.unit == ks::persist::UnitKind::RegistryValue && row.entry != nullptr && row.entry->valueNames != nullptr)
        {
            // valueNames：清单里分号分隔的值名，去掉空段与首尾空白后逐个保留。
            QStringList valueNames;
            const QStringList rawNames = QString::fromWCharArray(row.entry->valueNames).split(QLatin1Char(';'), Qt::SkipEmptyParts);
            for (const QString& rawName : rawNames)
            {
                // trimmedName：单个值名去掉首尾空白后的结果；空白段跳过。
                const QString trimmedName = rawName.trimmed();
                if (!trimmedName.isEmpty())
                {
                    valueNames << trimmedName;
                }
            }
            if (!valueNames.isEmpty())
            {
                notes << translated(QStringLiteral("只涉及这些值：%1")).arg(valueNames.join(QStringLiteral(" / ")));
            }
        }
        if ((flags & ks::persist::flag::RebuiltOnStartup) != 0u)
        {
            notes << translated(QStringLiteral("下次启动 KSword 会重新生成"));
        }
        if ((flags & ks::persist::flag::RebuiltOnPageOpen) != 0u)
        {
            notes << translated(QStringLiteral("打开对应页面会重新生成"));
        }
        if ((flags & ks::persist::flag::EffectNextRun) != 0u)
        {
            notes << translated(QStringLiteral("本次运行仍使用已载入的设置"));
        }
        if ((flags & ks::persist::flag::FirstRunMarker) != 0u)
        {
            notes << translated(QStringLiteral("与停靠布局、侧栏状态一起删除时，下次启动按首次使用处理"));
        }
        if ((flags & ks::persist::flag::MayHaveHardLinks) != 0u)
        {
            notes << translated(QStringLiteral("大小含硬链接，实际可释放的空间可能更小"));
        }
        // 本次检查附加的行标志。
        if ((row.rowFlags & ks::persist::row_flag::NewestCopy) != 0u)
        {
            notes << translated(QStringLiteral("最新的一份"));
        }
        if ((row.rowFlags & ks::persist::row_flag::SizeIncomplete) != 0u)
        {
            notes << translated(QStringLiteral("大小统计不完整，实际可能更大"));
        }
        if ((row.rowFlags & ks::persist::row_flag::PartlyUnreadable) != 0u)
        {
            notes << translated(QStringLiteral("部分内容无法读取"));
        }
        if (row.skippedItems > 0u)
        {
            notes << translated(QStringLiteral("%1 个文件仍在使用，本次不处理")).arg(row.skippedItems);
        }
        return notes.join(QStringLiteral(" · "));
    }

    // SizeText：见头文件。
    QString SizeText(const ks::persist::ScanRow& row)
    {
        if (row.sizeBytes < 0)
        {
            return QStringLiteral("—");
        }
        return QString::fromStdString(ks::network::FormatByteCount(static_cast<std::uint64_t>(row.sizeBytes)));
    }

    // SizeToolTip：见头文件。
    QString SizeToolTip(const ks::persist::ScanRow& row)
    {
        if (row.sizeBytes < 0)
        {
            return QString();
        }
        // lines：悬停说明的各行。
        QStringList lines;
        switch (row.unit)
        {
        case ks::persist::UnitKind::File:
        case ks::persist::UnitKind::Directory:
        case ks::persist::UnitKind::FileSet:
            if (row.fileCount > 0u)
            {
                lines << translated(QStringLiteral("%1 个文件")).arg(row.fileCount);
            }
            break;
        case ks::persist::UnitKind::RegistryKey:
        case ks::persist::UnitKind::RegistryValue:
            lines << translated(QStringLiteral("%1 个子键，%2 个值")).arg(row.subkeyCount).arg(row.valueCount);
            break;
        case ks::persist::UnitKind::Service:
        case ks::persist::UnitKind::Certificate:
        case ks::persist::UnitKind::EtwSession:
        case ks::persist::UnitKind::ScheduledTask:
        case ks::persist::UnitKind::FirewallRule:
        case ks::persist::UnitKind::SystemValue:
        default:
            break;
        }
        // 含硬链接时追加说明。
        if (row.entry != nullptr && (row.entry->flags & ks::persist::flag::MayHaveHardLinks) != 0u)
        {
            lines << translated(QStringLiteral("大小含硬链接，实际可释放的空间可能更小"));
        }
        return lines.join(QLatin1Char('\n'));
    }

    // PageIntroMarkdown：见头文件。用户原文，经 QLabel 的 Markdown 渲染，最后一句加粗。
    QString PageIntroMarkdown()
    {
        // copy-lint: markdown, long-form
        return translated(QStringLiteral("不管你用不用反正我自己是个强迫症或者说电子洁癖，我非常讨厌软件在电脑上拉屎，即使这东西真的也就几字节，反正看着不舒服。这里可以看到 KSword 未通知就持久化的内容并管理。不用也可以的，**管不了其他软件**！！"));
    }
}
