#include "OtherDock.h"
#include "../theme.h"
#include "../Internationalization/LanguageManager.h"
#include "../Framework/DestructiveActionConfirmation.h"

// ============================================================
// OtherDock.DesktopSwitch.cpp
// 作用说明：
// 1) 单独承载桌面管理页中的 SwitchDesktop 与右键菜单逻辑；
// 2) 与枚举逻辑拆分，控制单文件规模并保持“按 Tab 分文件”的组织方式；
// 3) 对非当前窗口站的桌面也尝试 OpenDesktopW（直接名/带窗口站名）以提升可达性；
// 4) 切换前的确认框，以及切换后按所选时间自动切回原桌面。
// ============================================================

#include <QApplication>
#include <QClipboard>
#include <QComboBox>
#include <QIcon>
#include <QLabel>
#include <QMenu>
#include <QMessageBox>
#include <QModelIndex>
#include <QStringList>
#include <QTableView>
#include <QTableWidgetItem>
#include <QTimer>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <vector>

namespace
{
    // 桌面管理表格列索引：
    // - 与 OtherDock.Desktop.cpp 保持一致；
    // - 右键菜单和切换逻辑依赖窗口站、桌面、SID、SID详情四类列。
    constexpr int kDesktopColumnWindowStation = 0;
    constexpr int kDesktopColumnDesktopName = 1;
    constexpr int kDesktopColumnSid = 9;
    constexpr int kDesktopColumnSidDetail = 10;

    // data role：
    // - 复用表格项上挂载的窗口站名、桌面名和 SID 元数据；
    // - refreshDesktopList 已负责把这些元数据写入每个单元格。
    constexpr int kDesktopRoleWindowStationName = Qt::UserRole;
    constexpr int kDesktopRoleDesktopName = Qt::UserRole + 1;
    constexpr int kDesktopRoleOwnerSidText = Qt::UserRole + 3;
    constexpr int kDesktopRoleOwnerSidDetailText = Qt::UserRole + 4;

    // DesktopOpenResult：
    // - 作用：描述本次 OpenDesktopW 尝试结果；
    // - 调用：switchToSelectedDesktop 复用，避免重复手写两轮尝试代码。
    struct DesktopOpenResult
    {
        HDESK desktopHandle = nullptr; // desktopHandle：成功打开时返回的桌面句柄。
        QString methodText;            // methodText：成功打开的方法描述。
        QString detailText;            // detailText：失败链或补充说明（只写日志）。
        DWORD errorCode = ERROR_SUCCESS; // errorCode：两轮都失败时最能说明原因的错误码（优先“拒绝访问”）。
    };

    // tryOpenDesktopForSwitch：
    // - 作用：尝试用“桌面名”与“窗口站\桌面名”两种方式打开桌面；
    // - 调用：桌面切换前执行；
    // - 传入 switchAccessMask：本次切换所需权限；
    // - 传出：成功返回桌面句柄，失败返回完整错误链。
    DesktopOpenResult tryOpenDesktopForSwitch(
        const QString& windowStationName,
        const QString& desktopName,
        const ACCESS_MASK switchAccessMask)
    {
        DesktopOpenResult openResult;
        QStringList detailTextList;

        auto tryOpenOnce = [&openResult, &detailTextList, switchAccessMask](const QString& candidateName, const QString& tag) -> bool {
            if (candidateName.trimmed().isEmpty())
            {
                return false;
            }
            HDESK desktopHandle = ::OpenDesktopW(
                reinterpret_cast<LPCWSTR>(candidateName.utf16()),
                0,
                FALSE,
                switchAccessMask);
            if (desktopHandle != nullptr)
            {
                openResult.desktopHandle = desktopHandle;
                openResult.methodText = tag;
                openResult.detailText = QStringLiteral("OpenDesktopW 成功");
                return true;
            }
            const DWORD openErrorCode = ::GetLastError(); // openErrorCode：本轮打开失败的错误码。
            detailTextList << QStringLiteral("%1=错误码%2").arg(tag).arg(openErrorCode);
            // “拒绝访问”比“找不到”更能说明原因：任何一轮拿到它就以它为准，否则保留第一轮的错误码。
            if (openResult.errorCode == ERROR_SUCCESS || openErrorCode == ERROR_ACCESS_DENIED)
            {
                openResult.errorCode = openErrorCode;
            }
            return false;
        };

        if (tryOpenOnce(desktopName, QStringLiteral("直接名")))
        {
            return openResult;
        }

        const QString qualifiedDesktopName = windowStationName.trimmed().isEmpty()
            ? QString()
            : QStringLiteral("%1\\%2").arg(windowStationName, desktopName);
        if (qualifiedDesktopName.compare(desktopName, Qt::CaseInsensitive) != 0
            && tryOpenOnce(qualifiedDesktopName, QStringLiteral("带窗口站名")))
        {
            return openResult;
        }

        openResult.detailText = detailTextList.join(QStringLiteral("；"));
        return openResult;
    }

    // findRetainedDesktopHandle：
    // - 作用：在 OtherDock 保留的新建桌面句柄列表中查找目标桌面；
    // - 调用：OpenDesktopW 失败后作为私有 DACL 桌面的切换回退路径；
    // - 返回：命中时返回 HDESK，未命中返回 nullptr。
    HDESK findRetainedDesktopHandle(
        const std::vector<OtherDock::CreatedDesktopRecord>& desktopRecords,
        const QString& windowStationName,
        const QString& desktopName)
    {
        for (const OtherDock::CreatedDesktopRecord& record : desktopRecords)
        {
            if (record.desktopHandle == nullptr)
            {
                continue;
            }
            const bool stationMatched = record.windowStationName.isEmpty()
                || windowStationName.isEmpty()
                || QString::compare(record.windowStationName, windowStationName, Qt::CaseInsensitive) == 0;
            const bool desktopMatched = QString::compare(record.desktopName, desktopName, Qt::CaseInsensitive) == 0;
            const bool switchAccessPresent = (record.desiredAccess & DESKTOP_SWITCHDESKTOP) != 0;
            if (stationMatched && desktopMatched && switchAccessPresent)
            {
                return reinterpret_cast<HDESK>(record.desktopHandle);
            }
        }
        return nullptr;
    }

    // kDefaultDesktopReturnSeconds：读不到“自动切回”下拉框时使用的秒数，与下拉框默认项一致。
    constexpr int kDefaultDesktopReturnSeconds = 30;

    // kDesktopReturnCheckIntervalMs：等待自动切回期间的检查间隔（毫秒）。
    constexpr int kDesktopReturnCheckIntervalMs = 1000;

    // readUserObjectName：
    // - 作用：读取窗口站或桌面句柄的名称；
    // - 调用：判断本程序所在桌面、判断当前输入桌面时使用；
    // - 传入 objectHandle：窗口站或桌面句柄，由调用方负责关闭；
    // - 返回：对象名称，句柄为空或读取失败时返回空字符串。
    QString readUserObjectName(HANDLE objectHandle)
    {
        if (objectHandle == nullptr)
        {
            return QString();
        }
        wchar_t nameBuffer[256] = {};
        DWORD neededBytes = 0;
        if (::GetUserObjectInformationW(objectHandle, UOI_NAME, nameBuffer, sizeof(nameBuffer) - sizeof(wchar_t), &neededBytes) == FALSE)
        {
            return QString();
        }
        return QString::fromWCharArray(nameBuffer);
    }

    // isCurrentThreadDesktop：
    // - 作用：判断目标桌面是否就是本程序 GUI 线程所在的桌面；
    // - 调用：切换确认前使用，切换到自身所在桌面不会让本程序窗口消失；
    // - 返回：桌面名一致且窗口站一致（或无法读取窗口站名）时返回 true。
    bool isCurrentThreadDesktop(const QString& windowStationName, const QString& desktopName)
    {
        const QString ownDesktopName = readUserObjectName(::GetThreadDesktop(::GetCurrentThreadId()));
        const QString ownStationName = readUserObjectName(::GetProcessWindowStation());
        return !ownDesktopName.isEmpty()
            && ownDesktopName.compare(desktopName, Qt::CaseInsensitive) == 0
            && (ownStationName.isEmpty() || ownStationName.compare(windowStationName, Qt::CaseInsensitive) == 0);
    }

    // desktopReturnDelayText：
    // - 作用：把自动切回秒数写成“30 秒”“5 分钟”；
    // - 调用：切换确认框；
    // - 传入 seconds：大于 0 的秒数；
    // - 返回：已按当前界面语言翻译的时间文字。
    QString desktopReturnDelayText(const int seconds)
    {
        if (seconds >= 60 && seconds % 60 == 0)
        {
            return ks::i18n::sourceText(QStringLiteral("%1 分钟")).arg(seconds / 60);
        }
        return ks::i18n::sourceText(QStringLiteral("%1 秒")).arg(seconds);
    }

    // appendWindowsErrorCode：
    // - 作用：在说明文字后另起一行附上 Windows 错误码；
    // - 传入 messageText：说明文字；errorCode：错误码，0 表示系统没有给出错误码；
    // - 返回：拼好的文字，错误码为 0 时原样返回说明文字。
    QString appendWindowsErrorCode(const QString& messageText, const DWORD errorCode)
    {
        if (errorCode == ERROR_SUCCESS)
        {
            return messageText;
        }
        return messageText
            + QLatin1Char('\n')
            + ks::i18n::sourceText(QStringLiteral("Windows 错误码：%1。")).arg(errorCode);
    }

    // desktopOpenFailureText：
    // - 作用：打开目标桌面失败时，按错误码写出“原因 + 怎么办”，末尾附错误码；
    // - 调用：switchToSelectedDesktop 中两轮打开都失败、且本进程没有保留该桌面句柄时；
    // - 传入 errorCode：tryOpenDesktopForSwitch 选出的错误码，0 表示系统没有给出；
    // - 返回：已翻译、可直接写入桌面管理页状态标签的文字。
    QString desktopOpenFailureText(const DWORD errorCode)
    {
        QString reasonText; // reasonText：按错误码选出的原因与处理建议。
        switch (errorCode)
        {
        case ERROR_ACCESS_DENIED:
            // 拒绝访问：Winlogon 等系统桌面只允许系统账户打开；其他程序建的桌面可能限制了访问权限。
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：当前账户没有打开这个桌面的权限。Winlogon 等系统桌面不能从这里切换；其他程序建的桌面可以用管理员身份运行 KSword 后重试。"));
            break;
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_INVALID_NAME:
            // 找不到：桌面已关闭，或不在本程序所在的窗口站里（按名称只能打开同一窗口站的桌面）。
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：找不到这个桌面，它可能已经关闭，或不在 KSword 所在的窗口站里。刷新桌面列表后重试。"));
            break;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:
        case ERROR_NO_SYSTEM_RESOURCES:
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：系统资源不足。关闭一些程序后重试。"));
            break;
        default:
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：打不开这个桌面，切换没有进行。刷新桌面列表后重试。"));
            break;
        }
        return appendWindowsErrorCode(reasonText, errorCode);
    }

    // desktopSwitchFailureText：
    // - 作用：已拿到桌面句柄、但切换本身失败时，按错误码写出“原因 + 怎么办”，末尾附错误码；
    // - 调用：switchToSelectedDesktop 中 SwitchDesktop 失败（含本进程保留句柄的回退路径）时；
    // - 传入 errorCode：SwitchDesktop 失败后的错误码，0 表示系统没有给出；
    // - 返回：已翻译、可直接写入桌面管理页状态标签的文字。
    QString desktopSwitchFailureText(const DWORD errorCode)
    {
        QString reasonText; // reasonText：按错误码选出的原因与处理建议。
        switch (errorCode)
        {
        case ERROR_INVALID_HANDLE:
            // 句柄失效：本进程保存的桌面句柄对应的桌面已不存在。
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：KSword 保存的桌面句柄已经失效。刷新桌面列表后重试。"));
            break;
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:
        case ERROR_NO_SYSTEM_RESOURCES:
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：系统资源不足。关闭一些程序后重试。"));
            break;
        default:
            // 拒绝访问或没有错误码：Windows 只允许切换到交互窗口站里的桌面，安全桌面显示期间也不允许切换。
            reasonText = ks::i18n::sourceText(QStringLiteral(
                "无法切换桌面：Windows 拒绝了这次切换。只有交互窗口站（WinSta0）里的桌面能切换；锁屏或 UAC 提示显示时也不能切换，回到正常桌面后重试。"));
            break;
        }
        return appendWindowsErrorCode(reasonText, errorCode);
    }
}

int OtherDock::selectedDesktopReturnSeconds() const
{
    if (m_desktopReturnCombo == nullptr)
    {
        return kDefaultDesktopReturnSeconds;
    }
    return m_desktopReturnCombo->currentData().toInt();
}

bool OtherDock::confirmDesktopSwitch(
    QWidget* const dialogParent,
    const QString& actionTitle,
    const QString& targetText,
    const QString& effectText,
    const int returnSeconds)
{
    // returnText：本次怎样返回。只写已经实现的方式，不自动切回时提醒可能回不来。
    QString returnText;
    if (returnSeconds > 0)
    {
        returnText = ks::i18n::sourceText(QStringLiteral(
            "%1后 KSword 会自动切回当前桌面。请让 KSword 保持运行，提前退出则不会切回。"))
            .arg(desktopReturnDelayText(returnSeconds));
    }
    else
    {
        returnText = ks::i18n::sourceText(QStringLiteral(
            "不会自动切回：切换后看不到 KSword，目标桌面上没有能切换桌面的程序时，可能无法返回。建议取消后在桌面管理页的“自动切回”中选一个时间。"));
    }

    // 返回方式每次都要让用户看到，这里使用不带“不再弹出”的确认框。
    ks::ui::DestructiveConfirmRequest request;
    request.actionTitle = actionTitle;
    request.targetDescription = ks::i18n::sourceText(QStringLiteral("目标：%1")).arg(targetText);
    request.riskDescription = effectText + QStringLiteral("\n\n") + returnText;
    return ks::ui::confirmDestructiveAction(dialogParent, request);
}

bool OtherDock::prepareDesktopReturn(
    const int returnSeconds,
    DesktopReturnPlan& planOut,
    QString& errorTextOut)
{
    planOut = DesktopReturnPlan{};
    errorTextOut.clear();
    if (returnSeconds <= 0)
    {
        return true;
    }

    // 切换前打开当前输入桌面：切换权限用于切回，读取权限用于取得名称。
    const HDESK inputDesktop = ::OpenInputDesktop(
        0,
        FALSE,
        DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS);
    DWORD errorCode = inputDesktop != nullptr ? ERROR_SUCCESS : ::GetLastError();
    QString inputDesktopName;
    if (inputDesktop != nullptr)
    {
        // 句柄交给 shared_ptr：放弃本次切换、切回成功或窗口销毁时都只关闭一次。
        planOut.originalDesktop = std::shared_ptr<void>(inputDesktop, [](void* handle) {
            ::CloseDesktop(static_cast<HDESK>(handle));
        });
        inputDesktopName = readUserObjectName(inputDesktop);
        if (inputDesktopName.isEmpty())
        {
            errorCode = ::GetLastError();
        }
    }
    if (inputDesktopName.isEmpty())
    {
        planOut = DesktopReturnPlan{};
        errorTextOut = appendWindowsErrorCode(
            ks::i18n::sourceText(QStringLiteral(
                "无法准备自动切回，操作已停止。请稍后重试，或在桌面管理页的“自动切回”中选“不自动切回”。")),
            errorCode);
        return false;
    }

    planOut.originalName = inputDesktopName;
    planOut.delaySeconds = returnSeconds;
    return true;
}

void OtherDock::startDesktopReturn(const DesktopReturnPlan& plan, const QString& targetDesktopName)
{
    // 能再次发起切换说明用户已经回到本程序所在桌面，上一轮计时和说明不再有效。
    finishDesktopReturn(QString());

    // 选了“不自动切回”，或者目标就是切换前的桌面时，不需要计时。
    if (!plan.originalDesktop
        || targetDesktopName.compare(plan.originalName, Qt::CaseInsensitive) == 0)
    {
        return;
    }

    m_desktopReturnPlan = plan;
    m_desktopReturnDeadline.setRemainingTime(static_cast<qint64>(plan.delaySeconds) * 1000);
    m_desktopReturnFailureLogged = false;
    if (m_desktopReturnTimer == nullptr)
    {
        m_desktopReturnTimer = new QTimer(this);
        m_desktopReturnTimer->setInterval(kDesktopReturnCheckIntervalMs);
        connect(m_desktopReturnTimer, &QTimer::timeout, this, [this]() {
            checkDesktopReturn();
        });
    }
    m_desktopReturnTimer->start();
}

void OtherDock::checkDesktopReturn()
{
    if (!m_desktopReturnPlan.originalDesktop)
    {
        finishDesktopReturn(QString());
        return;
    }

    // 先看输入桌面是否已经是原桌面：用户自己回来后停止计时，不再切换。
    // 锁屏或 UAC 安全桌面期间可能打不开输入桌面，此时按尚未返回处理。
    const HDESK inputDesktop = ::OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS);
    if (inputDesktop != nullptr)
    {
        const QString inputDesktopName = readUserObjectName(inputDesktop);
        ::CloseDesktop(inputDesktop);
        if (inputDesktopName.compare(m_desktopReturnPlan.originalName, Qt::CaseInsensitive) == 0)
        {
            finishDesktopReturn(ks::i18n::sourceText(QStringLiteral("已回到原桌面，自动切回已停止。")));
            return;
        }
    }

    if (!m_desktopReturnDeadline.hasExpired())
    {
        return;
    }

    // 到时间后切回原桌面。先清零错误码，SwitchDesktop 失败时不一定会设置它。
    ::SetLastError(ERROR_SUCCESS);
    const BOOL returned = ::SwitchDesktop(static_cast<HDESK>(m_desktopReturnPlan.originalDesktop.get()));
    const DWORD errorCode = returned != FALSE ? ERROR_SUCCESS : ::GetLastError();
    if (returned != FALSE)
    {
        kLogEvent returnEvent;
        info << returnEvent
            << "[OtherDock] 已自动切回原桌面, desktop="
            << m_desktopReturnPlan.originalName.toStdString()
            << eol;
        finishDesktopReturn(ks::i18n::sourceText(QStringLiteral("已按设定的时间自动切回原桌面。")));
        return;
    }

    // 切回失败（例如正在锁屏）时保留句柄和计时，下一秒再试；页面留下说明，日志只记第一次。
    showDesktopReturnMessage(appendWindowsErrorCode(
        ks::i18n::sourceText(QStringLiteral("自动切回失败，KSword 会每秒重试，直到回到原桌面。")),
        errorCode));
    if (!m_desktopReturnFailureLogged)
    {
        m_desktopReturnFailureLogged = true;
        kLogEvent returnEvent;
        warn << returnEvent
            << "[OtherDock] 自动切回原桌面失败，将继续重试, desktop="
            << m_desktopReturnPlan.originalName.toStdString()
            << ", code="
            << errorCode
            << eol;
    }
}

void OtherDock::finishDesktopReturn(const QString& messageText)
{
    if (m_desktopReturnTimer != nullptr)
    {
        m_desktopReturnTimer->stop();
    }
    // 释放最后一个持有者，关闭原桌面句柄。
    m_desktopReturnPlan = DesktopReturnPlan{};
    showDesktopReturnMessage(messageText);
}

void OtherDock::showDesktopReturnMessage(const QString& messageText)
{
    if (m_desktopReturnLabel == nullptr)
    {
        return;
    }
    m_desktopReturnLabel->setText(messageText);
    m_desktopReturnLabel->setVisible(!messageText.isEmpty());
}

void OtherDock::switchToSelectedDesktop()
{
    // actionEvent：整条“读取选中行 -> OpenDesktopW -> SwitchDesktop”流程共用一条日志事件。
    kLogEvent actionEvent;

    if (m_desktopTable == nullptr || m_desktopStatusLabel == nullptr || m_desktopTable->currentIndex().row() < 0)
    {
        warn << actionEvent
            << "[OtherDock] 切换桌面失败：未选中目标桌面。"
            << eol;
        if (m_desktopStatusLabel != nullptr)
        {
            m_desktopStatusLabel->setText(QStringLiteral("请先选择要切换的桌面。"));
        }
        return;
    }

    // row/windowStationItem/desktopItem：从当前行中取出切换所需的窗口站名与桌面名。
    const int row = m_desktopTable->currentIndex().row();
    const auto windowStationItem = m_desktopTable->model()->index(row, kDesktopColumnWindowStation);
    const auto desktopItem = m_desktopTable->model()->index(row, kDesktopColumnDesktopName);
    if (!windowStationItem.isValid() || !desktopItem.isValid())
    {
        err << actionEvent
            << "[OtherDock] 切换桌面失败：目标行缺少窗口站或桌面列。"
            << eol;
        m_desktopStatusLabel->setText(QStringLiteral("切换失败：选中行缺少窗口站或桌面信息。"));
        return;
    }

    // windowStationName/desktopName：来自刷新阶段写入的行元数据。
    const QString windowStationName = windowStationItem.data(kDesktopRoleWindowStationName).toString().trimmed();
    const QString desktopName = desktopItem.data(kDesktopRoleDesktopName).toString().trimmed();
    if (windowStationName.isEmpty() || desktopName.isEmpty())
    {
        err << actionEvent
            << "[OtherDock] 切换桌面失败：窗口站名或桌面名为空。"
            << eol;
        m_desktopStatusLabel->setText(QStringLiteral("切换失败：窗口站名或桌面名为空。"));
        return;
    }

    if (desktopName.startsWith('<') && desktopName.endsWith('>'))
    {
        warn << actionEvent
            << "[OtherDock] 切换桌面失败：选中行不是可切换的真实桌面, station="
            << windowStationName.toStdString()
            << ", desktop="
            << desktopName.toStdString()
            << eol;
        m_desktopStatusLabel->setText(QStringLiteral("切换失败：当前行是状态占位项，不是真实桌面。"));
        return;
    }

    // 切换前确认：目标就是本程序所在桌面时切换不会隐藏任何窗口，不弹确认，也不需要自动切回。
    const bool leavesOwnDesktop = !isCurrentThreadDesktop(windowStationName, desktopName);
    const int returnSeconds = leavesOwnDesktop ? selectedDesktopReturnSeconds() : 0;
    if (leavesOwnDesktop
        && !confirmDesktopSwitch(
            this,
            ks::i18n::sourceText(QStringLiteral("切换桌面")),
            QStringLiteral("%1\\%2").arg(windowStationName, desktopName),
            ks::i18n::sourceText(QStringLiteral(
                "切换后，当前桌面上的所有窗口（包括本程序）会暂时看不到。"
                "若目标是新建的空桌面，上面没有任何窗口，也不会自动启动任何程序。")),
            returnSeconds))
    {
        info << actionEvent
            << "[OtherDock] 用户取消切换桌面, station="
            << windowStationName.toStdString()
            << ", desktop="
            << desktopName.toStdString()
            << eol;
        return;
    }

    // returnPlan：切换前先备好回来的句柄；准备失败时不切换，避免确认框里承诺的自动切回落空。
    DesktopReturnPlan returnPlan;
    QString returnErrorText;
    if (!prepareDesktopReturn(returnSeconds, returnPlan, returnErrorText))
    {
        err << actionEvent
            << "[OtherDock] 切换桌面已停止：无法准备自动切回, detail="
            << returnErrorText.toStdString()
            << eol;
        m_desktopStatusLabel->setText(returnErrorText);
        return;
    }

    info << actionEvent
        << "[OtherDock] 开始切换桌面, station="
        << windowStationName.toStdString()
        << ", desktop="
        << desktopName.toStdString()
        << ", returnSeconds="
        << returnSeconds
        << eol;

    // openResult：无论是否当前窗口站，都执行两轮 OpenDesktopW 尝试。
    const DesktopOpenResult openResult = tryOpenDesktopForSwitch(
        windowStationName,
        desktopName,
        DESKTOP_SWITCHDESKTOP | DESKTOP_READOBJECTS);
    if (openResult.desktopHandle == nullptr)
    {
        err << actionEvent
            << "[OtherDock] 切换桌面失败：OpenDesktopW失败, station="
            << windowStationName.toStdString()
            << ", desktop="
            << desktopName.toStdString()
            << ", detail="
            << openResult.detailText.toStdString()
            << ", code="
            << openResult.errorCode
            << eol;
        HDESK retainedDesktopHandle = findRetainedDesktopHandle(
            m_createdDesktopHandles,
            windowStationName,
            desktopName);
        if (retainedDesktopHandle == nullptr)
        {
            // 两轮打开都失败、也没有保留句柄：页面写原因与怎么办，打开细节只留在日志里。
            m_desktopStatusLabel->setText(desktopOpenFailureText(openResult.errorCode));
            return;
        }

        // 先清零错误码：SwitchDesktop 失败时不一定会设置它，避免显示上一步的旧错误码。
        ::SetLastError(ERROR_SUCCESS);
        const BOOL retainedSwitchOk = ::SwitchDesktop(retainedDesktopHandle);
        const DWORD retainedSwitchErrorCode = retainedSwitchOk ? ERROR_SUCCESS : ::GetLastError();
        if (retainedSwitchOk == FALSE)
        {
            err << actionEvent
                << "[OtherDock] 切换桌面失败：保留句柄 SwitchDesktop 失败, station="
                << windowStationName.toStdString()
                << ", desktop="
                << desktopName.toStdString()
                << ", code="
                << retainedSwitchErrorCode
                << eol;
            // 保留句柄也切换失败：按切换阶段的错误码写原因与怎么办。
            m_desktopStatusLabel->setText(desktopSwitchFailureText(retainedSwitchErrorCode));
            return;
        }

        info << actionEvent
            << "[OtherDock] 切换桌面成功（保留句柄）, station="
            << windowStationName.toStdString()
            << ", desktop="
            << desktopName.toStdString()
            << eol;
        m_desktopStatusLabel->setText(
            QStringLiteral("切换成功：%1\\%2（方式=本进程保留句柄）")
            .arg(windowStationName, desktopName));
        startDesktopReturn(returnPlan, desktopName);
        refreshDesktopList();
        return;
    }

    // 先清零错误码：SwitchDesktop 失败时不一定会设置它，避免显示打开阶段留下的旧错误码。
    ::SetLastError(ERROR_SUCCESS);
    const BOOL switchOk = ::SwitchDesktop(openResult.desktopHandle);
    const DWORD switchErrorCode = switchOk ? ERROR_SUCCESS : ::GetLastError();
    ::CloseDesktop(openResult.desktopHandle);

    if (switchOk == FALSE)
    {
        err << actionEvent
            << "[OtherDock] 切换桌面失败：SwitchDesktop失败, station="
            << windowStationName.toStdString()
            << ", desktop="
            << desktopName.toStdString()
            << ", openMethod="
            << openResult.methodText.toStdString()
            << ", code="
            << switchErrorCode
            << eol;
        // 切换失败：页面写原因与怎么办，接口名与打开方式只留在日志里。
        m_desktopStatusLabel->setText(desktopSwitchFailureText(switchErrorCode));
        return;
    }

    info << actionEvent
        << "[OtherDock] 切换桌面成功, station="
        << windowStationName.toStdString()
        << ", desktop="
        << desktopName.toStdString()
        << ", openMethod="
        << openResult.methodText.toStdString()
        << eol;
    m_desktopStatusLabel->setText(
        QStringLiteral("切换成功：%1\\%2（方式=%3）")
        .arg(windowStationName, desktopName, openResult.methodText));
    startDesktopReturn(returnPlan, desktopName);
    refreshDesktopList();
}

void OtherDock::showDesktopContextMenu(const QPoint& localPos)
{
    // 桌面表右键菜单：提供“转到桌面 / 查看SID详情 / 复制SID / 复制完整桌面名 / 刷新”。
    if (m_desktopTable == nullptr)
    {
        return;
    }

    const QModelIndex indexAtPos = m_desktopTable->indexAt(localPos);
    if (!indexAtPos.isValid())
    {
        return;
    }

    const int row = indexAtPos.row();
    m_desktopTable->selectRow(row);

    // stationItem/desktopItem/sidItem/sidDetailItem：收集右键菜单后续动作依赖的数据。
    const auto stationItem = m_desktopTable->model()->index(row, kDesktopColumnWindowStation);
    const auto desktopItem = m_desktopTable->model()->index(row, kDesktopColumnDesktopName);
    const auto sidItem = m_desktopTable->model()->index(row, kDesktopColumnSid);
    const auto sidDetailItem = m_desktopTable->model()->index(row, kDesktopColumnSidDetail);
    if (!stationItem.isValid() || !desktopItem.isValid())
    {
        return;
    }

    const QString windowStationName = stationItem.data(kDesktopRoleWindowStationName).toString().trimmed();
    const QString desktopName = desktopItem.data(kDesktopRoleDesktopName).toString().trimmed();
    const QString sidText = sidItem.isValid()
        ? sidItem.data(kDesktopRoleOwnerSidText).toString().trimmed()
        : QString();
    const QString sidDetailText = sidDetailItem.isValid()
        ? sidDetailItem.data(kDesktopRoleOwnerSidDetailText).toString().trimmed()
        : QString();
    const QString qualifiedDesktopName = QStringLiteral("%1\\%2").arg(windowStationName, desktopName);

    QMenu menu(this);
    // 显式填充菜单背景，避免浅色模式下继承透明样式出现黑底。
    menu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* goDesktopAction = menu.addAction(QIcon(":/Icon/desktop_switch.svg"), QStringLiteral("转到桌面"));
    QAction* createDesktopAction = menu.addAction(QIcon(":/Icon/desktop_create.svg"), QStringLiteral("新建桌面"));
    QAction* sidDetailAction = menu.addAction(QIcon(":/Icon/process_details.svg"), QStringLiteral("查看SID详情"));
    QAction* copySidAction = menu.addAction(QIcon(":/Icon/log_track.svg"), QStringLiteral("复制SID"));
    QAction* copyDesktopAction = menu.addAction(QIcon(":/Icon/process_tree.svg"), QStringLiteral("复制完整桌面名"));
    menu.addSeparator();
    QAction* refreshAction = menu.addAction(QIcon(":/Icon/process_refresh.svg"), QStringLiteral("刷新桌面列表"));

    const bool isPlaceholderDesktop = desktopName.startsWith('<') && desktopName.endsWith('>');
    goDesktopAction->setEnabled(!isPlaceholderDesktop);
    sidDetailAction->setEnabled(!sidDetailText.trimmed().isEmpty());
    copySidAction->setEnabled(!sidText.trimmed().isEmpty());

    QAction* selectedAction = menu.exec(m_desktopTable->viewport()->mapToGlobal(localPos));
    if (selectedAction == nullptr)
    {
        return;
    }

    if (selectedAction == goDesktopAction)
    {
        switchToSelectedDesktop();
        return;
    }

    if (selectedAction == createDesktopAction)
    {
        showCreateDesktopDialog();
        return;
    }

    if (selectedAction == sidDetailAction)
    {
        QMessageBox::information(
            this,
            QStringLiteral("SID详情"),
            QStringLiteral("对象：%1\nSID：%2\n\n%3")
                .arg(qualifiedDesktopName, sidText.isEmpty() ? QStringLiteral("<空>") : sidText, sidDetailText));
        return;
    }

    if (selectedAction == copySidAction)
    {
        QApplication::clipboard()->setText(sidText);
        if (m_desktopStatusLabel != nullptr)
        {
            m_desktopStatusLabel->setText(QStringLiteral("已复制 SID：%1").arg(sidText));
        }
        return;
    }

    if (selectedAction == copyDesktopAction)
    {
        QApplication::clipboard()->setText(qualifiedDesktopName);
        if (m_desktopStatusLabel != nullptr)
        {
            m_desktopStatusLabel->setText(QStringLiteral("已复制桌面名：%1").arg(qualifiedDesktopName));
        }
        return;
    }

    if (selectedAction == refreshAction)
    {
        refreshDesktopList();
    }
}
