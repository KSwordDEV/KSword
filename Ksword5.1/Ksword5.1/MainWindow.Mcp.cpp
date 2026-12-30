#include "Framework.h"
#include "MainWindow.h"
#include "Internationalization/LanguageManager.h"
#include "UI/McpLocalBridge.h"
#include "UI/McpHexCanvasAdapter.h"
#include "../../shared/usermode/KswordMcpProtocol.h"

#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonObject>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QTimer>
#include <memory>

namespace
{
    // 授权确认框弹出后，授权按钮保持禁用的毫秒数；防止弹出瞬间的误点或连击落在授权上。
    constexpr int kMcpConsentAllowDelayMs = 1000;

    // 把进程名/路径中的控制字符与 Unicode 格式字符（如 U+202E 从右向左覆盖）写成 [U+XXXX]。
    // 文件名由对方进程决定，不处理就能把显示内容伪装成别的程序。输入原文，返回可安全显示的文本。
    QString visibleProcessText(const QString& text)
    {
        QString visible; // 逐码位转写后的显示文本。
        visible.reserve(text.size());
        const QList<uint> codePoints = text.toUcs4(); // 按码位遍历，补充平面的格式字符也能识别。
        for (const uint codePoint : codePoints)
        {
            const char32_t value = static_cast<char32_t>(codePoint); // 当前码位。
            const QChar::Category category = QChar::category(value);
            if (category == QChar::Other_Control || category == QChar::Other_Format)
            {
                visible += QStringLiteral("[U+%1]").arg(codePoint, 4, 16, QLatin1Char('0')).toUpper();
                continue;
            }
            visible += QString::fromUcs4(&value, 1);
        }
        return visible;
    }
}

// 输入本次会话目标状态；不保存偏好。停止销毁旧控制器，下次启用建立全新对象身份。
void MainWindow::setMcpServiceEnabled(bool enabled)
{
    kLogEvent mcpEvent; // 本次启停调用链的统一日志事件，不包含用户输入或令牌。
    if (!enabled)
    {
        if (m_mcpLocalBridge)
        {
            // close 先取消排队动作并释放管道；延迟销毁保护从 MCP 动作回调进入的栈。
            m_mcpLocalBridge->close();
            m_mcpLocalBridge->deleteLater();
            m_mcpLocalBridge = nullptr;
            info << mcpEvent << ks::i18n::sourceText(QStringLiteral("本地 MCP 服务已停止。"))
                .toUtf8().toStdString() << eol;
            appendMcpOperationLog(ks::i18n::sourceText(QStringLiteral("本地 MCP 服务已停止。")));
        }
        m_mcpServiceError.clear();
        emit mcpServiceStateChanged(false, QString(), QString());
        return;
    }
    if (m_mcpLocalBridge && m_mcpLocalBridge->isListening())
    {
        // 重复启用只回报现状，不能创建第二个服务或重置仍有效的对象 ID。
        emit mcpServiceStateChanged(true, m_mcpLocalBridge->endpoint(), QString());
        return;
    }
    if (m_mcpUacConsentBox)
    {
        // 客户端授权确认框还开着：保留等待中的桥，用户决定后由确认框继续启动。
        return;
    }

    if (m_mcpLocalBridge)
    {
        // 非监听实例也先清理，保证重试不会遗留旧控制器或排队连接。
        m_mcpLocalBridge->close();
        m_mcpLocalBridge->deleteLater();
        m_mcpLocalBridge = nullptr;
    }

    // 每次启用都借用真实 Dock 目录和懒加载导航，不提前创建所有业务页面。
    m_mcpLocalBridge = new ks::ui::McpLocalBridge(this, [this]()
    {
        QJsonArray pages; // 当前主程序已登记的一级 Dock 目录。
        for (ads::CDockWidget* dock : collectSearchableDockWidgets())
        {
            if (!dock)
            {
                continue;
            }
            const QString id = dock->objectName(); // 原布局恢复使用的稳定英文键。
            const bool initialized = !dock->property("ks_lazy_key").isValid()
                || dock->property("ks_lazy_initialized").toBool();
            pages.append(QJsonObject{{QStringLiteral("id"), id},
                {QStringLiteral("title"), dock->windowTitle()},
                {QStringLiteral("initialized"), initialized}});
        }
        return pages;
    }, [this](const QString& pageId) -> QWidget*
    {
        // 原有业务导航保持不变，初始化期间的占位页不可作为成功打开的页面。
        for (ads::CDockWidget* dock : collectSearchableDockWidgets())
        {
            if (dock && dock->objectName() == pageId)
            {
                if (dock->property("ks_lazy_initializing").toBool())
                {
                    return nullptr;
                }
                QPointer<ads::CDockWidget> guardedDock(dock); // 初始化期间允许事件循环重入。
                activateDockForSearchNavigation(dock);
                if (!guardedDock || (guardedDock->property("ks_lazy_key").isValid()
                    && !guardedDock->property("ks_lazy_initialized").toBool()))
                {
                    return nullptr;
                }
                return guardedDock->widget();
            }
        }
        return nullptr;
    });
    // 接收方由主窗口持有，日志只进入内存；设置页通过排队信号消费，避免传输栈重入。
    const QPointer<MainWindow> host(this); // 服务关闭或窗口销毁后不再使用裸宿主。
    m_mcpLocalBridge->setActivitySink([host](const QString& pattern, const QStringList& arguments)
    {
        if (host)
        {
            // 底层保持 Qt 独立，主程序按当前语言翻译固定模板后再填入安全元数据。
            QString text = ks::i18n::sourceText(pattern); // 翻译模板，不翻译 ID、方法和机器码。
            for (const QString& argument : arguments)
            {
                text = text.arg(argument);
            }
            host->appendMcpOperationLog(text);
        }
    });
    ks::ui::registerMcpHexCanvasAdapter(m_mcpLocalBridge); // 自绘画布仍只读取现有缓存。
    if (m_mcpLocalBridge->uacClientGrant() == ks::ui::McpUacClientGrant::Pending)
    {
        // 任何普通权限进程都能带授权参数启动 KSword，UAC 窗口也不显示它是谁；
        // 先由用户在本窗口确认客户端，再创建管道。确认前发起方的启动器会等待管道出现。
        appendMcpOperationLog(ks::i18n::sourceText(QStringLiteral("等待在主窗口确认 MCP 客户端授权 | PID=%1"))
            .arg(m_mcpLocalBridge->uacClientPid()));
        info << mcpEvent << "[MCP] 启动参数请求授权普通权限客户端，等待用户确认。 pid="
            << QString::number(m_mcpLocalBridge->uacClientPid()).toStdString() << eol;
        // 构造期调用时主窗口尚未显示；排到事件循环后再弹框，确认框停在可见的主窗口上。
        QTimer::singleShot(0, this, [this, mcpEvent]() { requestMcpUacClientConsent(mcpEvent); });
        return;
    }
    startMcpBridgeListening(mcpEvent);
}

// 授权确认框：显示客户端进程名、完整路径和 PID；默认按钮与 Esc 都是拒绝，超时自动拒绝。
// 普通权限进程受 UIPI 限制，无法向管理员窗口发送点击或按键，只能由用户本人确认。
void MainWindow::requestMcpUacClientConsent(const kLogEvent& mcpEvent)
{
    const QPointer<ks::ui::McpLocalBridge> bridge(m_mcpLocalBridge); // 决定时核对仍是同一个等待中的桥。
    if (!bridge || bridge->uacClientGrant() != ks::ui::McpUacClientGrant::Pending || m_mcpUacConsentBox)
    {
        return;
    }
    const QString clientPid = QString::number(bridge->uacClientPid()); // 只显示与记录的客户端 PID。
    QString imagePath; // 客户端完整映像路径；由系统查询，不采信启动参数。
    if (!bridge->queryUacClientImage(&imagePath))
    {
        // 客户端已退出、PID 被复用或身份不符：确认了也连不上，直接作废，照常启动同权限服务。
        bridge->decideUacClient(false);
        appendMcpOperationLog(ks::i18n::sourceText(QStringLiteral("MCP 客户端授权已作废 | PID=%1 | 原因=%2"))
            .arg(clientPid, QStringLiteral("client_unavailable")));
        warn << mcpEvent << "[MCP] 授权请求指定的客户端不可用，授权已作废。 pid="
            << clientPid.toStdString() << eol;
        startMcpBridgeListening(mcpEvent);
        return;
    }

    // 窗口可读文本全部按纯文本显示；路径来自对方进程，不能被解释成富文本。
    auto* box = new QMessageBox(this);
    box->setAttribute(Qt::WA_DeleteOnClose);
    box->setWindowModality(Qt::ApplicationModal);
    box->setIcon(QMessageBox::Warning);
    box->setTextFormat(Qt::PlainText);
    box->setWindowTitle(ks::i18n::sourceText(QStringLiteral("授权 MCP 客户端")));
    box->setText(ks::i18n::sourceText(QStringLiteral("允许 %1（PID %2）通过 MCP 控制 KSword？"))
        .arg(visibleProcessText(QFileInfo(imagePath).fileName()), clientPid)
        + QStringLiteral("\n\n")
        + ks::i18n::sourceText(QStringLiteral("程序路径：%1"))
            .arg(visibleProcessText(QDir::toNativeSeparators(imagePath))));
    const int timeoutSeconds = ks::mcp::UacClientConsentTimeoutMs / 1000; // 确认框显示的倒计时秒数。
    box->setInformativeText(ks::i18n::sourceText(QStringLiteral(
        "授权后，该进程可以读取和操作 KSword 界面，包括以管理员权限运行命令。授权在该进程退出或 KSword 关闭后失效。"))
        + QStringLiteral("\n\n")
        + ks::i18n::sourceText(QStringLiteral(
            "如果你没有刚刚让 MCP 客户端启动 KSword，请选择“拒绝授权”。%1 秒内未选择将自动拒绝。")).arg(timeoutSeconds));
    // allowButton：唯一能确认授权的按钮；denyButton：默认按钮与 Esc，误按回车或空格不会授权。
    QPushButton* const allowButton = box->addButton(
        ks::i18n::sourceText(QStringLiteral("授权此客户端")), QMessageBox::AcceptRole);
    QPushButton* const denyButton = box->addButton(
        ks::i18n::sourceText(QStringLiteral("拒绝授权")), QMessageBox::RejectRole);
    allowButton->setToolTip(ks::i18n::sourceText(QStringLiteral("允许该进程通过 MCP 操作 KSword，直到它退出")));
    denyButton->setToolTip(ks::i18n::sourceText(QStringLiteral("作废这次授权请求，该进程无法连接")));
    box->setDefaultButton(denyButton);
    box->setEscapeButton(denyButton);
    // 弹出瞬间的误点不能落在授权上：授权按钮先禁用一小段时间，悬停提示照常说明用途。
    allowButton->setEnabled(false);
    QTimer::singleShot(kMcpConsentAllowDelayMs, allowButton, [allowButton]() { allowButton->setEnabled(true); });
    m_mcpUacConsentBox = box;

    // 超时由确认框自身持有的计时器触发；关闭确认框时计时器随之销毁。
    const auto timedOut = std::make_shared<bool>(false); // 区分超时与用户主动拒绝，只用于日志原因。
    QTimer::singleShot(ks::mcp::UacClientConsentTimeoutMs, box, [box, timedOut]()
    {
        *timedOut = true;
        box->reject();
    });
    connect(box, &QMessageBox::finished, this, [this, box, allowButton, bridge, timedOut, clientPid, mcpEvent]()
    {
        const bool approved = !*timedOut && box->clickedButton() == allowButton; // 只有点了授权按钮才算确认。
        m_mcpUacConsentBox.clear(); // 确认框随后延迟销毁；此刻起允许重新启用服务。
        if (!bridge)
        {
            return; // 服务已被停止或主窗口正在拆除，不再启动。
        }
        bridge->decideUacClient(approved);
        if (approved)
        {
            info << mcpEvent << "[MCP] 用户已在主窗口确认客户端授权。 pid=" << clientPid.toStdString() << eol;
        }
        else
        {
            const QString reason = *timedOut ? QStringLiteral("timeout") : QStringLiteral("user_declined");
            appendMcpOperationLog(ks::i18n::sourceText(QStringLiteral("MCP 客户端授权已作废 | PID=%1 | 原因=%2"))
                .arg(clientPid, reason));
            warn << mcpEvent << "[MCP] 客户端授权已作废。 pid=" << clientPid.toStdString()
                << ", reason=" << reason.toStdString() << eol;
        }
        // 只有仍是同一个等待中的桥才继续；作废后照常启动，只接受同权限客户端，被作废的客户端收到明确错误码。
        if (bridge == m_mcpLocalBridge && !bridge->isListening())
        {
            startMcpBridgeListening(mcpEvent);
        }
    });
    // open() 会改成仅阻塞主窗口；用 show() 保持整个程序模态，设置等其它窗口也不能在确认前操作。
    box->show();
    box->raise();
    box->activateWindow();
    denyButton->setFocus(Qt::OtherFocusReason); // 显示后再定焦点，空格键也只会触发拒绝。
}

// 让当前桥开始监听；成功或失败都同步设置页，失败时释放桥以便重试时创建新控制器。
void MainWindow::startMcpBridgeListening(const kLogEvent& mcpEvent)
{
    if (!m_mcpLocalBridge)
    {
        return;
    }
    const bool started = m_mcpLocalBridge->start(); // 设置页按真实 listen 结果显示状态。
    m_mcpServiceError = started ? QString() : m_mcpLocalBridge->lastError();
    const QString endpoint = m_mcpLocalBridge->endpoint(); // 监听成功后用于诊断和设置页。
    const QString diagnostic = started
        ? ks::i18n::sourceText(QStringLiteral("本地 MCP 桥已启用：%1")).arg(endpoint)
        : ks::i18n::sourceText(QStringLiteral("本地 MCP 桥启动失败：%1")).arg(m_mcpServiceError);
    appendMcpOperationLog(diagnostic);
    if (started)
    {
        info << mcpEvent << diagnostic.toUtf8().toStdString() << eol;
    }
    else
    {
        // 失败也释放旧服务；重试时创建新控制器，避免重用已关闭对象。
        m_mcpLocalBridge->close();
        m_mcpLocalBridge->deleteLater();
        m_mcpLocalBridge = nullptr;
        warn << mcpEvent << diagnostic.toUtf8().toStdString() << eol;
    }
    emit mcpServiceStateChanged(started, endpoint, m_mcpServiceError);
}

// 时间戳与有限单行记录组成规范日志源；只裁剪历史，不从设置页拉取另一份正文。
void MainWindow::appendMcpOperationLog(const QString& text)
{
    QString message = text.left(1024); // 限制诊断长度，防止 OS 错误文本撑大缓冲。
    message.replace(QLatin1Char('\r'), QStringLiteral("\\r"));
    message.replace(QLatin1Char('\n'), QStringLiteral("\\n"));
    const QString line = QDateTime::currentDateTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"))
        + QStringLiteral(" | ") + message; // 保留每次调用的精确本地时间。
    m_mcpOperationLog.append(line);
    while (m_mcpOperationLog.size() > ks::mcp::MaxActivityLogLines)
    {
        m_mcpOperationLog.removeFirst();
    }
    emit mcpOperationLogAppended(line);
}

// 清空只作用于本次 MCP 内存日志，服务监听和已排队业务调用保持原语义。
void MainWindow::clearMcpOperationLog()
{
    m_mcpOperationLog.clear();
    emit mcpOperationLogCleared();
}
