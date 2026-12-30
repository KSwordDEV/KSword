#include "../Framework.h"
#include "./McpLocalBridge.h"
#include "../../../shared/usermode/KswordMcpProtocol.h"

#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonParseError>
#include <QLocalServer>
#include <QLocalSocket>
#include <QTimer>
#include <QUuid>
#include <QWidget>
#include <Windows.h>
#include <atomic>
#include <string>
#include <vector>

namespace ks::ui
{
    namespace
    {
        // 读取 TOKEN_USER 到调用方拥有的缓冲；所有分支都释放令牌句柄。
        bool readUser(HANDLE process, std::vector<unsigned char>& buffer)
        {
            HANDLE token = nullptr; // 本次查询持有的进程令牌句柄。
            if (!::OpenProcessToken(process, TOKEN_QUERY, &token))
            {
                return false;
            }
            DWORD bytes = 0; // TOKEN_USER 与 SID 所需的精确字节数。
            ::GetTokenInformation(token, TokenUser, nullptr, 0, &bytes);
            if (bytes == 0 || bytes > 64 * 1024)
            {
                ::CloseHandle(token);
                return false;
            }
            // 缓冲仅在函数成功后解释，避免失败的查询留下部分身份数据。
            buffer.resize(bytes);
            const BOOL queried = ::GetTokenInformation(token, TokenUser,
                buffer.data(), bytes, &bytes);
            ::CloseHandle(token);
            return queried && ::IsValidSid(reinterpret_cast<TOKEN_USER*>(buffer.data())->User.Sid);
        }

        // 读取进程完整性级别；本地桥不把普通客户端自动提升到管理员 GUI 的权限。
        bool readIntegrity(HANDLE process, DWORD* level)
        {
            HANDLE token = nullptr; // 只借 TOKEN_QUERY 查询完整性标签。
            if (!::OpenProcessToken(process, TOKEN_QUERY, &token))
            {
                return false;
            }
            DWORD bytes = 0; // 标签及 SID 的精确容量。
            ::GetTokenInformation(token, TokenIntegrityLevel, nullptr, 0, &bytes);
            if (bytes == 0 || bytes > 64 * 1024)
            {
                ::CloseHandle(token);
                return false;
            }
            std::vector<unsigned char> buffer(bytes); // 函数拥有查询结果，解析不跨越缓冲生命周期。
            const BOOL queried = ::GetTokenInformation(token, TokenIntegrityLevel,
                buffer.data(), bytes, &bytes);
            ::CloseHandle(token);
            if (!queried)
            {
                return false;
            }
            const PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer.data())->Label.Sid;
            if (!::IsValidSid(sid) || *::GetSidSubAuthorityCount(sid) == 0)
            {
                return false;
            }
            *level = *::GetSidSubAuthority(sid, *::GetSidSubAuthorityCount(sid) - 1);
            return true;
        }

        // 绑定活进程的创建时间；相同 PID 的后继进程不能继承 UAC 授权。
        bool matchesLiveCreation(HANDLE process, quint64 expected)
        {
            FILETIME created{}, exited{}, kernel{}, user{}; // Win32 的原始 100ns 身份，不经 JSON 数值转换。
            return expected != 0 && ::GetProcessTimes(process, &created, &exited, &kernel, &user)
                && ::WaitForSingleObject(process, 0) == WAIT_TIMEOUT // 不把进程实际退出码259误当成仍存活。
                && ((static_cast<quint64>(created.dwHighDateTime) << 32) | created.dwLowDateTime) == expected;
        }

        // 本进程对启动授权的唯一决定：0 未决定，1 已确认，2 已作废。
        // 设置页停止再启动会重建桥；沿用同一决定，避免重复询问，也避免作废的授权复活。
        std::atomic<int> g_uacClientDecision{0};

        // 把进程级决定换算成桥的授权状态；只用于参数合法且当前为管理员实例的情况。
        McpUacClientGrant grantFromDecision()
        {
            const int decision = g_uacClientDecision.load(); // 读一次，避免两次读取之间被改写。
            if (decision == 1)
            {
                return McpUacClientGrant::Approved;
            }
            return decision == 2 ? McpUacClientGrant::Declined : McpUacClientGrant::Pending;
        }

        // 默认同完整性；Medium 客户端连接 High GUI 必须是用户已确认的那个活进程，用户/会话仍需匹配。
        // 输出 verifiedPid 为系统报告的客户端 PID；返回值见 McpPeerAccess。
        McpPeerAccess checkPeer(QLocalSocket* socket, quint32* verifiedPid, quint32 uacPid,
            quint64 uacCreated, McpUacClientGrant grant)
        {
            const HANDLE pipe = reinterpret_cast<HANDLE>(socket->socketDescriptor()); // Qt 原生管道句柄。
            ULONG peerPid = 0; // 由操作系统提供，不相信 JSON 中的 PID。
            wchar_t peerComputer[MAX_COMPUTERNAME_LENGTH + 3] = {}; // 客户端计算机名。
            wchar_t ownComputer[MAX_COMPUTERNAME_LENGTH + 1] = {}; // 本机 NetBIOS 名称。
            DWORD ownLength = static_cast<DWORD>(std::size(ownComputer)); // 查询缓冲容量。
            if (!::GetNamedPipeClientProcessId(pipe, &peerPid))
            {
                return McpPeerAccess::Denied;
            }
            *verifiedPid = static_cast<quint32>(peerPid); // PID 只从系统句柄读取，不采信 JSON。
            const BOOL hasPeerName = ::GetNamedPipeClientComputerNameW(pipe, peerComputer,
                static_cast<ULONG>(std::size(peerComputer))); // Win32 本机连接可返回 ERROR_PIPE_LOCAL。
            const DWORD peerNameError = hasPeerName ? ERROR_SUCCESS : ::GetLastError();
            if (!hasPeerName && peerNameError != ERROR_PIPE_LOCAL)
            {
                return McpPeerAccess::Denied;
            }
            // 部分 Windows 返回的计算机名含前导反斜杠，规范化后仍要求本机。
            const wchar_t* peerName = peerComputer;
            while (*peerName == L'\\')
            {
                ++peerName;
            }
            if (hasPeerName && (!::GetComputerNameW(ownComputer, &ownLength)
                || _wcsicmp(peerName, ownComputer) != 0))
            {
                return McpPeerAccess::Denied;
            }
            DWORD peerSession = 0; // 客户进程所属 Windows 会话。
            DWORD ownSession = 0; // GUI 主程序所属 Windows 会话。
            if (!::ProcessIdToSessionId(peerPid, &peerSession)
                || !::ProcessIdToSessionId(::GetCurrentProcessId(), &ownSession)
                || peerSession != ownSession)
            {
                return McpPeerAccess::Denied;
            }
            // UserAccessOption 的 ACL 是第一层；真实令牌 SID 是第二层身份复核。
            HANDLE peer = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, peerPid);
            if (!peer)
            {
                return McpPeerAccess::Denied;
            }
            std::vector<unsigned char> peerUser; // 客户 TokenUser 值快照。
            std::vector<unsigned char> ownUser; // 服务 TokenUser 值快照。
            DWORD peerIntegrity = 0; // 客户端的权限完整性标签。
            DWORD ownIntegrity = 0; // 主程序的权限完整性标签。
            const bool queried = readUser(peer, peerUser) && readUser(::GetCurrentProcess(), ownUser)
                && readIntegrity(peer, &peerIntegrity)
                && readIntegrity(::GetCurrentProcess(), &ownIntegrity);
            // 只在句柄仍打开时比对创建时间；PID 被复用的后继进程不算原客户端。
            const bool isUacClient = queried && uacPid != 0 && peerPid == uacPid
                && matchesLiveCreation(peer, uacCreated);
            ::CloseHandle(peer);
            // queried 为 false 时两个缓冲可能为空，必须先短路再解释 SID；不同用户一律拒绝。
            const bool sameUser = queried && ::EqualSid(
                reinterpret_cast<TOKEN_USER*>(peerUser.data())->User.Sid,
                reinterpret_cast<TOKEN_USER*>(ownUser.data())->User.Sid);
            return decideMcpPeerAccess(sameUser, peerIntegrity, ownIntegrity, isUacClient, grant);
        }

        // 生成纯机器码错误响应；不把调用方输入或秘密写入日志。
        QJsonObject error(const QString& code)
        {
            return QJsonObject{{QStringLiteral("status"), QStringLiteral("error")},
                {QStringLiteral("data"), QJsonObject{}},
                {QStringLiteral("error"), QJsonObject{{QStringLiteral("code"), code}}}};
        }
    }

    // 准入规则：同用户是前提；同完整性照常放行；Medium -> High 只认用户确认过的那个客户端。
    McpPeerAccess decideMcpPeerAccess(bool sameUser, quint32 peerIntegrity, quint32 ownIntegrity,
        bool isUacClient, McpUacClientGrant grant)
    {
        if (!sameUser)
        {
            return McpPeerAccess::Denied;
        }
        if (peerIntegrity == ownIntegrity)
        {
            return McpPeerAccess::Allowed;
        }
        // 只有普通权限连管理员实例这一种跨级组合存在授权例外，其它组合（含 Low）一律拒绝。
        const bool crossesToHigh = ownIntegrity == SECURITY_MANDATORY_HIGH_RID
            && peerIntegrity == SECURITY_MANDATORY_MEDIUM_RID;
        if (!crossesToHigh || !isUacClient)
        {
            return McpPeerAccess::Denied;
        }
        if (grant == McpUacClientGrant::Approved)
        {
            return McpPeerAccess::Allowed;
        }
        // 作废的授权只换来一个明确错误码；Pending 时不监听，None/Invalid 没有授权对象。
        return grant == McpUacClientGrant::Declined
            ? McpPeerAccess::UnapprovedUacClient : McpPeerAccess::Denied;
    }

    McpLocalBridge::McpLocalBridge(QWidget* host, McpUiController::PageList list,
        McpUiController::PageOpen open)
        : QObject(host), m_host(host),
          m_controller(std::make_unique<McpUiController>(host, std::move(list), std::move(open)))
    {
        // 控制器由 unique_ptr 先销毁，QObject 父子链同时约束所有排队调用。
        m_controller->setParent(this);
        m_endpoint = QString::fromLatin1(ks::mcp::EndpointPrefix)
            + QString::number(QCoreApplication::applicationPid());
        m_server = new QLocalServer(this);
        // Qt 的 UserAccessOption 已支持同用户 Medium -> High 管道；应用层仍执行进程身份授权。
        m_server->setSocketOptions(QLocalServer::UserAccessOption);
        const QStringList arguments = QCoreApplication::arguments(); // 只读本次启动参数，不保存授权。
        const QString grantFlag = QStringLiteral("--mcp-uac-client");
        const int grantIndex = arguments.indexOf(grantFlag);
        if (grantIndex >= 0)
        {
            DWORD integrity = 0; // 只有管理员 GUI 存在 Medium 客户端例外。
            const QStringList identity = arguments.value(grantIndex + 1).split(QLatin1Char(':'));
            bool pidOk = false, createdOk = false; // 溢出、不完整和重复授权均拒绝。
            m_uacClientPid = identity.value(0).toUInt(&pidOk);
            m_uacClientCreated = identity.value(1).toULongLong(&createdOk);
            const bool invalid = arguments.count(grantFlag) != 1 || !arguments.contains(QStringLiteral("--mcp"))
                || identity.size() != 2 || !pidOk || !createdOk || m_uacClientPid == 0 || m_uacClientCreated == 0
                || !readIntegrity(::GetCurrentProcess(), &integrity) || integrity != SECURITY_MANDATORY_HIGH_RID;
            // 任何普通权限进程都能带这组参数启动 KSword，UAC 窗口也不显示客户端；
            // 参数只算“请求”，必须由用户在本窗口确认后才生效。
            m_uacGrant = invalid ? McpUacClientGrant::Invalid : grantFromDecision();
        }
        m_server->setMaxPendingConnections(ks::mcp::MaxConnections);
        connect(m_server, &QLocalServer::newConnection, this, [this]()
        {
            // 首帧可能已到达并同步触发页面回调；每轮先检查桥，避免宿主销毁后继续取连接。
            const QPointer<McpLocalBridge> self(this);
            while (self && !m_closed && m_server->hasPendingConnections())
            {
                acceptConnection(m_server->nextPendingConnection());
            }
        });
    }

    McpLocalBridge::~McpLocalBridge()
    {
        close();
    }

    bool McpLocalBridge::start()
    {
        if (m_uacGrant == McpUacClientGrant::Invalid)
        {
            m_lastError = QStringLiteral("invalid_uac_client_identity"); // 不回显原始参数。
            return false;
        }
        if (m_uacGrant == McpUacClientGrant::Pending)
        {
            // 用户确认前不创建管道；发起方的启动器会继续等待管道出现。
            m_lastError = QStringLiteral("uac_client_confirmation_pending");
            return false;
        }
        if (m_closed || !m_host)
        {
            m_lastError = QStringLiteral("closed");
            return false;
        }
        if (m_server->isListening())
        {
            return true;
        }
        // 不删除碰撞名称，不修改防火墙，也不将本地管道转成 TCP 服务。
        if (!m_server->listen(m_endpoint))
        {
            m_lastError = m_server->errorString();
            return false;
        }
        m_host->setProperty("ksword_mcp_endpoint", m_endpoint);
        m_lastError.clear(); // 重试成功后不保留旧错误。
        if (m_uacGrant == McpUacClientGrant::Approved)
        {
            reportActivity(QStringLiteral("已确认 MCP 客户端授权 | PID=%1 | 仅该进程存活期间有效"),
                {QString::number(m_uacClientPid)});
        }
        return true;
    }

    McpUacClientGrant McpLocalBridge::uacClientGrant() const
    {
        return m_uacGrant;
    }

    quint32 McpLocalBridge::uacClientPid() const
    {
        return m_uacClientPid;
    }

    // 只为“确认后真能连上”的客户端弹框：活进程、创建时间一致、同用户同会话、普通完整性。
    bool McpLocalBridge::queryUacClientImage(QString* imagePath) const
    {
        if (!imagePath || m_uacGrant != McpUacClientGrant::Pending)
        {
            return false;
        }
        DWORD peerSession = 0; // 客户进程所属 Windows 会话。
        DWORD ownSession = 0; // 主程序所属 Windows 会话。
        if (!::ProcessIdToSessionId(m_uacClientPid, &peerSession)
            || !::ProcessIdToSessionId(::GetCurrentProcessId(), &ownSession)
            || peerSession != ownSession)
        {
            return false;
        }
        const HANDLE peer = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE,
            m_uacClientPid); // 只读查询句柄，函数返回前关闭。
        if (!peer)
        {
            return false;
        }
        std::vector<unsigned char> peerUser; // 客户 TokenUser 值快照。
        std::vector<unsigned char> ownUser; // 主程序 TokenUser 值快照。
        DWORD peerIntegrity = 0; // 客户端完整性 RID，必须正好是普通权限。
        std::wstring path(32768, L'\0'); // 长路径上限，避免截断后显示错误程序。
        DWORD pathLength = static_cast<DWORD>(path.size()); // 输入容量，输出实际字符数。
        const bool eligible = matchesLiveCreation(peer, m_uacClientCreated)
            && readUser(peer, peerUser) && readUser(::GetCurrentProcess(), ownUser)
            && ::EqualSid(reinterpret_cast<TOKEN_USER*>(peerUser.data())->User.Sid,
                reinterpret_cast<TOKEN_USER*>(ownUser.data())->User.Sid)
            && readIntegrity(peer, &peerIntegrity) && peerIntegrity == SECURITY_MANDATORY_MEDIUM_RID
            && ::QueryFullProcessImageNameW(peer, 0, path.data(), &pathLength) && pathLength > 0;
        ::CloseHandle(peer);
        if (!eligible)
        {
            return false;
        }
        path.resize(pathLength);
        *imagePath = QString::fromStdWString(path);
        return true;
    }

    // 首次决定写入进程级状态；并发或重复调用时以第一次为准。
    void McpLocalBridge::decideUacClient(bool approved)
    {
        if (m_uacGrant != McpUacClientGrant::Pending)
        {
            return;
        }
        int undecided = 0; // compare_exchange 的期望值：仅从“未决定”迁移。
        // 已被决定过时交换失败属正常，最终状态统一从进程级决定读取。
        static_cast<void>(g_uacClientDecision.compare_exchange_strong(undecided, approved ? 1 : 2));
        m_uacGrant = grantFromDecision();
    }

    // 不根据启动参数或配置推断运行状态，只查询当前管道监听器。
    bool McpLocalBridge::isListening() const
    {
        return !m_closed && m_server->isListening();
    }

    void McpLocalBridge::close()
    {
        if (m_closed)
        {
            return;
        }
        m_closed = true;
        m_controller->close();
        m_server->close();
        // 此步在 MainWindow 拆除驱动/页面前执行，避免生命周期末尾接受动作。
        const auto sockets = findChildren<QLocalSocket*>();
        for (QLocalSocket* socket : sockets)
        {
            socket->abort();
            socket->deleteLater();
        }
        if (m_host)
        {
            m_host->setProperty("ksword_mcp_endpoint", QVariant{});
        }
    }

    QString McpLocalBridge::endpoint() const
    {
        return m_endpoint;
    }

    QString McpLocalBridge::lastError() const
    {
        return m_lastError;
    }

    // 主窗口在 start 前登记；操作回执与传输事件共用同一个本地接收方。
    void McpLocalBridge::setActivitySink(McpUiController::ActivitySink sink)
    {
        m_activitySink = std::move(sink);
        m_controller->setActivitySink(m_activitySink);
    }

    void McpLocalBridge::reportActivity(const QString& pattern, const QStringList& arguments)
    {
        const auto sink = m_activitySink; // 回调副本保护服务关闭和接收方销毁的嵌套栈。
        if (sink)
        {
            sink(pattern, arguments);
        }
    }

    // 日志方法名限定协议白名单，请求标识只保留 UUID，响应仅取状态/错误/操作身份。
    void McpLocalBridge::reportRequest(quint32 peerPid, const QString& method,
        const QString& requestId, const QJsonObject& response)
    {
        if (!m_activitySink)
        {
            return;
        }
        const QString status = response.value(QStringLiteral("status")).toString(); // 服务生成的状态。
        if (method == QStringLiteral("operation_status") && status == QStringLiteral("ok"))
        {
            return; // 正常轮询由真实派发状态日志代替，避免每次查询重复生成记录。
        }
        const QStringList methods{QStringLiteral("hello"), QStringLiteral("pages"),
            QStringLiteral("open_page"), QStringLiteral("snapshot"), QStringLiteral("action"),
            QStringLiteral("set_field"), QStringLiteral("read_table"), QStringLiteral("select_row"),
            QStringLiteral("read_text"), QStringLiteral("read_custom"), QStringLiteral("operation_status")};
        const QString safeMethod = methods.contains(method) ? method : QStringLiteral("unknown_method");
        const QUuid uuid(requestId); // 非 UUID 请求身份不写原文，防止把输入当作日志内容。
        const QString safeId = uuid.isNull() ? QStringLiteral("non_uuid") : uuid.toString(QUuid::WithoutBraces);
        const QString errorCode = response.value(QStringLiteral("error")).toObject()
            .value(QStringLiteral("code")).toString(); // 仅固定机器码，不读取结果正文。
        const QString operation = response.value(QStringLiteral("data")).toObject()
            .value(QStringLiteral("operation_id")).toString(); // 控制器生成的原生回执身份。
        reportActivity(QStringLiteral("请求 %1 | 客户端 PID=%2 | 方法=%3 | 状态=%4 | 回执=%5 | 错误=%6"),
            {safeId, QString::number(peerPid), safeMethod, status, operation, errorCode});
    }

    void McpLocalBridge::registerReadAdapter(const QByteArray& className, McpUiController::ReadAdapter adapter)
    {
        if (!m_closed)
        {
            m_controller->registerReadAdapter(className, std::move(adapter));
        }
    }

    void McpLocalBridge::acceptConnection(QLocalSocket* socket)
    {
        if (!socket)
        {
            return;
        }
        socket->setParent(this);
        quint32 peerPid = 0; // 当前管道的系统 PID；身份校验失败时也不记录令牌或 SID。
        McpPeerAccess access = McpPeerAccess::Denied; // 本连接的准入结果，完整请求到达后必须保持不变。
        if (!m_closed && m_connections < ks::mcp::MaxConnections)
        {
            access = checkPeer(socket, &peerPid, m_uacClientPid, m_uacClientCreated, m_uacGrant);
        }
        if (access == McpPeerAccess::Denied)
        {
            socket->abort();
            socket->deleteLater();
            if (!m_closed)
            {
                reportActivity(QStringLiteral("拒绝 MCP 连接 | 客户端 PID=%1 | 原因=身份或连接上限校验失败"),
                    {QString::number(peerPid)});
            }
            return;
        }
        ++m_connections;
        connect(socket, &QObject::destroyed, this, [this]() { --m_connections; });
        connect(socket, &QLocalSocket::disconnected, socket, &QObject::deleteLater);
        socket->setReadBufferSize(ks::mcp::MaxRequestBytes + 1);
        // 连接具有固定总预算；慢速逐字节发送不能无限延长存活时间。
        QTimer::singleShot(ks::mcp::ConnectionTimeoutMs, socket, [socket]()
        {
            socket->abort();
            socket->deleteLater();
        });
        const auto buffer = std::make_shared<QByteArray>(); // 当前连接唯一请求的 UTF-8 帧。
        const auto handled = std::make_shared<bool>(false); // 一个连接只分派一次，避免重复副作用。
        const auto receive = [this, socket, buffer, handled, peerPid, access]()
        {
            if (*handled || m_closed)
            {
                return;
            }
            buffer->append(socket->read(ks::mcp::MaxRequestBytes + 1 - buffer->size()));
            if (buffer->size() > ks::mcp::MaxRequestBytes)
            {
                *handled = true;
                socket->abort();
                reportActivity(QStringLiteral("拒绝 MCP 请求 | 客户端 PID=%1 | 原因=请求超出长度上限"),
                    {QString::number(peerPid)});
                return;
            }
            const qsizetype newline = buffer->indexOf('\n'); // 帧结束位置；JSON 内换行必须转义。
            if (newline < 0)
            {
                return;
            }
            *handled = true;
            quint32 currentPid = 0; // 完整请求到达后再次验证，过期客户端不能借慢帧保留授权。
            const McpPeerAccess currentAccess = checkPeer(socket, &currentPid, m_uacClientPid,
                m_uacClientCreated, m_uacGrant); // 准入结果变化（如客户端退出）同样断开。
            if (currentAccess != access || currentPid != peerPid)
            {
                socket->abort();
                reportActivity(QStringLiteral("拒绝 MCP 连接 | 客户端 PID=%1 | 原因=身份或连接上限校验失败"),
                    {QString::number(peerPid)});
                return;
            }
            QJsonParseError parseError; // Qt JSON 解析状态，不通过文本猜测合法性。
            const QJsonDocument document = QJsonDocument::fromJson(buffer->left(newline), &parseError);
            const QJsonObject request = document.object(); // 只接受对象请求与对象参数。
            const QString id = request.value(QStringLiteral("id")).toString(); // sidecar 请求配对标识。
            const QString method = request.value(QStringLiteral("method")).toString(); // 固定方法名。
            QJsonObject response; // 控件层结果，传输层只附加配对与版本信息。
            if (parseError.error != QJsonParseError::NoError || !document.isObject()
                || id.isEmpty() || id.size() > 128 || method.isEmpty() || method.size() > 64
                || !request.value(QStringLiteral("params")).isObject()
                || !buffer->mid(newline + 1).trimmed().isEmpty())
            {
                response = error(QStringLiteral("invalid_request"));
            }
            else if (access == McpPeerAccess::UnapprovedUacClient)
            {
                // 授权已被用户拒绝或超时：任何方法（含 hello）都不派发，只给启动器一个可识别的错误码。
                response = error(QStringLiteral("uac_client_not_approved"));
            }
            else if (method == QStringLiteral("hello"))
            {
                const quint32 approvedPid = m_uacGrant == McpUacClientGrant::Approved
                    ? m_uacClientPid : 0; // 未确认的授权对象不对外报告。
                response = QJsonObject{{QStringLiteral("status"), QStringLiteral("ok")},
                    {QStringLiteral("data"), QJsonObject{
                        {QStringLiteral("pid"), QCoreApplication::applicationPid()},
                        {QStringLiteral("endpoint"), m_endpoint},
                        {QStringLiteral("uac_client_pid"), static_cast<qint64>(approvedPid)},
                        {QStringLiteral("invocation_receipts_only"), true}}}};
            }
            else
            {
                // 页面工厂可能在嵌套事件循环中销毁宿主，返回后先核验桥与连接。
                QPointer<McpLocalBridge> guardedBridge(this);
                QPointer<QLocalSocket> guardedSocket(socket);
                response = m_controller->request(method, request.value(QStringLiteral("params")).toObject());
                if (!guardedBridge || !guardedSocket || m_closed)
                {
                    return;
                }
            }
            // 不等待 GUI 动作完成；引擎的 accepted 回执与后续操作状态相互独立。
            response.insert(QStringLiteral("schemaVersion"), ks::mcp::SchemaVersion);
            response.insert(QStringLiteral("id"), id);
            QByteArray bytes = QJsonDocument(response).toJson(QJsonDocument::Compact) + '\n';
            if (bytes.size() > ks::mcp::MaxResponseBytes)
            {
                response = error(QStringLiteral("response_too_large"));
                response.insert(QStringLiteral("schemaVersion"), ks::mcp::SchemaVersion);
                response.insert(QStringLiteral("id"), id);
                bytes = QJsonDocument(response).toJson(QJsonDocument::Compact) + '\n';
            }
            // 每个已验证客户端首次接入记录一次；后续短连接只写方法与结果。
            const QPointer<McpLocalBridge> loggedBridge(this); // 日志接收方可触发宿主关闭。
            const QPointer<QLocalSocket> loggedSocket(socket); // 关闭桥时当前连接可能已被作废。
            if (access == McpPeerAccess::UnapprovedUacClient)
            {
                reportActivity(QStringLiteral("拒绝 MCP 请求 | 客户端 PID=%1 | 原因=客户端授权未获确认"),
                    {QString::number(peerPid)});
            }
            else
            {
                if (!m_loggedPeers.contains(peerPid) && m_loggedPeers.size() < 64)
                {
                    m_loggedPeers.insert(peerPid);
                    reportActivity(QStringLiteral("接受 MCP 客户端 | PID=%1"), {QString::number(peerPid)});
                }
                if (!loggedBridge || !loggedSocket || m_closed)
                {
                    return;
                }
                reportRequest(peerPid, method, id, response);
            }
            if (!loggedBridge || !loggedSocket || m_closed)
            {
                return;
            }
            if (socket->write(bytes) != bytes.size())
            {
                socket->abort();
                reportActivity(QStringLiteral("MCP 回执发送失败 | 客户端 PID=%1"), {QString::number(peerPid)});
                return;
            }
            socket->disconnectFromServer();
        };
        connect(socket, &QLocalSocket::readyRead, this, receive);
        // 接纳前已到达的字节也走同一个处理函数，避免依赖额外一次 readyRead。
        if (socket->bytesAvailable() > 0)
        {
            receive();
        }
    }
}
