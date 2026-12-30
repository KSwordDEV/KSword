#pragma once

#include "./McpUiController.h"
#include <QPointer>
#include <QString>
#include <QSet>
#include <memory>

class QLocalServer;
class QLocalSocket;
class QWidget;

namespace ks::ui
{
    // 启动参数 --mcp-uac-client 的授权状态；同一主程序进程内只由用户决定一次。
    enum class McpUacClientGrant
    {
        None,     // 没有授权参数，只接受同完整性客户端。
        Invalid,  // 参数不完整、重复，或当前实例不是管理员权限；start 明确失败。
        Pending,  // 等待用户在主窗口确认；确认前 start 不创建管道。
        Approved, // 用户已确认；仅指定的活进程可从普通权限连接管理员实例。
        Declined  // 用户拒绝、超时或客户端已不可用；本进程内作废，不能再次生效。
    };

    // 单次连接的准入结果。
    enum class McpPeerAccess
    {
        Denied,             // 身份不符，直接断开且不回复。
        Allowed,            // 正常读取请求并派发。
        UnapprovedUacClient // 是被作废授权的那个客户端：只回复固定错误码，不派发任何方法。
    };

    // 纯判定函数：输入系统查询得到的身份事实与授权状态，输出准入结果；不访问系统，供离线回归调用。
    // sameUser：令牌用户 SID 相同；peerIntegrity/ownIntegrity：完整性 RID；
    // isUacClient：PID 与创建时间都与启动参数指定的客户端一致。
    McpPeerAccess decideMcpPeerAccess(bool sameUser, quint32 peerIntegrity, quint32 ownIntegrity,
        bool isUacClient, McpUacClientGrant grant);

    // 主程序内建本地服务；调用方显式 start，close 在宿主拆除业务对象前执行。
    class McpLocalBridge final : public QObject
    {
    public:
        // 输入：宿主窗口与原有页面目录/导航回调；输出：尚未监听的桥实例。
        McpLocalBridge(QWidget* host, McpUiController::PageList list,
            McpUiController::PageOpen open);
        ~McpLocalBridge() override;

        // 监听同用户的当前 PID 管道；失败保留 lastError，不修改网络或全局配置。
        // 授权待确认时返回 false 且不创建管道，调用方须先 decideUacClient。
        bool start();
        McpUacClientGrant uacClientGrant() const; // 返回启动授权的当前状态。
        quint32 uacClientPid() const; // 返回启动参数指定的客户端 PID；没有授权参数时为 0。
        // 查询待确认客户端的完整映像路径，供确认框显示。
        // 客户端已退出、PID 被复用，或用户/会话/完整性与可授权条件不符时返回 false。
        bool queryUacClientImage(QString* imagePath) const;
        // 记录用户的决定；仅 Pending 时生效。决定在本进程内保留，重启服务沿用，不会再次询问或复活。
        void decideUacClient(bool approved);
        bool isListening() const; // 返回实际监听状态，供设置页显示与幂等启停判断。
        void close(); // 停止连接并使排队的 GUI 动作失效，支持重复调用。
        QString endpoint() const; // 返回当前实例的本地管道名。
        QString lastError() const; // 返回启动失败的诊断文本，仅供日志/诊断使用。
        // 只允许主程序内建代码登记特殊控件读取；不通过 IPC 接受类名或回调。
        void registerReadAdapter(const QByteArray& className, McpUiController::ReadAdapter adapter);
        void setActivitySink(McpUiController::ActivitySink sink); // 连接与请求日志共用主窗口的有界存储。

    private:
        void acceptConnection(QLocalSocket* socket); // 校验身份并绑定有界单请求会话。
        void reportActivity(const QString& pattern, const QStringList& arguments = {}); // 只转发固定模板和元数据。
        void reportRequest(quint32 peerPid, const QString& method, const QString& requestId,
            const QJsonObject& response); // 不输出参数、业务结果或未知方法原文。
        QPointer<QWidget> m_host; // 所有 UI 对象的宿主与生命周期边界。
        std::unique_ptr<McpUiController> m_controller; // GUI 线程中的固定控件方法适配器。
        QLocalServer* m_server = nullptr; // QObject 子对象，只有显式 start 后监听。
        QString m_endpoint; // PID 隔离的本地服务名称。
        QString m_lastError; // 启动错误的值快照，不保存令牌或用户输入。
        McpUiController::ActivitySink m_activitySink; // 主窗口拥有实际日志缓冲。
        QSet<quint32> m_loggedPeers; // 每个客户端 PID 首次接入记录一次，避免短连接轮询刷屏。
        quint32 m_uacClientPid = 0; // 启动参数请求授权的普通权限客户端；不持久化或接受 IPC 改写。
        quint64 m_uacClientCreated = 0; // 创建时间与系统管道 PID 一起校验，拒绝 PID 复用。
        McpUacClientGrant m_uacGrant = McpUacClientGrant::None; // 只有 Approved 能放宽准入；非法参数明确失败。
        bool m_closed = false; // 宿主拆除后拒绝新请求与重启。
        int m_connections = 0; // 当前被本服务接纳的本地连接计数。
    };
}
