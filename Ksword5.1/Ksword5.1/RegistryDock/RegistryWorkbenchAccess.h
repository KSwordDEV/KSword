#pragma once

#include <QByteArray>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QtGlobal>

// Capture this context before dispatching a worker. Access never silently
// changes its source or registry view after a permission or protocol failure.
struct RegistryAccessContext
{
    int viewBits = 0;
    bool useR0 = false;
};

struct RegistryValueState
{
    QString name;
    quint32 type = 0;
    QByteArray data;
    bool exists = false;
    bool complete = true;
    quint32 requiredBytes = 0;
};

struct RegistryKeyListing
{
    QVector<RegistryValueState> values;
    QStringList subKeys;
    bool complete = true;
    QString warning;
};

// RegistryAccessFailure：
// - 作用：读取失败的结构化原因，供界面把错误码翻译成“原因 + 怎么办”；
// - 原始诊断文本仍通过 error 参数返回，本结构只补充可判断的错误码；
// - 全部字段为 0 / false 表示没有可用错误码（例如路径校验失败）。
struct RegistryAccessFailure
{
    quint32 win32Error = 0;         // win32Error：Win32 错误码；0 表示没有。
    qint32 ntStatus = 0;            // ntStatus：R0 通道返回的 NTSTATUS；0 表示没有。
    bool viaDriver = false;         // viaDriver：失败发生在 R0（驱动）通道。
    bool driverUnavailable = false; // driverUnavailable：R0 通道打不开驱动设备。
};

class RegistryWorkbenchAccess final
{
public:
    static bool read(const QString& path, const QString& name,
        const RegistryAccessContext& context, RegistryValueState* state, QString* error);
    // enumerate：读取键下的值（及可选的子键）。
    // - failure：可选，失败时输出结构化错误码；成功时被清零；传 nullptr 表示不需要。
    static bool enumerate(const QString& path, const RegistryAccessContext& context,
        RegistryKeyListing* listing, QString* error, bool includeSubKeys = true,
        RegistryAccessFailure* failure = nullptr);
    static bool write(const QString& path, const RegistryValueState& state,
        const RegistryAccessContext& context, QString* error);
    static bool removeValue(const QString& path, const QString& name,
        const RegistryAccessContext& context, QString* error);
    static bool createKey(const QString& path, const RegistryAccessContext& context, QString* error);
    // 查询键存在性与同父键重命名都显式传递冻结视图/通道，不根据 UI 再决策。
    static bool keyExists(const QString& path, const RegistryAccessContext& context,
        bool* exists, QString* error);
    static bool renameKey(const QString& path, const QString& newName,
        const RegistryAccessContext& context, QString* newPath, QString* error);
    // HKCR is a merged Win32 view and intentionally has no R0 approximation.
    static QString kernelPath(const QString& path);
};
