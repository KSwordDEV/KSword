#pragma once

// ============================================================
// ArkRiskDriverSweep.h
// 作用：ARK 风险中心“驱动完整性”来源的逐驱动采集。
// - 枚举已加载内核模块（与驱动页内核模块列表同一来源 EnumDeviceDrivers），
//   按模块文件名去掉 .sys 得到驱动名，逐个调用 ArkDriverClient::queryDriverIntegrity；
//   R0 依次尝试 \Driver\、\FileSystem\、\FileSystem\Filters\ 三个命名空间。
// - 只请求驱动对象相关证据（DRIVER_OBJECT）：CPU / IDT 由“CPU 完整性”来源单独查一次，
//   这里不再顺带查，避免同一条 CPU / IDT 发现被计两遍。
// - 每行用共享判定表（shared/evidence/ArkRiskVerdictRules）定级，只保留可疑及以上的行；
//   提示级的行（例如派遣表槽位指向 ntoskrnl / Wdf01000 的 Owner 不匹配）留在驱动完整性页查看。
// - 逐驱动的失败（传输失败、驱动对象引用失败、响应截断）汇总成一个来源状态。
// 约定：只在后台线程调用；不访问 LanguageManager；驱动访问只经 ArkDriverClient。
// ============================================================

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../../../shared/evidence/ArkRiskScore.h"

#include <QString>
#include <QtGlobal>

#include <functional>
#include <vector>

namespace ks::monitor
{
    // ArkRiskDriverSweepRow：逐驱动采集保留下来的一行证据（判定已达可疑或高危）。
    struct ArkRiskDriverSweepRow final
    {
        QString moduleName;                                // moduleName：模块文件名（如 disk.sys），写进标题与导出。
        QString driverName;                                // driverName：传给 R0 的驱动名（模块名去掉 .sys）。
        ksword::ark::DriverIntegrityEvidenceEntry evidence; // evidence：R0 返回的原始证据行。
        // verdict：共享判定表给出的行判定（判定表下限与分数判定取更严重者）。
        Ksword::Evidence::ArkRiskVerdict verdict = Ksword::Evidence::ArkRiskVerdict::Unavailable;
    };

    // ArkRiskDriverSweepResult：一次逐驱动采集的结果与计数。
    struct ArkRiskDriverSweepResult final
    {
        bool enumerated = false;          // enumerated：已取得至少一个带名字的已加载模块。
        unsigned long enumerateError = 0; // enumerateError：枚举失败时的 Win32 错误码（0 表示没有错误码）。
        bool canceled = false;            // canceled：采集途中被取消（已查的结果不完整，调用方不应记录本来源）。
        bool unsupported = false;         // unsupported：驱动不支持完整性查询 IOCTL（首个查询即返回不支持）。
        bool deviceMissing = false;       // deviceMissing：驱动设备打不开（通常是驱动未加载）。
        int moduleCount = 0;              // moduleCount：去重后的待查模块数。
        int queriedCount = 0;             // queriedCount：已发起的查询数。
        int resolvedCount = 0;            // resolvedCount：R0 成功引用到驱动对象的模块数。
        int noDriverObjectCount = 0;      // noDriverObjectCount：没有同名驱动对象的模块数（导出库、内核本体等，属正常）。
        int referenceFailedCount = 0;     // referenceFailedCount：驱动对象存在与否未知、引用失败的模块数。
        int failedCount = 0;              // failedCount：传输或协议失败的查询数。
        int truncatedCount = 0;           // truncatedCount：R0 响应被截断的模块数。
        int noticeRowCount = 0;           // noticeRowCount：只到提示级、留在驱动完整性页的行数。
        // unverifiableRowCount / unverifiableDriverCount：驱动对象已引用、但某项检查没做成的证据行数与涉及的驱动数
        // （行上带不可用、查询失败、DynData 缺失、截断或布局未验证位，例如 KLDR 对齐因 DynData 缺失无法比对）。
        int unverifiableRowCount = 0;
        int unverifiableDriverCount = 0;
        qint64 elapsedMs = 0;             // elapsedMs：整轮采集耗时（毫秒），写进日志与来源状态原文。
        ksword::ark::IoResult firstFailureIo; // firstFailureIo：第一次传输失败的结果，来源整体失败时作为状态。
        std::vector<ArkRiskDriverSweepRow> rows; // rows：判定达到可疑或高危的证据行。

        // anyQuerySucceeded 作用：是否至少有一次查询传输成功（来源据此记为成功）。
        // 调用方式：采集结束后调用；返回 true 表示来源可视为查询成功。
        bool anyQuerySucceeded() const;

        // partial 作用：查询成功但覆盖不完整——有查询失败、驱动对象引用失败、响应截断、已引用驱动上有检查没做成的行，
        // 或一个驱动对象都没引用到（没有同名驱动对象的模块不算）。
        // 调用方式：采集结束后调用；返回 true 时来源状态标记为不完整。
        bool partial() const;
    };

    // RunArkRiskDriverIntegritySweep 作用：执行一次逐驱动完整性采集。
    // 调用方式：只在后台线程调用（会串行发起数百次 IOCTL）；风险中心与首页深度体检共用的采集流程调用它，
    //          统一内核修改审计（KernelPatchHookAuditScan）与深度隐藏进程检测（ProcessDetectionDriverIntegrity）也调用它。
    // 入参 client：驱动客户端；canceled：可为空，返回 true 时在两个驱动之间停止（结果标记 canceled）。
    // 返回：采集结果；rows 只含可疑及以上的行，计数含全部模块。
    ArkRiskDriverSweepResult RunArkRiskDriverIntegritySweep(
        const ksword::ark::DriverClient& client,
        const std::function<bool()>& canceled);

    // ArkRiskDriverSweepStatusIo 作用：把采集结果折成一个来源状态（供风险中心状态行与来源状态使用）。
    // 调用方式：采集结束后调用；入参 sweep：采集结果。
    // 返回：成功时 ok=true，message 为各项计数原文；整体失败时为第一次失败的结果或枚举失败说明。
    ksword::ark::IoResult ArkRiskDriverSweepStatusIo(const ArkRiskDriverSweepResult& sweep);

    // ArkRiskDriverSweepLogText 作用：生成一行日志原文（模块数、查询数、驱动对象数、失败数、记录行数与耗时）。
    // 调用方式：采集线程写日志时调用；入参 sweep：采集结果；返回：日志文字（中文源串，日志不翻译）。
    QString ArkRiskDriverSweepLogText(const ArkRiskDriverSweepResult& sweep);
}
