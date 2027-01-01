#pragma once

// ============================================================
// BehaviorReportFileFacts.h
// 作用：导出报告时对目标映像现算 SHA-256、大小与签名。
// 安全：路径来自被分析样本，只接受本地盘符路径；UNC、设备路径、网络盘、路径中的链接、
//      云端占位文件一律不访问，并返回原因键，避免对攻击者控制的主机发起访问。
// 线程：后台线程调用（读整个文件、签名校验）。
// ============================================================

#include "BehaviorReportModel.h"

namespace ks::behavior_analysis::report
{
    // ComputeReportFileFacts：计算一个本地文件的事实。
    // 入参 path：采样记录的映像路径；isCanceled：取消查询（读文件期间逐块检查）。
    // 返回：attempted 恒为 true；没有计算时 skipReason 给出原因键，读失败时 error 为 Win32 错误码。
    ReportFileFacts ComputeReportFileFacts(const QString& path, const CancelCheck& isCanceled);

    // ReportLocalPathProblem：检查路径能否安全访问；可以访问时返回空串，否则返回原因键
    // （no-path / unc / device / relative / remote-drive / link / cloud / missing），error 输出 Win32 错误码。
    QString ReportLocalPathProblem(const QString& path, quint32* error);
}
