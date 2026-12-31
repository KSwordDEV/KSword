#pragma once

// API 结构化记录的详情文案。
// 每条记录拆成两段：结论（发生了什么、哪个进程、结果、关键地址）与技术信息（有效位、句柄、计时器刻度、
// FILETIME 原值、NTSTATUS、JSON 原文）。ApiTransferPresentation.cpp 的 ApiTransferDetails 等公开函数调用本模块。
// 只读已核验的记录字段，不查询现场进程，也不重新解析归档。

#include "StoredEvidence.h"
#include "ApiTransferPresentation.h"

#include <cstdint>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {

// 一条记录的两段详情。
struct ApiRecordDetailParts {
    std::wstring summary;   // 结论段落（多行，以“\r\n”分隔，结尾不带换行）。
    std::wstring technical; // 技术信息段落（多行，结尾不带换行）；可为空。
};

// BuildApiRecordDetail 按记录携带的结构字段选择对应格式；没有结构字段时两段都为空。
// 调用方式：const auto parts = BuildApiRecordDetail(record)。
ApiRecordDetailParts BuildApiRecordDetail(const EvidenceRecord& record);
// BuildApiApcDetail / BuildApiContextDetail / BuildApiSectionMapDetail 分别只格式化 APC 入队、
// 设置线程上下文与映射节视图三类记录；记录不含对应字段时返回空。
ApiRecordDetailParts BuildApiApcDetail(const EvidenceRecord& record);
ApiRecordDetailParts BuildApiContextDetail(const EvidenceRecord& record);
ApiRecordDetailParts BuildApiSectionMapDetail(const EvidenceRecord& record);

// CombineApiRecordDetail 把两段拼成一份详情：结论 + 空行 + “技术信息” + 技术段落，结尾带换行；两段都空时返回空串。
std::wstring CombineApiRecordDetail(const ApiRecordDetailParts& parts);

// CollectApiRecordAddresses 返回详情里出现的已知地址及其所属进程，顺序与详情一致。
std::vector<ApiDetailAddress> CollectApiRecordAddresses(const EvidenceRecord& record);

// FormatNtStatusCode 把 NTSTATUS 写成“0xC0000005”。调用方式：FormatNtStatusCode(fields.ntStatus)。
std::wstring FormatNtStatusCode(std::int32_t status);

// FormatRecordProcess 返回记录中某个进程的界面写法“名称 (PID) · 启动于 …”。
// 名称只取同一记录里已保存且 PID 与启动时间都相符的资料；known=false 或 PID 为 0 时返回“未知”。
std::wstring FormatRecordProcess(const EvidenceRecord& record, std::uint64_t processId,
    std::uint64_t creation100ns, bool known);

// FormatRecordThread 返回线程的界面写法“TID 1234 · 启动于 …”；known=false 或 TID 为 0 时返回“未知”。
std::wstring FormatRecordThread(std::uint64_t threadId, std::uint64_t creation100ns, bool known);

} // namespace Ksword::Features::BehaviorAnalysis
