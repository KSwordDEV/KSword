#pragma once
#include "../../shared/evidence/ApiContextFields.h"
#include "ApiThreadTargetObservation.h"

namespace apimon {
// ApiContextObservation：记录原生或显式WOW64请求，不把请求寄存器解释成实际执行。
class ApiContextObservation {
public:
    // thread 为借用的原线程句柄，context 为原请求地址；读取失败时保留未知。
    ApiContextObservation(HANDLE thread, const CONTEXT* context) noexcept;
    ~ApiContextObservation() noexcept;
    ApiContextObservation(const ApiContextObservation&) = delete;
    ApiContextObservation& operator=(const ApiContextObservation&) = delete;
#if defined(_M_X64)
    // 只有x64专用Hook调用；按WOW64_CONTEXT布局读取，caller指针保持64位。
    ApiContextObservation(HANDLE thread, const WOW64_CONTEXT* context) noexcept;
#endif
    // MarkEntry：记录原调用前时点并保留 LastError。
    void MarkEntry() noexcept
    {
        identity_.MarkEntry();
    }
    // MarkReturn：记录原调用返回时点并保留 LastError。
    void MarkReturn() noexcept
    {
        identity_.MarkReturn();
    }
    // Complete：复核线程身份，再投影到独立上下文协议。
    void Complete() noexcept;
    // fields：返回只读请求字段，原 API 成败仍由包中原返回表达。
    const Ksword::Evidence::ApiContextFieldsV1& fields() const noexcept
    {
        return fields_;
    }
private:
    // CopyIdentity：把现有身份/时点合入请求字段；不重新查询，也不改写请求寄存器。
    void CopyIdentity() noexcept;
    void QueryTarget() noexcept; // 复用实际machine查询；原强进程只持有限查询权限。
    bool VerifyTarget() noexcept; // 查询前后及原API返回后复核同一进程/原线程对象。
    void Unavailable(Ksword::Evidence::ApiContextTargetStatus status, DWORD error = 0) noexcept;
    ApiThreadTargetObservation identity_; // 共用线程及所属进程身份采集器。
    Ksword::Evidence::ApiContextFieldsV1 fields_{}; // 本次上下文请求的字段和有效位。
    HANDLE thread_ = nullptr; // 借用调用方原句柄，不重新申请线程权限。
    HANDLE process_ = nullptr; // 本次只读查询句柄，绑定实际machine与同一进程代次。
};
}
