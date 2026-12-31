#pragma once
#include "ApiCallbackTransferObservation.h"

namespace apimon {
// 由真实callback pre-entry的短观察作用域同步调用，原用户callback期间不得保留自有guard。
// 输入原注册关系及当前强线程观察；沿原发送队列保存AACB1，再请求同owner精确入口设防。
// true只表示原包入队和范围ACK，不证明callback执行、返回或scope已发布；失败保持原调用语义。
// 该入口不分配operationId，不接受注册线程代替当前线程，调用者负责给出两套原始身份。
bool DispatchApiCallbackEntry(const ApiCallbackRegistrationIdentity& registration,
    const ApiCallbackTransferObservation& entry) noexcept;
}
