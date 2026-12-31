#pragma once

#include "../Control/SuspendedImageLaunch.h"
#include "../../../shared/evidence/EvidenceJson.h"

#include <functional>
#include <memory>
#include <string>

namespace ks::cli::behavior_analysis {

// 直接launch借用stdin；session创建同一桥但仅接显式输入队列，不读取Transport的协议stdin或缓冲。
class LaunchedTargetStdio final {
public:
    using Emit = std::function<bool(const Ksword::Evidence::JsonValue&)>;
    explicit LaunchedTargetStdio(Emit emit);
    ~LaunchedTargetStdio();
    LaunchedTargetStdio(const LaunchedTargetStdio&) = delete;
    LaunchedTargetStdio& operator=(const LaunchedTargetStdio&) = delete;

    DWORD Prepare(control::SuspendedImageLaunchOptions& options, bool protocolInput = false);
    bool SubmitInput(std::string bytes, bool eof); // session显式消息，至多64KiB待写；不读取协议stdin。
    DWORD Start(HANDLE createdProcess); // 借用原创建对象，只复制query/sync观察权，不按PID重开。
    void Poll(bool closeInput = false); // 原worker排空输出，沿原stderr或session状态队列有界交付。
    void Finish(); // 关闭输入、取消并join自己的读线程；有限等待普通EOF退出，不终止目标。
    bool InputFailed() const noexcept;
    bool Incomplete() const noexcept;
    Ksword::Evidence::JsonValue Report() const;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace ks::cli::behavior_analysis
