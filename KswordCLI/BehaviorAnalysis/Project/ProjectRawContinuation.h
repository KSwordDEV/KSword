#pragma once

#include <memory>
#include <cstddef>

namespace Ksword::BehaviorAnalysis {

// 只由ProjectDocument的完整strict+SHA读回建立。持有禁止写/删除的同一文件及父目录；
// 原串行writer可复用前段已验证端点，不能从调用者提供的序号/散列伪造资格。
// 不跨磁盘持久化；失配或未提供时仍完整重扫。串行writer每游标只保留最近一段；
// 只读映像history可在单次请求的独立有界池内保留已严格解码段。
class ProjectRawContinuation final {
public:
    void reset() noexcept { state_.reset(); }
    // Counts below are exclusive. The pool must charge the independent
    // directory owner separately for as long as a dependent pin is retained.
    bool SharesDirectoriesWith(const ProjectRawContinuation& owner) const noexcept;
    std::size_t RetainedHandleCount() const noexcept;
    std::size_t RetainedBytes() const noexcept;
private:
    friend class ProjectDocument;
    struct State;
    std::shared_ptr<const State> state_;
};

} // namespace Ksword::BehaviorAnalysis
