#pragma once

// ============================================================
// WindowScreenshots.h
// 作用：采集期间保存目标程序的窗口截图，并提供离线读取。
// 采集规则：
// - 只截目标进程自己的可见窗口，被其它程序的窗口盖住或窗口半透明时不截，也不截整个桌面；
// - 直接从屏幕复制像素，不向目标发送任何消息，目标停在断点或失去响应时也不会卡住采集；
// - 画面有变化才保存，同一窗口至少间隔一秒，每次采样最多 kScreenshotLimit 张；
// - 截图在独立线程完成，写项目仍由采集工作线程完成。
// 存储：samples/<采样>/raw-screenshot/<序号>.png 与 checkpoints-screenshot/<序号>.json，后者记录摘要。
// ============================================================

#include "../../../shared/evidence/EvidenceJson.h"
#include "ProjectDocument.h"

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace Ksword::BehaviorAnalysis {

// kScreenshotLimit：一次采样最多保存的截图数。
inline constexpr std::uint64_t kScreenshotLimit = 60;

// Screenshot：一张已保存的截图。
struct Screenshot {
    std::uint64_t ordinal = 0;   // 序号，从 1 开始。
    std::uint64_t time = 0;      // 截图时间，FILETIME。
    std::uint32_t pid = 0;       // 窗口所属进程。
    std::uint64_t creation = 0;  // 该进程的创建时间。
    std::string title;           // 窗口标题，UTF-8，可能为空。
    std::uint32_t width = 0;     // 宽，像素。
    std::uint32_t height = 0;    // 高，像素。
    std::uint64_t bytes = 0;     // PNG 文件字节数。
    std::string sha256;          // PNG 内容摘要。
};

// WindowScreenshotRecorder：采集端。除内部线程外，全部方法都在持有项目写租约的采集线程调用。
class WindowScreenshotRecorder final {
public:
    // project：已打开的可写项目，生命周期必须长于本对象；sampleId：采样 UUID。
    WindowScreenshotRecorder(ProjectDocument& project, std::string sampleId);
    ~WindowScreenshotRecorder();
    WindowScreenshotRecorder(const WindowScreenshotRecorder&) = delete;
    WindowScreenshotRecorder& operator=(const WindowScreenshotRecorder&) = delete;

    // AddTarget：加入一个目标进程；重复加入没有影响。
    void AddTarget(std::uint32_t pid, std::uint64_t creation);

    // Poll：把已经截好的图写进项目；没有新图时立即返回。
    void Poll();

    // Stop：停止截图线程并写完剩余的图。重复调用没有影响。
    void Stop();

    // Status：已保存数、跳过数与首个错误，写进采集回执。
    Evidence::JsonValue Status() const;

private:
    struct State;
    std::unique_ptr<State> state_; // 线程、队列与写入状态。
};

// SaveScreenshot：保存一张图。调用方填好 info 的序号、时间、进程、标题与尺寸；字节数与摘要由这里填写。
// 序号必须从 1 开始连续，同一序号不能写两次。
ProjectResult SaveScreenshot(ProjectDocument& project, std::string_view sampleId, Screenshot& info, std::string_view png);

// ListScreenshots：列出截图，不含图像内容。遇到损坏的记录时停止，前面的仍然返回。
ProjectResult ListScreenshots(const ProjectDocument& project, std::string_view sampleId, std::vector<Screenshot>& out);

// ReadScreenshot：读取一张截图并核对摘要；png 为完整的 PNG 文件内容。
ProjectResult ReadScreenshot(const ProjectDocument& project, std::string_view sampleId, std::uint64_t ordinal, Screenshot& out, std::string& png);

} // namespace Ksword::BehaviorAnalysis
