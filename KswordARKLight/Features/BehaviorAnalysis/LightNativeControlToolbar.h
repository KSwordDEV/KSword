#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ApiTransferControl.h"

#include <array>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {

// 本特性紧凑图标动作共用的原生按钮与 Light 主题；按钮标题仍供辅助功能读取。
// 图形使用系统自带的 Segoe MDL2 Assets 字体。
namespace LightAnalysisIcon {
bool Install(HWND button, const wchar_t* glyph);
HWND Create(HWND parent, int id, const wchar_t* name, const wchar_t* glyph);
bool Draw(const DRAWITEMSTRUCT& item);
void SetChecked(HWND button, bool checked);
}

// 纯UI动作，不携带历史记录、原生句柄或停止令牌；请求仍在原页面冻结。
enum class LightNativeControlAction : std::size_t {
    Continue, StepInto, StepOverCall, StepOut, CancelStep, Detach,
    PauseAll, PauseSelected, ContinueAll, ContinueSelected, Recover, CloseGroup, DumpMemory, Pause, AddTarget,
    PauseThread, ResumeThread, Count // 追加稳定ID，原集合所选与明确线程各自保留原路由。
};
constexpr std::size_t kLightNativeControlActions = static_cast<std::size_t>(LightNativeControlAction::Count);

// 原采集worker发布的纯内存值；端口不持有capture、owner或原生句柄。
struct LightCaptureExecutionSnapshot {
    bool active = false;
    std::string projectId;
    std::string sampleId;
    std::vector<ks::cli::behavior_analysis::control::ExecutionGroupSessionEntry> entries;
    std::vector<Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionState> states;
    std::shared_ptr<const Ksword::BehaviorAnalysis::ApiTransferControl> resultSource; // 原控制器只读结果源；不授予活动控制资格。
};

struct LightNativeControlState {
    std::array<bool, kLightNativeControlActions> enabled{};
    std::wstring scope; // 原页面发布的真实PID/creation或本集合及原成员选择。
    bool canDump = false; // 本端当前Held完整停点、项目和内存范围均可用，点击仍回原页冻结。
    std::wstring dumpHint; // 相机的实际范围或禁用原因，包含本会话项目要求。
    bool canStepOut = false; // 原页单独发布Out资格，映像写前Held不允许跳出。
    bool attached = false; // 原执行owner实际已附加；总览暂停优先路由不以canPause决定。
    bool canPause = false;
    std::wstring pauseHint; // 原页面发布的Armed准入与禁用原因。
    std::wstring threadScope; // 总览明确选择的完整线程身份及原worker状态，与原集合选择分开。
    std::wstring projectDirectory; // 原调试owner已经冻结的项目目录，不解析scope展示文本。
    std::string projectId, sampleId; // 原调试采样身份；targets发布当前显示sample以通知选择变化。
    bool operator==(const LightNativeControlState&) const = default;
};

// 页面独占此对象，销毁前清空回调；端口仅持弱引用，旧页面不能转发到复用的HWND。
struct LightNativeControlSource {
    LightNativeControlState state;
    std::function<void(LightNativeControlAction)> submit;
    std::function<bool(const LightNativeControlState&)> acceptsSession; // 总览用当前显示sample核对原页会话；不授予新资格。
    std::function<LightCaptureExecutionSnapshot()> readExecution;
    std::function<bool(DWORD, std::uint64_t)> hasCaptureOwner; // 只读去重，不受当前显示sample限制，也不授予动作资格。
    std::function<bool(const std::string&, const std::string&)> returnToCapture; // 仅返回冻结项目/sample，不启动采集或执行控制。
    std::function<bool(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest&)> submitExecution; // 接纳后回传原控制器实际revision。
};

// 同一行为分析工作区内的UI端口；所有调用均在UI线程，不拥有后台会话或轮询器。
class LightNativeControlPort final {
public:
    void Bind(bool group, const std::shared_ptr<LightNativeControlSource>& source);
    void Unbind(bool group, const std::shared_ptr<LightNativeControlSource>& source);
    void Publish(const std::shared_ptr<LightNativeControlSource>& source, LightNativeControlState state);
    LightNativeControlState Read(bool group) const;
    void Submit(LightNativeControlAction action);
    void BindTargets(const std::shared_ptr<LightNativeControlSource>& source);
    void UnbindTargets(const std::shared_ptr<LightNativeControlSource>& source);
    LightNativeControlState ReadTargets() const;
    LightCaptureExecutionSnapshot ReadExecution() const;
    bool HasCaptureOwner(DWORD pid, std::uint64_t creation) const;
    bool ReturnToCapture(const std::string& projectId, const std::string& sampleId);
    bool SubmitExecution(Ksword::BehaviorAnalysis::ApiTransferControl::ExecutionRequest& request);
    void NotifyExecutionChanged(); // 沿原采集状态刷新通知隐藏编辑页，不创建第二轮询源。
    void Observe(const std::shared_ptr<std::function<void()>>& observer);
private:
    void Notify();
    std::weak_ptr<LightNativeControlSource> dataWatch_, group_;
    std::weak_ptr<LightNativeControlSource> targets_; // 原分析页的同采样入口，不拥有采集或控制器。
    std::vector<std::weak_ptr<std::function<void()>>> observers_;
};

// 总览持有的独立工具条；显隐不改变原控制端口或会话。
class LightNativeControlToolbar final {
public:
    LightNativeControlToolbar();
    ~LightNativeControlToolbar();
    LightNativeControlToolbar(const LightNativeControlToolbar&) = delete;
    LightNativeControlToolbar& operator=(const LightNativeControlToolbar&) = delete;
    bool Create(HWND overview, std::shared_ptr<LightNativeControlPort> port);
    int Layout(int x, int y, int width, int maximumHeight); // 独立浮窗不占页内高度。
    // 用户点“显示控制条”时调用：记住“已打开”，所在页可见时立即显示。
    void Open();
    // 放有“显示控制条”的页面显隐变化时调用；只在用户打开过且未隐藏时显示，不控制采集。
    void SetPageVisible(bool visible);
    void Destroy();
    void SetRetiring(bool retiring);
    HWND Entry(bool reverse = false) const; // 控制条正在显示时返回键盘入口按钮；未显示时返回 nullptr，不会替用户打开。
    bool HandleCommand(WPARAM command);
private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

inline constexpr UINT kFocusLightNativeToolbar = WM_APP + 966;
// 放有“显示控制条”的页面（监控与事件、断点）在显隐变化时调用，只同步控制条显隐；不停止会话，也不修改控制资格。
void NotifyLightNativeToolbarPage(HWND page, bool visible);
// ShowLightNativeToolbar 是页面“显示控制条”按钮的实现：沿父链找到总览并显示浮动控制条。
// 调用方式：ShowLightNativeToolbar(page.hwnd)；入参 source：页面窗口。
// 返回 true 表示已显示；页面不在行为分析工作区内或正在关闭时返回 false。
bool ShowLightNativeToolbar(HWND source);
// 原总览作为内容子页；工具条独立显示，不占用页内结果高度。
HWND CreateLightNativeControlOverview(HWND parent, const RECT& bounds,
    std::shared_ptr<LightNativeControlPort> port,
    std::function<HWND(HWND, const RECT&)> createContent);

} // namespace Ksword::Features::BehaviorAnalysis
