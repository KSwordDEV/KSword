#include "EvidenceTimeline.h"
#include "LightNativeControlToolbar.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/SandboxEventProjection.h"

#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/Theme.h"
#include "../../Ui/MenuUtil.h"

#include <windowsx.h>
#include <commctrl.h>

#include <algorithm>
#include <cstdlib>
#include <iterator>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

constexpr wchar_t kTimelineClass[] = L"KswordARKLight.BehaviorAnalysisTimeline";
constexpr wchar_t kCategoryClass[] = L"KswordARKLight.BehaviorAnalysisCategoryBar";
using Ksword::Ui::Scale;

const wchar_t* CategoryGlyph(std::uint16_t category) {
    switch (category) {
    case 65000: return L"\uE8A5"; // 文件
    case 65001: return L"\uE8B7"; // 注册表分支
    case 65002: return L"\uE950"; // 内存
    case 65003: return L"\uE8D4"; // 线程
    case 65004: return L"\uE756"; // 进程
    case 65005: return L"\uE774"; // 网络
    case 65006: return L"\uE713"; // 服务
    default: return L"\uE712";
    }
}

// 输入原已解码分类，输出展示类别；与Qt同契约，不按API名、标题或当前PID猜事件含义。
std::uint16_t EventCategory(const EvidenceRecord& row)
{
    if (row.network) return 65005;
    if (row.callback) return 65003;
    const auto& family = row.apiFamily; // 生产分类器已保存的稳定业务类别。
    if (family.starts_with(L"file-")) return 65000;
    if (family.starts_with(L"registry-")) return 65001;
    if (family.starts_with(L"memory-") || family == L"section-map") return 65002;
    if (family.starts_with(L"thread-") || family == L"apc-queue") return 65003;
    if (family.starts_with(L"process-") || family.starts_with(L"module-")) return 65004;
    if (family.starts_with(L"network-")) return 65005;
    if (family.starts_with(L"service-")) return 65006;
    // ETW共用正式Provider/事件投影，未识别的记录保留其他，不统一标为ETW类别。
    if (row.etwFilterEvent)
    {
        const auto type = Ksword::BehaviorAnalysis::Rules::ProjectSandboxEtwEvent(*row.etwFilterEvent).eventType.value;
        if (type.starts_with("file.")) return 65000;
        if (type.starts_with("registry.")) return 65001;
        if (type.starts_with("memory.")) return 65002;
        if (type.starts_with("thread.")) return 65003;
        if (type.starts_with("process.") || type.starts_with("image.")) return 65004;
        if (type.starts_with("network.")) return 65005;
        if (type.starts_with("service.")) return 65006;
    }
    return row.eventOrdinal ? row.category : 65008; // 非规范记录没有已知类型时明确归其他。
}

} // namespace

bool EvidenceTimeline::create(HWND parent, int controlId, std::function<void(std::size_t)> select,
    std::function<void()> filterChanged) {
    select_ = std::move(select);
    filterChanged_ = std::move(filterChanged);
    const auto instance = reinterpret_cast<HINSTANCE>(::GetWindowLongPtrW(parent, GWLP_HINSTANCE));
    WNDCLASSW cls{};
    cls.lpfnWndProc = WindowProc;
    cls.hInstance = instance;
    cls.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    cls.lpszClassName = kTimelineClass;
    if (!::RegisterClassW(&cls) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return false;
    return ::CreateWindowExW(0, kTimelineClass, L"事件时间瀑布图", WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_TABSTOP,
        0, 0, 0, 0, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(controlId)), instance, this) != nullptr;
}

std::size_t EvidenceTimeline::laneFor(std::uint16_t category) const {
    return static_cast<std::size_t>(std::find(categories_.begin(), categories_.end(), category) - categories_.begin());
}

// 从当前快照的真实类别布局返回泳道标题。
std::wstring EvidenceTimeline::laneName(std::size_t lane) const {
    if (lane >= categories_.size()) return L"其他事件";
    switch (categories_[lane])
    {
    case 65000: return L"文件";
    case 65001: return L"注册表";
    case 65002: return L"内存";
    case 65003: return L"线程";
    case 65004: return L"进程";
    case 65005: return L"网络";
    case 65006: return L"服务";
    case 65008: return L"其他事件";
    default: return L"其他（类别 " + std::to_wstring(categories_[lane]) + L"）"; // 未登记的规范类别保留编号便于对照。
    }
}

void EvidenceTimeline::replace(const std::vector<EvidenceRecord>& rows) {
    ++revision_; // 菜单打开期间异步发布也会进入此路径，旧草稿不跨结果代次提交。
    const auto previousCategories = categories_; // 按类别值续持勾选，不让同采样刷新撤销显示筛选。
    const auto previousEnabled = enabled_;
    points_.clear();
    categories_.clear();
    recordCategories_.clear();
    visible_.clear();
    times_.clear();
    groups_.clear();
    selected_.reset();
    offset_ = 0;
    wheelRemainder_ = 0;
    for (const auto& row : rows)
    {
        const auto category = EventCategory(row); // 每次发布一次分类，后续筛选只查缓存。
        recordCategories_.push_back(category);
        categories_.push_back(category);
    }
    std::sort(categories_.begin(), categories_.end());
    categories_.erase(std::unique(categories_.begin(), categories_.end()), categories_.end());
    categoryLaneCount_ = categories_.size();
    enabled_.assign(categoryLaneCount_, true);
    for (std::size_t lane = 0; lane < categories_.size(); ++lane) {
        const auto found = std::find(previousCategories.begin(), previousCategories.end(), categories_[lane]);
        if (found != previousCategories.end()) {
            enabled_[lane] = previousEnabled[static_cast<std::size_t>(found - previousCategories.begin())];
        }
    }
    updateCategoryBar();
    // 仅排列当前已读窗口的原行映射。时钟键决定组次序，跨组不比较原始刻度。
    times_.reserve(rows.size());
    std::vector<std::size_t> ordered;
    ordered.reserve(rows.size());
    for (std::size_t i = 0; i < rows.size(); ++i) {
        times_.push_back(ReadEvidenceTime(rows[i]));
        ordered.push_back(i);
    }
    std::stable_sort(ordered.begin(), ordered.end(), [&](std::size_t left, std::size_t right) {
        const auto& a = times_[left];
        const auto& b = times_[right];
        if (a.comparable() != b.comparable()) return a.comparable();
        if (!a.comparable()) return false; // 未知时间及缺身份统一放最后，保持原归档坐标顺序。
        if (a.domain != b.domain) return a.domain == L"filetime-100ns";
        if (a.domain == L"qpc") {
            if (a.clockId != b.clockId) return a.clockId < b.clockId;
            if (a.sourceEpoch != b.sourceEpoch) return a.sourceEpoch < b.sourceEpoch;
        }
        return *a.value < *b.value; // 完整时钟键相等才比较刻度，同刻度保持原行顺序。
    });
    timeRanks_.resize(rows.size());
    for (std::size_t rank = 0; rank < ordered.size(); ++rank) timeRanks_[ordered[rank]] = rank;
    for (const auto i : ordered) {
        const auto& row = rows[i];
        const auto& time = times_[i]; // 原行下标永不因分组排序改变。
        if (row.network || row.etw || row.eventOrdinal || !row.apiName.empty() || row.callback) {
            const auto lane = laneFor(recordCategories_[i]); // 所有来源按相同业务类别进入泳道。
            const auto found = std::find_if(groups_.begin(), groups_.end(), [&](const TimeGroup& group) {
                return SameEvidenceClock(group.clock, time) || (!group.clock.comparable() && !time.comparable());
            });
            const auto group = static_cast<std::size_t>(found - groups_.begin());
            if (found == groups_.end()) groups_.push_back({time});
            points_.push_back({time.value.value_or(0), i, lane, group});
        }
    }
    // 点按同一有序原行映射加入；表格筛选只取子集，不重新决定组次序或同刻度先后。
    // 各组独立计算比例，保留最小事件间隔，密集时间戳仍能逐条鼠标/键盘定位。
    int top = 0;
    for (std::size_t group = 0; group < groups_.size(); ++group) {
        groups_[group].top = top;
        const auto first = std::find_if(points_.begin(), points_.end(), [=](const Point& p) { return p.group == group; });
        const auto end = std::find_if(first, points_.end(), [=](const Point& p) { return p.group != group; });
        const auto count = static_cast<int>(end - first);
        const auto span = groups_[group].clock.comparable() ? std::prev(end)->ticks - first->ticks : 0;
        const int extent = (std::max)(Scale(180), count * Scale(18));
        int previous = top + Scale(24);
        for (auto point = first; point != end; ++point) {
            const int scaled = span ? static_cast<int>(static_cast<double>(point->ticks - first->ticks) /
                static_cast<double>(span) * extent) : static_cast<int>(point - first) * Scale(18);
            point->y = (std::max)(top + Scale(24) + scaled, previous);
            previous = point->y + Scale(18);
        }
        top = previous + Scale(12);
    }
    scrollTo(0);
}

void EvidenceTimeline::orderVisible(std::vector<std::size_t>& rows) const {
    std::sort(rows.begin(), rows.end(), [&](std::size_t left, std::size_t right) {
        return timeRanks_[left] < timeRanks_[right]; // 调用方传入replace同窗口的原行下标。
    });
}

// 范围筛选只比较同组原始刻度，未知值始终不能进入已启用的时间范围。
bool EvidenceTimeline::includesTime(std::size_t record) const {
    if (!rangeClock_) return true;
    if (record >= times_.size()) return false;
    const auto& time = times_[record]; // 已冻结投影；UI筛选不逐行重建UUID与标签字符串。
    return SameEvidenceClock(*rangeClock_, time) && (!rangeFrom_ || *time.value >= *rangeFrom_) &&
        (!rangeTo_ || *time.value <= *rangeTo_);
}

void EvidenceTimeline::clearTimeRange() {
    rangeClock_.reset();
    rangeFrom_.reset();
    rangeTo_.reset();
}

// 状态栏显示已应用的时间范围（本地时间或相对时长），不把当前选择冒充当前范围。
// 调用方：页面摘要行；返回空串表示没有设置时间范围。
std::wstring EvidenceTimeline::rangeSummary() const {
    if (!rangeClock_) return {};
    // 计时器时间没有墙钟含义，以同组第一条事件为基准写相对时长；本地时间直接写日期时间。
    std::optional<std::uint64_t> base; // 当前范围所属时钟组的最早刻度；点按组次序排列，首个命中即最早。
    if (rangeClock_->domain == L"qpc") {
        for (const auto& point : points_) {
            if (point.group < groups_.size() && SameEvidenceClock(groups_[point.group].clock, *rangeClock_)) {
                base = point.ticks;
                break;
            }
        }
    }
    // 两端分别格式化，未设置的一端写“不限”。
    const auto bound = [&](const std::optional<std::uint64_t>& value) {
        return value ? EvidenceTimeValueText(*rangeClock_, *value, base) : std::wstring(L"不限");
    };
    std::wstring text = L"时间范围：" + bound(rangeFrom_) + L" 至 " + bound(rangeTo_); // 摘要正文。
    if (rangeClock_->domain == L"qpc" && base) {
        text += L"（相对该时钟第一条事件）";
    }
    return text + L" · 在瀑布图上右键可清除";
}

// 选中事件是范围草稿的明确锚点；取消菜单不改变状态，不可比较行禁用边界动作并写明原因。
void EvidenceTimeline::timeMenu(POINT screenPoint) {
    const auto selectedTime = selected_ && *selected_ < times_.size() ?
        std::optional<EvidenceTime>{times_[*selected_]} : std::nullopt; // 自持副本，不借用消息泵可能替换的数组。
    const auto* time = selectedTime ? &*selectedTime : nullptr;
    const auto revision = revision_; // 点击确认时必须仍属于打开菜单的原结果代次。
    const bool comparable = time && time->comparable();
    const bool same = comparable && rangeClock_ && SameEvidenceClock(*rangeClock_, *time);
    // 起止边界不能交叉；同一时钟下新的起点不能晚于已设终点，反之亦然。
    const bool canStart = comparable && (!same || !rangeTo_ || *time->value <= *rangeTo_);
    const bool canEnd = comparable && (!same || !rangeFrom_ || *time->value >= *rangeFrom_);
    const std::wstring noTimeReason = !time ? L"未选中事件" : L"选中事件没有可比较的时间"; // 三个边界动作共用的禁用原因。
    const auto picked = Ui::ShowPopupMenuForCommand(hwnd_, screenPoint, {
        Ui::MakeMenuItem(1, L"设为起始时间", canStart, comparable ? L"晚于当前结束时间" : noTimeReason),
        Ui::MakeMenuItem(2, L"设为结束时间", canEnd, comparable ? L"早于当前起始时间" : noTimeReason),
        Ui::MakeMenuItem(4, L"只看同一时钟", comparable, noTimeReason),
        Ui::MakeMenuItem(3, L"清除时间范围", rangeClock_.has_value(), L"尚未设置时间范围")
    });
    if (!picked || revision != revision_) return;
    if (picked == 3) clearTimeRange();
    else if (comparable) {
        if (!same || picked == 4) clearTimeRange();
        rangeClock_ = *time;
        if (picked == 1) rangeFrom_ = time->value;
        if (picked == 2) rangeTo_ = time->value;
    }
    if (filterChanged_) filterChanged_();
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

bool EvidenceTimeline::includes(std::size_t record) const {
    return record < recordCategories_.size() && enabled_[laneFor(recordCategories_[record])];
}

// 输入页面父窗口和稳定入口ID；输出类别栏窗口，类别按钮随已发布数据定点更新。
HWND EvidenceTimeline::createCategoryBar(HWND parent, int controlId) {
    WNDCLASSW type{};
    type.lpfnWndProc = CategoryProc;
    type.hInstance = ::GetModuleHandleW(nullptr);
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.lpszClassName = kCategoryClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS) return nullptr;
    categoryBar_ = ::CreateWindowExW(WS_EX_CONTROLPARENT, kCategoryClass, L"行为类别多选",
        WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN | WS_TABSTOP, 0, 0, 0, 0, parent,
        reinterpret_cast<HMENU>(static_cast<INT_PTR>(controlId)), type.hInstance, this);
    if (!categoryBar_) return nullptr;
    categoryTooltip_ = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr, WS_POPUP | TTS_ALWAYSTIP,
        0, 0, 0, 0, categoryBar_, nullptr, type.hInstance, nullptr);
    if (!categoryTooltip_) return nullptr;
    ::SendMessageW(categoryTooltip_, TTM_SETMAXTIPWIDTH, 0, Scale(420));
    return categoryBar_;
}

// 输入当前栏宽；输出单排按钮位置，类别筛选不挤入左侧时间瀑布。
void EvidenceTimeline::layoutCategoryBar() {
    if (!categoryBar_ || categoryButtons_.empty()) return;
    RECT bounds{};
    ::GetClientRect(categoryBar_, &bounds);
    const int gap = Scale(4), size = Scale(28);
    const int count = static_cast<int>(categoryButtons_.size());
    const int cell = (std::min)(size, (std::max)(1, (static_cast<int>(bounds.right) - (count - 1) * gap) / count));
    for (int index = 0; index < count; ++index) {
        ::MoveWindow(categoryButtons_[static_cast<std::size_t>(index)], index * (cell + gap),
            (std::max)(0L, (bounds.bottom - size) / 2), cell, size, TRUE);
    }
}

// 输入replace已冻结的类别和选择；仅类别集合变化时重建，并按稳定类别值恢复焦点。
void EvidenceTimeline::updateCategoryBar() {
    if (!categoryBar_ || buttonCategories_ == categories_) return; // 同类别刷新不重建或反复改按钮文字。
    if (buttonCategories_ != categories_) {
        std::optional<std::uint16_t> focused; // 记录业务类别，不继承旧数组下标或销毁的句柄。
        for (std::size_t index = 0; index < categoryButtons_.size(); ++index) {
            if (::GetFocus() == categoryButtons_[index]) focused = buttonCategories_[index];
            TOOLINFOW tool{sizeof(tool)};
            tool.hwnd = categoryBar_;
            tool.uId = reinterpret_cast<UINT_PTR>(categoryButtons_[index]);
            ::SendMessageW(categoryTooltip_, TTM_DELTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
            ::DestroyWindow(categoryButtons_[index]);
        }
        categoryButtons_.clear();
        buttonCategories_ = categories_;
        categoryTips_.resize(categories_.size());
        for (std::size_t lane = 0; lane < categories_.size(); ++lane) {
            const auto name = laneName(lane);
            const auto button = LightAnalysisIcon::Create(categoryBar_, static_cast<int>(lane + 1), name.c_str(), CategoryGlyph(categories_[lane]));
            categoryButtons_.push_back(button);
            if (button) ::SetWindowSubclass(button, CategoryKey, 1, reinterpret_cast<DWORD_PTR>(this));
            categoryTips_[lane] = name + L"：点击显示或隐藏这类事件，可多选；只影响显示，监控照常记录。";
            TOOLINFOW tool{sizeof(tool)};
            tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
            tool.hwnd = categoryBar_;
            tool.uId = reinterpret_cast<UINT_PTR>(button);
            tool.lpszText = categoryTips_[lane].data();
            ::SendMessageW(categoryTooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
            if (focused == categories_[lane] && button) ::SetFocus(button);
        }
        layoutCategoryBar();
    }
    for (std::size_t lane = 0; lane < categoryButtons_.size(); ++lane) {
        LightAnalysisIcon::SetChecked(categoryButtons_[lane], enabled_[lane]);
        const auto name = laneName(lane) + (enabled_[lane] ? L"（显示）" : L"（隐藏）");
        ::SetWindowTextW(categoryButtons_[lane], name.c_str()); // 图标不变，辅助功能仍能读出选择状态。
    }
    ::InvalidateRect(categoryBar_, nullptr, FALSE);
}

// 输入局部图标键盘消息；Tab边界交回页面原导航，方向键仅在类别栏内移动。
LRESULT CALLBACK EvidenceTimeline::CategoryKey(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data) {
    auto& self = *reinterpret_cast<EvidenceTimeline*>(data);
    if (message == WM_KEYDOWN && (wp == VK_TAB || wp == VK_LEFT || wp == VK_RIGHT)) {
        const auto found = std::find(self.categoryButtons_.begin(), self.categoryButtons_.end(), hwnd);
        if (found == self.categoryButtons_.end()) return ::DefSubclassProc(hwnd, message, wp, lp);
        const int direction = wp == VK_LEFT || (wp == VK_TAB && (::GetKeyState(VK_SHIFT) & 0x8000)) ? -1 : 1;
        const auto index = static_cast<int>(found - self.categoryButtons_.begin()) + direction;
        if (index >= 0 && index < static_cast<int>(self.categoryButtons_.size())) {
            ::SetFocus(self.categoryButtons_[static_cast<std::size_t>(index)]);
        } else if (wp == VK_TAB) {
            ::SendMessageW(self.categoryBar_, message, wp, lp); // 原页面NavigateControls认识类别栏的稳定句柄。
        }
        return 0;
    }
    if (message == WM_CHAR && wp == L'\t') return 0;
    if (message == WM_NCDESTROY) ::RemoveWindowSubclass(hwnd, CategoryKey, id);
    return ::DefSubclassProc(hwnd, message, wp, lp);
}

// 输入原生窗口消息；输出局部处理结果，点击只更改类别掩码并通知原页面重新筛选。
LRESULT CALLBACK EvidenceTimeline::CategoryProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* self = reinterpret_cast<EvidenceTimeline*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        self = static_cast<EvidenceTimeline*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (!self) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_COMMAND:
        if (HIWORD(wp) == BN_CLICKED && LOWORD(wp) > 0 && LOWORD(wp) <= self->categoryButtons_.size()) {
            const auto index = static_cast<std::size_t>(LOWORD(wp) - 1);
            if (self->categoryButtons_[index] != reinterpret_cast<HWND>(lp)) return 0;
            self->enabled_[index] = !self->enabled_[index];
            LightAnalysisIcon::SetChecked(self->categoryButtons_[index], self->enabled_[index]);
            const auto name = self->laneName(index) + (self->enabled_[index] ? L"（显示）" : L"（隐藏）");
            ::SetWindowTextW(self->categoryButtons_[index], name.c_str());
            if (self->filterChanged_) self->filterChanged_();
            return 0;
        }
        break;
    case WM_DRAWITEM:
        if (LightAnalysisIcon::Draw(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp))) return TRUE;
        break;
    case WM_SETFOCUS:
        if (!self->categoryButtons_.empty()) ::SetFocus(self->categoryButtons_.front());
        return 0;
    case WM_SIZE: self->layoutCategoryBar(); return 0;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const auto dc = ::BeginPaint(hwnd, &paint);
        RECT bounds{};
        ::GetClientRect(hwnd, &bounds);
        ::FillRect(dc, &bounds, Ui::AppTheme().panelBrush());
        if (self->categories_.empty()) Ui::DrawTextLine(dc, L"无可筛选类别", bounds, Ui::AppTheme().mutedTextColor,
            Ui::SystemUIFont(), DT_LEFT | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX);
        ::EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_NCDESTROY:
        self->categoryBar_ = self->categoryTooltip_ = nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

void EvidenceTimeline::setVisible(const std::vector<std::size_t>& rows) {
    auto sorted = rows; // 命中集合独立于表格显示顺序。
    std::sort(sorted.begin(), sorted.end());
    if (visible_ == sorted) return;
    visible_ = std::move(sorted);
    // 保留仍有命中点的当前视口；范围缩小到屏幕外时定位首个命中，不留下整页空白。
    RECT rect{};
    ::GetClientRect(hwnd_, &rect);
    const auto isVisible = [&](const Point& point) {
        return std::binary_search(visible_.begin(), visible_.end(), point.record);
    };
    const auto inView = std::find_if(points_.begin(), points_.end(), [&](const Point& point) {
        return point.y >= offset_ && point.y < offset_ + rect.bottom - Scale(58) && isVisible(point);
    });
    if (inView == points_.end()) {
        const auto first = std::find_if(points_.begin(), points_.end(), isVisible);
        scrollTo(first == points_.end() ? 0 : first->y - Scale(24));
    }
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

void EvidenceTimeline::select(std::optional<std::size_t> record, bool reveal) {
    if (selected_ == record && !reveal) return;
    selected_ = record;
    if (reveal && record) {
        const auto it = std::find_if(points_.begin(), points_.end(), [&](const Point& p) { return p.record == *record; });
        if (it != points_.end()) {
            RECT rect{};
            ::GetClientRect(hwnd_, &rect);
            const int y = pointY(*it);
            const int page = (std::max)(1, static_cast<int>(rect.bottom) - Scale(58));
            const int radius = Scale(3); // 点不能恰好落在底边之外，键盘末行同样完整可见。
            if (y - radius < offset_) scrollTo(y - radius);
            else if (y + radius >= offset_ + page) scrollTo(y + radius - page + 1);
        }
    }
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

int EvidenceTimeline::pointY(const Point& point) const {
    return point.y; // 已按各组独立布局，跨域差值从不进入几何计算。
}

int EvidenceTimeline::laneX(std::size_t lane, int width) const {
    const int lanes = static_cast<int>(enabled_.size());
    return Scale(4) + ((width - Scale(8)) * (2 * static_cast<int>(lane) + 1)) / (2 * lanes);
}

void EvidenceTimeline::scrollTo(int offset) {
    RECT rect{};
    ::GetClientRect(hwnd_, &rect);
    const int extent = points_.empty() ? 0 : pointY(points_.back()) + Scale(4); // 为末点保留绘制半径。
    const int page = (std::max)(1, static_cast<int>(rect.bottom) - Scale(58));
    offset_ = (std::clamp)(offset, 0, (std::max)(0, extent - page + 1));
    SCROLLINFO info{ sizeof(info), SIF_RANGE | SIF_PAGE | SIF_POS | SIF_DISABLENOSCROLL, 0, extent,
        static_cast<UINT>(page), offset_, 0 };
    ::SetScrollInfo(hwnd_, SB_VERT, &info, TRUE);
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

void EvidenceTimeline::paint(HDC dc) {
    if (!dc) return;
    const int saved = ::SaveDC(dc); // 原生打印借用调用者DC，绘制后归还其状态。
    RECT rect{};
    ::GetClientRect(hwnd_, &rect);
    auto& theme = Ksword::Ui::AppTheme();
    ::FillRect(dc, &rect, theme.panelBrush());
    const auto label = [&](const std::wstring& text, RECT place, UINT alignment = DT_LEFT) {
        Ksword::Ui::DrawTextLine(dc, text, place, theme.textColor, Ksword::Ui::SystemUIFont(),
            alignment | DT_SINGLELINE | DT_VCENTER | DT_END_ELLIPSIS | DT_NOPREFIX);
    };
    // 顶部入口：点击打开时间范围菜单，与右键菜单相同。
    label(L"时间范围 ▾", { Scale(8), 0, rect.right, Scale(20) });
    if (points_.empty()) {
        label(L"没有带时间的事件", { Scale(8), Scale(24), rect.right, Scale(48) });
    } else {
        label(rangeClock_ ? L"已按时间范围筛选 · 右键可清除" : L"按时间排序 · 右键可选时间范围",
            { Scale(8), Scale(19), rect.right, Scale(39) });
        for (std::size_t lane = 0; lane < enabled_.size(); ++lane) {
            const int x = laneX(lane, rect.right);
            const int half = ((rect.right - Scale(8)) / static_cast<int>(enabled_.size())) / 2;
            label(laneName(lane), { x - half, Scale(39), x + half, Scale(57) }, DT_CENTER);
            RECT line{ x, Scale(58), x + 1, rect.bottom };
            ::FillRect(dc, &line, ::GetSysColorBrush(COLOR_3DLIGHT));
        }
        const int radius = Scale(3);
        const int firstY = Scale(59);
        // 每组有独立标题；未知组按记录顺序排列，分组间距离没有时长含义。
        // 时钟 ID 与来源代次放在事件详情的技术信息里，标题只说明时间怎么读。
        std::size_t qpcGroupCount = 0; // 计时器组总数；多于一个时标题加来源编号以便区分。
        for (const auto& group : groups_) {
            if (group.clock.comparable() && group.clock.domain == L"qpc") ++qpcGroupCount;
        }
        std::size_t qpcGroupIndex = 0; // 当前计时器组的出现序号，从 1 开始。
        for (std::size_t groupIndex = 0; groupIndex < groups_.size(); ++groupIndex) {
            const auto& group = groups_[groupIndex];
            const bool qpcGroup = group.clock.comparable() && group.clock.domain == L"qpc"; // 是否计时器时间组。
            if (qpcGroup) ++qpcGroupIndex; // 不可见的组也要计数，编号才稳定。
            const int y = firstY + group.top - offset_;
            if (y < firstY || y > rect.bottom) continue;
            std::wstring name = EvidenceClockName(group.clock); // 组标题正文。
            if (qpcGroup && qpcGroupCount > 1) {
                name += L"（来源 " + std::to_wstring(qpcGroupIndex) + L"）";
            } else if (group.clock.comparable() && !qpcGroup) {
                // 本地时间组写出第一条事件的时间，便于和表格对照。
                const auto first = std::find_if(points_.begin(), points_.end(),
                    [groupIndex](const Point& point) { return point.group == groupIndex; });
                if (first != points_.end()) name += L" · 从 " + EvidenceTimeValueText(group.clock, first->ticks) + L" 开始";
            }
            label(name, {Scale(4), y, rect.right - Scale(4), y + Scale(20)});
        }
        const auto first = std::lower_bound(points_.begin(), points_.end(), offset_ - radius * 2,
            [&](const Point& point, int y) { return pointY(point) < y; });
        const Point* selected = nullptr;
        for (auto it = first; it != points_.end(); ++it) {
            const int y = firstY + pointY(*it) - offset_;
            if (y - radius > rect.bottom) break;
            if (y < firstY || !std::binary_search(visible_.begin(), visible_.end(), it->record)) continue;
            if (selected_ == it->record) { selected = &*it; continue; }
            const int x = laneX(it->lane, rect.right);
            RECT mark{ x - radius, y - radius, x + radius + 1, y + radius + 1 };
            ::FillRect(dc, &mark, ::GetSysColorBrush(COLOR_BTNSHADOW));
        }
        if (selected) {
            const int y = firstY + pointY(*selected) - offset_;
            const int x = laneX(selected->lane, rect.right);
            RECT mark{ x - radius * 2, y - radius, x + radius * 2 + 1, y + radius + 1 };
            ::FillRect(dc, &mark, theme.accentBrush());
        }
    }
    if (::GetFocus() == hwnd_) ::DrawFocusRect(dc, &rect);
    if (saved) ::RestoreDC(dc, saved);
}

void EvidenceTimeline::click(int x, int y) {
    if (y < Scale(39)) {
        POINT point{x, y}; // 顶部提供可见入口，复用原生菜单，不新增工具窗。
        ::ClientToScreen(hwnd_, &point);
        timeMenu(point);
        return;
    }
    if (y < Scale(58)) return;
    RECT rect{};
    ::GetClientRect(hwnd_, &rect);
    const Point* best = nullptr;
    int bestDistance = Scale(12);
    for (const auto& point : points_) {
        if (!std::binary_search(visible_.begin(), visible_.end(), point.record)) continue;
        const int dy = std::abs(Scale(59) + pointY(point) - offset_ - y);
        const int dx = std::abs(laneX(point.lane, rect.right) - x);
        if (dy + dx < bestDistance) {
            best = &point;
            bestDistance = dy + dx;
        }
    }
    if (best) select_(best->record);
}

void EvidenceTimeline::key(WPARAM keyCode) {
    if (keyCode == VK_PRIOR || keyCode == VK_NEXT) {
        RECT rect{};
        ::GetClientRect(hwnd_, &rect);
        scrollTo(offset_ + (keyCode == VK_NEXT ? rect.bottom : -rect.bottom));
        return;
    }
    if (keyCode != VK_UP && keyCode != VK_DOWN && keyCode != VK_HOME && keyCode != VK_END) return;
    const auto selected = std::find_if(points_.begin(), points_.end(), [&](const Point& p) { return selected_ == p.record; });
    const auto visible = [&](const Point& p) { return std::binary_search(visible_.begin(), visible_.end(), p.record); };
    if (keyCode == VK_UP || keyCode == VK_END) {
        const auto start = keyCode == VK_END || selected == points_.end() ? points_.rbegin() : std::make_reverse_iterator(selected);
        const auto next = std::find_if(start, points_.rend(), visible);
        if (next != points_.rend()) select_(next->record);
    } else {
        const auto start = keyCode == VK_HOME || selected == points_.end() ? points_.begin() : std::next(selected);
        const auto next = std::find_if(start, points_.end(), visible);
        if (next != points_.end()) select_(next->record);
    }
}

LRESULT CALLBACK EvidenceTimeline::WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp) {
    auto* self = reinterpret_cast<EvidenceTimeline*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        self = static_cast<EvidenceTimeline*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->hwnd_ = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (!self) return ::DefWindowProcW(hwnd, message, wp, lp);
    switch (message) {
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const HDC dc = ::BeginPaint(hwnd, &paint);
        self->paint(dc);
        ::EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_PRINTCLIENT: self->paint(reinterpret_cast<HDC>(wp)); return 0;
    case WM_SIZE: self->scrollTo(self->offset_); return 0;
    case WM_SETFOCUS: case WM_KILLFOCUS: ::InvalidateRect(hwnd, nullptr, FALSE); return 0;
    case WM_GETDLGCODE: return DLGC_WANTARROWS;
    case WM_KEYDOWN: self->key(wp); return 0;
    case WM_CONTEXTMENU: {
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)}; // Shift+F10 与右键走同一范围动作。
        if (point.x == -1 && point.y == -1) {
            point = {Scale(8), Scale(20)};
            ::ClientToScreen(hwnd, &point);
        }
        self->timeMenu(point);
        return 0;
    }
    case WM_LBUTTONDOWN:
        ::SetFocus(hwnd);
        self->click(GET_X_LPARAM(lp), GET_Y_LPARAM(lp));
        return 0;
    case WM_MOUSEWHEEL: {
        const int delta = self->wheelRemainder_ + GET_WHEEL_DELTA_WPARAM(wp);
        self->wheelRemainder_ = static_cast<short>(delta % WHEEL_DELTA);
        self->scrollTo(self->offset_ - delta / WHEEL_DELTA * Scale(56));
        return 0;
    }
    case WM_VSCROLL: {
        SCROLLINFO info{ sizeof(info), SIF_ALL };
        ::GetScrollInfo(hwnd, SB_VERT, &info);
        int next = info.nPos;
        switch (LOWORD(wp)) {
        case SB_TOP: next = 0; break;
        case SB_BOTTOM: next = info.nMax; break;
        case SB_LINEUP: next -= Scale(18); break;
        case SB_LINEDOWN: next += Scale(18); break;
        case SB_PAGEUP: next -= static_cast<int>(info.nPage); break;
        case SB_PAGEDOWN: next += static_cast<int>(info.nPage); break;
        case SB_THUMBTRACK: case SB_THUMBPOSITION: next = info.nTrackPos; break;
        }
        self->scrollTo(next);
        return 0;
    }
    case WM_NCDESTROY:
        self->hwnd_ = nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace Ksword::Features::BehaviorAnalysis
