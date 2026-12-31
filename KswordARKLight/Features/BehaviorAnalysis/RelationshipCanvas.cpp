#include "RelationshipCanvas.h"
#include "LightNativeControlToolbar.h"

#include "../../Ui/Controls.h"
#include "../../Ui/Dpi.h"
#include "../../Ui/Theme.h"

#include <windowsx.h>
#include <algorithm>
#include <cmath>
#include <iterator>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {
namespace {

constexpr wchar_t kCanvasClass[] = L"KswordARKLight.RelationshipCanvas";
constexpr double kNodeWidth = 360; // 长身份摘要在节点内换行，完整内容保留tooltip。
constexpr double kColumnStep = 408; // 列间留出连线空间，不压缩原节点文字。
constexpr double kRowGap = 20; // 相邻关系节点保持独立命中范围。
constexpr double kMinScale = 0.01, kMaxScale = 4; // 与两端关系画布一致，倍率范围为1%至400%。
constexpr int kZoomOut = 1, kZoomIn = 2; // 画布内局部ID，不改变页面原动作ID。

// 读取原树自持文字；缓冲区按需增长，避免固定短数组截断真实身份。
std::wstring NodeText(HWND tree, HTREEITEM item)
{
    std::wstring text(256, L'\0');
    for (;;)
    {
        TVITEMW value{};
        value.mask = TVIF_TEXT;
        value.hItem = item;
        value.pszText = text.data();
        value.cchTextMax = static_cast<int>(text.size());
        if (!TreeView_GetItem(tree, &value))
        {
            return {};
        }
        const auto length = std::char_traits<wchar_t>::length(text.c_str());
        if (length + 1 < text.size())
        {
            text.resize(length);
            return text;
        }
        text.resize(text.size() * 2, L'\0');
    }
}

// 按共享系统字体测量世界节点自然高度；长摘要仍可从tooltip完整读取。
double NodeHeight(const std::wstring& label, HDC dc)
{
    RECT text{0, 0, Ui::Scale(static_cast<int>(kNodeWidth - 24)), 0};
    ::DrawTextW(dc, label.c_str(), static_cast<int>(label.size()), &text,
        DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
    const double dpi = static_cast<double>(Ui::CurrentDpi()) / Ui::kBaseDpi;
    return (std::clamp)(text.bottom / dpi + 20, 48.0, 112.0);
}

} // namespace

bool RelationshipCanvas::Create(HWND parent, int id, HWND sourceTree, std::function<void()> activate,
    std::function<void(POINT)> contextMenu, std::function<void(int)> scaleChanged)
{
    tree_ = sourceTree;
    activate_ = std::move(activate);
    contextMenu_ = std::move(contextMenu);
    scaleChanged_ = std::move(scaleChanged);
    PublishScale();
    const auto instance = reinterpret_cast<HINSTANCE>(::GetWindowLongPtrW(parent, GWLP_HINSTANCE));
    WNDCLASSW type{};
    type.style = CS_DBLCLKS;
    type.lpfnWndProc = WindowProc;
    type.hInstance = instance;
    type.hCursor = ::LoadCursorW(nullptr, IDC_ARROW);
    type.lpszClassName = kCanvasClass;
    if (!::RegisterClassW(&type) && ::GetLastError() != ERROR_CLASS_ALREADY_EXISTS)
    {
        return false;
    }
    if (!::CreateWindowExW(WS_EX_CONTROLPARENT, kCanvasClass, L"已发布关系画布", WS_CHILD | WS_TABSTOP | WS_CLIPCHILDREN,
        0, 0, 0, 0, parent, reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)), instance, this))
    {
        return false;
    }
    tooltip_ = ::CreateWindowExW(WS_EX_TOPMOST, TOOLTIPS_CLASSW, nullptr,
        WS_POPUP | TTS_ALWAYSTIP | TTS_NOPREFIX, 0, 0, 0, 0, hwnd_, nullptr, instance, nullptr);
    if (tooltip_)
    {
        TOOLINFOW tool{sizeof(tool)};
        tool.uFlags = TTF_SUBCLASS;
        tool.hwnd = hwnd_;
        tool.uId = 1;
        ::GetClientRect(hwnd_, &tool.rect);
        tool.lpszText = LPSTR_TEXTCALLBACKW;
        ::SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
        ::SendMessageW(tooltip_, TTM_SETMAXTIPWIDTH, 0, Ui::Scale(640));
    }
    return true;
}

bool RelationshipCanvas::AttachViewControls(HWND fit, HWND actualSize) {
    // 输入仍是原页面的真实动作，重设父级不复制控制handler或对象身份。
    fit_ = fit;
    actualSize_ = actualSize;
    if (!fit_ || !actualSize_ || !LightAnalysisIcon::Install(fit_, L"\uE9A6")) return false;
    for (const HWND button : {fit_, actualSize_}) {
        ::SetLastError(ERROR_SUCCESS);
        if (!::SetParent(button, hwnd_) && ::GetLastError() != ERROR_SUCCESS) return false;
    }
    zoomOut_ = LightAnalysisIcon::Create(hwnd_, kZoomOut, L"缩小关系图", L"\uE71F");
    zoomIn_ = LightAnalysisIcon::Create(hwnd_, kZoomIn, L"放大关系图", L"\uE8A3");
    if (!zoomOut_ || !zoomIn_) return false;
    if (tooltip_) {
        for (const auto& [button, text] : {std::pair{zoomOut_, L"缩小关系图，保留当前视图中心及选区。"},
            std::pair{zoomIn_, L"放大关系图，保留当前视图中心及选区。"}}) {
            TOOLINFOW tool{sizeof(tool)};
            tool.uFlags = TTF_IDISHWND | TTF_SUBCLASS;
            tool.hwnd = hwnd_;
            tool.uId = reinterpret_cast<UINT_PTR>(button);
            tool.lpszText = const_cast<wchar_t*>(text);
            ::SendMessageW(tooltip_, TTM_ADDTOOLW, 0, reinterpret_cast<LPARAM>(&tool));
        }
    }
    LayoutViewControls();
    return true;
}

// 输入画布客户区；输出右上角工具位置，不改节点坐标、选区或原树身份。
void RelationshipCanvas::LayoutViewControls() {
    if (!fit_) return;
    RECT bounds{};
    ::GetClientRect(hwnd_, &bounds);
    const int size = Ui::Scale(28), gap = Ui::Scale(4), inset = Ui::Scale(6), percent = Ui::Scale(64);
    // 仅工具组覆盖自己的右上角，缩放/适屏会为顶部操作留出内容空间。
    int x = (std::max)(inset, static_cast<int>(bounds.right) - inset - 3 * size - percent - 3 * gap);
    for (const HWND button : {zoomOut_, actualSize_, zoomIn_, fit_}) {
        const int width = button == actualSize_ ? percent : size;
        ::SetWindowPos(button, HWND_TOP, x, inset, width, size, SWP_NOACTIVATE);
        x += width + gap;
    }
}

std::size_t RelationshipCanvas::Project(HTREEITEM item, std::optional<std::size_t> parent,
    int depth, double& nextY, HDC dc)
{
    const auto index = nodes_.size();
    Node node;
    node.item = item;
    node.parent = parent;
    node.label = NodeText(tree_, item);
    node.x = depth * kColumnStep;
    node.width = kNodeWidth;
    node.height = NodeHeight(node.label, dc);
    nodes_.push_back(std::move(node));
    const double firstY = nextY;
    for (auto child = TreeView_GetChild(tree_, item); child; child = TreeView_GetNextSibling(tree_, child))
    {
        Project(child, index, depth + 1, nextY, dc);
    }
    // 父节点与全部子节点共用一个纵向区段，不依赖隐藏树的展开或滚动位置。
    nextY = (std::max)(nextY, firstY + nodes_[index].height + kRowGap);
    nodes_[index].y = (firstY + nextY - kRowGap - nodes_[index].height) / 2;
    extentX_ = (std::max)(extentX_, nodes_[index].x + nodes_[index].width);
    extentY_ = (std::max)(extentY_, nextY - kRowGap);
    return index;
}

void RelationshipCanvas::Publish(bool sameScope)
{
    if (!sameScope && dragging_ && ::GetCapture() == hwnd_)
    {
        ::ReleaseCapture();
    }
    if (!sameScope)
    {
        dragging_ = false;
    }
    nodes_.clear();
    selected_.clear(); // 原树节点可能整体重建，不把旧索引绑定到新身份。
    hover_.reset();
    extentX_ = 0;
    extentY_ = 0;
    if (tooltip_)
    {
        ::SendMessageW(tooltip_, TTM_POP, 0, 0);
    }
    const HDC dc = ::GetDC(hwnd_);
    if (dc)
    {
        const auto oldFont = ::SelectObject(dc, Ui::SystemUIFont());
        double nextY = 0;
        for (auto root = TreeView_GetRoot(tree_); root; root = TreeView_GetNextSibling(tree_, root))
        {
            Project(root, std::nullopt, 0, nextY, dc);
            nextY += kRowGap;
        }
        ::SelectObject(dc, oldFont);
        ::ReleaseDC(hwnd_, dc);
    }
    SelectionChanged(); // 新发布仅恢复原树当前对象，不继承失效的旧节点索引。
    if (!sameScope || fitPending_)
    {
        Fit();
    }
    else
    {
        ::InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void RelationshipCanvas::SelectionChanged()
{
    if (!selecting_)
    {
        selected_.clear();
        const auto current = TreeView_GetSelection(tree_);
        for (std::size_t index = 0; index < nodes_.size(); ++index)
        {
            if (current && nodes_[index].item == current)
            {
                selected_.insert(index);
            }
        }
    }
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

void RelationshipCanvas::PublishReferences(const std::vector<std::wstring>& labels)
{
    if (labels.size() == nodes_.size() && std::equal(labels.begin(), labels.end(), nodes_.begin(),
        [](const std::wstring& label, const Node& node) { return !node.item && label == node.label; }))
    {
        return;
    }
    nodes_.clear();
    selected_.clear();
    hover_.reset();
    extentX_ = 0;
    extentY_ = 0;
    if (tooltip_)
    {
        ::SendMessageW(tooltip_, TTM_POP, 0, 0);
    }
    const HDC dc = ::GetDC(hwnd_);
    if (!dc)
    {
        ::InvalidateRect(hwnd_, nullptr, FALSE);
        return;
    }
    const auto oldFont = ::SelectObject(dc, Ui::SystemUIFont());
    double nextY = 0;
    for (std::size_t index = 0; index < labels.size(); ++index)
    {
        Node node;
        node.parent = index ? std::optional<std::size_t>{0} : std::nullopt;
        node.label = labels[index];
        node.x = index ? kColumnStep : 0;
        node.y = index ? nextY : 0;
        node.width = kNodeWidth;
        node.height = NodeHeight(node.label, dc);
        if (index)
        {
            nextY += node.height + kRowGap;
        }
        extentX_ = (std::max)(extentX_, node.x + node.width);
        extentY_ = (std::max)(extentY_, node.y + node.height);
        nodes_.push_back(std::move(node));
    }
    ::SelectObject(dc, oldFont);
    ::ReleaseDC(hwnd_, dc);
    if (fitPending_)
    {
        Fit();
    }
    else
    {
        ::InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

void RelationshipCanvas::Fit()
{
    fitPending_ = true;
    RECT client{};
    ::GetClientRect(hwnd_, &client);
    if (client.right <= 0 || client.bottom <= 0)
    {
        return;
    }
    const double dpi = static_cast<double>(Ui::CurrentDpi()) / Ui::kBaseDpi;
    const double inset = Ui::Scale(16);
    const double width = (std::max)(1.0, client.right - 2 * inset);
    const double chrome = fit_ ? Ui::Scale(40) : 0;
    const double height = (std::max)(1.0, client.bottom - 2 * inset - chrome);
    scale_ = nodes_.empty() ? 1 : (std::clamp)((std::min)(width / (extentX_ * dpi),
        height / (extentY_ * dpi)), kMinScale, 1.0);
    panX_ = (client.right - extentX_ * dpi * scale_) / 2;
    panY_ = chrome + (client.bottom - chrome - extentY_ * dpi * scale_) / 2;
    fitPending_ = nodes_.empty(); // 空关系之后首次发布才适应；已有关系刷新不再回跳。
    PublishScale();
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

void RelationshipCanvas::ActualSize()
{
    RECT client{};
    ::GetClientRect(hwnd_, &client);
    Zoom(1, {client.right / 2, client.bottom / 2});
}

void RelationshipCanvas::Zoom(double scale, POINT anchor)
{
    const double next = (std::clamp)(scale, kMinScale, kMaxScale);
    const double ratio = next / scale_;
    panX_ = anchor.x - (anchor.x - panX_) * ratio;
    panY_ = anchor.y - (anchor.y - panY_) * ratio;
    scale_ = next;
    fitPending_ = false;
    PublishScale();
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

void RelationshipCanvas::PublishScale()
{
    const int percent = static_cast<int>(std::lround(scale_ * 100));
    if (scaleChanged_ && percent != displayedPercent_)
    {
        displayedPercent_ = percent;
        scaleChanged_(percent);
    }
}

RECT RelationshipCanvas::Bounds(const Node& node) const
{
    const double factor = scale_ * static_cast<double>(Ui::CurrentDpi()) / Ui::kBaseDpi;
    return {static_cast<LONG>(std::lround(panX_ + node.x * factor)),
        static_cast<LONG>(std::lround(panY_ + node.y * factor)),
        static_cast<LONG>(std::lround(panX_ + (node.x + node.width) * factor)),
        static_cast<LONG>(std::lround(panY_ + (node.y + node.height) * factor))};
}

std::optional<std::size_t> RelationshipCanvas::Hit(POINT point) const
{
    for (std::size_t index = 0; index < nodes_.size(); ++index)
    {
        const auto bounds = Bounds(nodes_[index]);
        if (::PtInRect(&bounds, point))
        {
            return index;
        }
    }
    return std::nullopt;
}

void RelationshipCanvas::Select(std::size_t index, bool toggle, bool preserve)
{
    if (index >= nodes_.size())
    {
        return;
    }
    if (!toggle && !preserve)
    {
        selected_.clear();
    }
    if (toggle && selected_.contains(index))
    {
        selected_.erase(index);
    }
    else
    {
        selected_.insert(index);
    }
    // 同步通知只刷新详情和当前动作对象，不反向覆盖本次画布选区。
    selecting_ = true;
    if (nodes_[index].item)
    {
        TreeView_SelectItem(tree_, nodes_[index].item);
    }
    selecting_ = false;
    ::InvalidateRect(hwnd_, nullptr, FALSE);
}

void RelationshipCanvas::Hover(POINT point)
{
    const auto next = Hit(point);
    if (next == hover_)
    {
        return;
    }
    hover_ = next;
    if (tooltip_)
    {
        ::SendMessageW(tooltip_, TTM_POP, 0, 0);
    }
}

void RelationshipCanvas::Paint(HDC target)
{
    if (!target) return;
    RECT client{};
    ::GetClientRect(hwnd_, &client);
    auto& theme = Ui::AppTheme();
    const HDC buffer = ::CreateCompatibleDC(target);
    const HBITMAP bitmap = ::CreateCompatibleBitmap(target, (std::max)(1L, client.right), (std::max)(1L, client.bottom));
    const HDC dc = buffer && bitmap ? buffer : target;
    HGDIOBJ oldBitmap = nullptr;
    if (dc == buffer)
    {
        oldBitmap = ::SelectObject(dc, bitmap);
    }
    ::FillRect(dc, &client, theme.panelBrush());
    const int saved = ::SaveDC(dc);
    ::IntersectClipRect(dc, 0, 0, client.right, client.bottom);
    const auto oldPen = ::SelectObject(dc, theme.borderPen());
    for (const auto& node : nodes_)
    {
        if (!node.parent)
        {
            continue;
        }
        const auto parent = Bounds(nodes_[*node.parent]);
        const auto child = Bounds(node);
        const int middle = (parent.right + child.left) / 2;
        const POINT edge[]{{parent.right, (parent.top + parent.bottom) / 2},
            {middle, (parent.top + parent.bottom) / 2},
            {middle, (child.top + child.bottom) / 2}, {child.left, (child.top + child.bottom) / 2}};
        ::Polyline(dc, edge, static_cast<int>(std::size(edge)));
    }
    ::SelectObject(dc, oldPen);
    LOGFONTW font{};
    ::GetObjectW(Ui::SystemUIFont(), sizeof(font), &font);
    font.lfHeight = static_cast<LONG>(std::lround(font.lfHeight * scale_));
    const HFONT scaledFont = ::CreateFontIndirectW(&font);
    for (const auto& node : nodes_)
    {
        auto bounds = Bounds(node);
        RECT visible{};
        if (!::IntersectRect(&visible, &bounds, &client))
        {
            continue;
        }
        const bool active = selected_.contains(static_cast<std::size_t>(&node - nodes_.data()));
        ::FillRect(dc, &bounds, active ? theme.accentBrush() : theme.windowBrush());
        if (active)
        {
            ::FrameRect(dc, &bounds, theme.accentBrush());
        }
        // 极小倍率只绘节点结构，避免GDI把零高度字体回退为默认大字。
        if (scale_ >= 0.18)
        {
            const int inset = (std::max)(1, static_cast<int>(std::lround(Ui::Scale(10) * scale_)));
            ::InflateRect(&bounds, -inset, -inset);
            Ui::DrawTextLine(dc, node.label, bounds, active ? theme.accentTextColor() : theme.textColor,
                scaledFont ? scaledFont : Ui::SystemUIFont(), DT_WORDBREAK | DT_END_ELLIPSIS | DT_NOPREFIX);
        }
    }
    if (scaledFont)
    {
        ::DeleteObject(scaledFont);
    }
    if (nodes_.empty())
    {
        Ui::DrawTextLine(dc, L"当前没有已发布关系", client, theme.mutedTextColor,
            Ui::SystemUIFont(), DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    }
    if (keyboardFocus_ && ::GetFocus() == hwnd_)
    {
        RECT focus = client;
        ::InflateRect(&focus, -2, -2);
        ::DrawFocusRect(dc, &focus);
    }
    ::RestoreDC(dc, saved);
    if (dc == buffer)
    {
        ::BitBlt(target, 0, 0, client.right, client.bottom, dc, 0, 0, SRCCOPY);
        ::SelectObject(dc, oldBitmap);
    }
    if (bitmap)
    {
        ::DeleteObject(bitmap);
    }
    if (buffer)
    {
        ::DeleteDC(buffer);
    }
}

void RelationshipCanvas::Key(WPARAM key)
{
    if (key == 'A' && (::GetKeyState(VK_CONTROL) & 0x8000))
    {
        for (std::size_t index = 0; index < nodes_.size(); ++index)
        {
            selected_.insert(index);
        }
        ::InvalidateRect(hwnd_, nullptr, FALSE);
        return; // 焦点内全选仅改变画布，不扩展为批量暂停或控制。
    }
    const auto selected = TreeView_GetSelection(tree_);
    const auto found = std::find_if(nodes_.begin(), nodes_.end(),
        [selected](const Node& node) { return node.item == selected; });
    auto index = found == nodes_.end() ? std::size_t{0} : static_cast<std::size_t>(found - nodes_.begin());
    if (key == VK_RETURN)
    {
        if (activate_)
        {
            activate_();
        }
        return;
    }
    if (nodes_.empty())
    {
        return;
    }
    switch (key)
    {
    case VK_HOME: index = 0; break;
    case VK_END: index = nodes_.size() - 1; break;
    case VK_UP: index = index ? index - 1 : 0; break;
    case VK_DOWN: index = (std::min)(index + 1, nodes_.size() - 1); break;
    case VK_LEFT: index = nodes_[index].parent.value_or(index); break;
    case VK_RIGHT:
        if (index + 1 < nodes_.size() && nodes_[index + 1].parent == index)
        {
            ++index;
        }
        break;
    default: return;
    }
    Select(index);
    // 显式键盘导航才揭示屏外节点，归档刷新及鼠标选中不自动改变用户视角。
    const auto bounds = Bounds(nodes_[index]);
    RECT client{};
    ::GetClientRect(hwnd_, &client);
    const int inset = Ui::Scale(8);
    if (bounds.left < inset || bounds.right > client.right - inset ||
        bounds.top < inset || bounds.bottom > client.bottom - inset)
    {
        panX_ += (client.right - bounds.left - bounds.right) / 2.0;
        panY_ += (client.bottom - bounds.top - bounds.bottom) / 2.0;
        fitPending_ = false;
        ::InvalidateRect(hwnd_, nullptr, FALSE);
    }
}

LRESULT CALLBACK RelationshipCanvas::WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp)
{
    auto* self = reinterpret_cast<RelationshipCanvas*>(::GetWindowLongPtrW(hwnd, GWLP_USERDATA));
    if (message == WM_NCCREATE)
    {
        self = static_cast<RelationshipCanvas*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        self->hwnd_ = hwnd;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(self));
    }
    if (!self)
    {
        return ::DefWindowProcW(hwnd, message, wp, lp);
    }
    switch (message)
    {
    case WM_DRAWITEM:
        if (LightAnalysisIcon::Draw(*reinterpret_cast<const DRAWITEMSTRUCT*>(lp))) return TRUE;
        break;
    case WM_COMMAND:
        if (HIWORD(wp) == BN_CLICKED) {
            const HWND button = reinterpret_cast<HWND>(lp);
            if (button == self->zoomOut_ || button == self->zoomIn_) {
                RECT bounds{};
                ::GetClientRect(hwnd, &bounds);
                self->Zoom(self->scale_ * (button == self->zoomIn_ ? 1.2 : 1 / 1.2),
                    {bounds.right / 2, bounds.bottom / 2});
                return 0;
            }
            // 原适屏和恢复100%命令沿原页面处理，不借图选区更换业务对象。
            if (button == self->fit_ || button == self->actualSize_)
                return ::SendMessageW(::GetParent(hwnd), WM_COMMAND, wp, lp);
        }
        break;
    case WM_ERASEBKGND: return 1;
    case WM_PAINT: {
        PAINTSTRUCT paint{};
        const HDC dc = ::BeginPaint(hwnd, &paint);
        self->Paint(dc);
        ::EndPaint(hwnd, &paint);
        return 0;
    }
    case WM_PRINTCLIENT:
        self->Paint(reinterpret_cast<HDC>(wp));
        return 0;
    case WM_SETFONT:
    case WM_THEMECHANGED:
    case WM_SYSCOLORCHANGE:
        ::InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_SIZE:
        self->LayoutViewControls();
        if (self->tooltip_)
        {
            TOOLINFOW tool{sizeof(tool)};
            tool.hwnd = hwnd;
            tool.uId = 1;
            ::GetClientRect(hwnd, &tool.rect);
            ::SendMessageW(self->tooltip_, TTM_NEWTOOLRECTW, 0, reinterpret_cast<LPARAM>(&tool));
        }
        if (self->fitPending_)
        {
            self->Fit();
        }
        else
        {
            // 缩窄、放大都重画完整视口；保留已选节点、用户倍率和平移。
            ::InvalidateRect(hwnd, nullptr, FALSE);
        }
        return 0;
    case WM_SETFOCUS:
        self->keyboardFocus_ = (::GetKeyState(VK_LBUTTON) & 0x8000) == 0 &&
            (::GetKeyState(VK_MBUTTON) & 0x8000) == 0;
        [[fallthrough]];
    case WM_KILLFOCUS:
        ::InvalidateRect(hwnd, nullptr, FALSE);
        return 0;
    case WM_GETDLGCODE: return DLGC_WANTARROWS | DLGC_WANTCHARS;
    case WM_KEYDOWN:
        self->keyboardFocus_ = true;
        if (wp == VK_APPS || (wp == VK_F10 && (::GetKeyState(VK_SHIFT) & 0x8000)))
        {
            ::SendMessageW(hwnd, WM_CONTEXTMENU, reinterpret_cast<WPARAM>(hwnd), MAKELPARAM(-1, -1));
            return 0;
        }
        self->Key(wp);
        return 0;
    case WM_LBUTTONDOWN:
    case WM_MBUTTONDOWN:
    {
        ::SetFocus(hwnd);
        self->keyboardFocus_ = false;
        const POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        const auto hit = self->Hit(point);
        if (message == WM_LBUTTONDOWN && hit)
        {
            self->Select(*hit, (wp & MK_CONTROL) != 0);
        }
        else
        {
            self->dragging_ = true;
            self->dragButton_ = message;
            self->dragPoint_ = point;
            self->fitPending_ = false;
            ::SetCapture(hwnd);
            ::SetCursor(::LoadCursorW(nullptr, IDC_SIZEALL));
        }
        return 0;
    }
    case WM_LBUTTONDBLCLK:
    {
        const auto hit = self->Hit({GET_X_LPARAM(lp), GET_Y_LPARAM(lp)});
        if (hit)
        {
            // Ctrl首击已切换选区，双击的第二条消息不能把刚取消的节点重新加入。
            if ((wp & MK_CONTROL) == 0)
            {
                self->Select(*hit);
            }
            if (self->activate_)
            {
                self->activate_();
            }
        }
        return 0;
    }
    case WM_MOUSEMOVE:
    {
        const POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        if (self->dragging_)
        {
            self->panX_ += point.x - self->dragPoint_.x;
            self->panY_ += point.y - self->dragPoint_.y;
            self->dragPoint_ = point;
            ::InvalidateRect(hwnd, nullptr, FALSE);
        }
        else
        {
            self->Hover(point);
        }
        return 0;
    }
    case WM_LBUTTONUP:
    case WM_MBUTTONUP:
        if (self->dragging_ && ((message == WM_LBUTTONUP && self->dragButton_ == WM_LBUTTONDOWN) ||
            (message == WM_MBUTTONUP && self->dragButton_ == WM_MBUTTONDOWN)))
        {
            ::ReleaseCapture();
        }
        return 0;
    case WM_CANCELMODE:
        if (::GetCapture() == hwnd)
        {
            ::ReleaseCapture();
        }
        [[fallthrough]];
    case WM_CAPTURECHANGED:
        self->dragging_ = false;
        return 0;
    case WM_SETCURSOR:
        if (self->dragging_)
        {
            ::SetCursor(::LoadCursorW(nullptr, IDC_SIZEALL));
            return TRUE;
        }
        break;
    case WM_MOUSEWHEEL:
    {
        POINT anchor{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        ::ScreenToClient(hwnd, &anchor);
        self->Zoom(self->scale_ * std::pow(1.2, GET_WHEEL_DELTA_WPARAM(wp) / 120.0), anchor);
        return 0;
    }
    case WM_CONTEXTMENU:
    {
        POINT point{GET_X_LPARAM(lp), GET_Y_LPARAM(lp)};
        if (point.x == -1 && point.y == -1)
        {
            const auto selected = TreeView_GetSelection(self->tree_);
            const auto node = std::find_if(self->nodes_.begin(), self->nodes_.end(),
                [selected](const Node& value) { return value.item == selected; });
            if (node == self->nodes_.end())
            {
                return 0;
            }
            const auto bounds = self->Bounds(*node);
            RECT client{};
            ::GetClientRect(hwnd, &client);
            point = {(std::clamp)(bounds.left, 0L, (std::max)(0L, client.right - 1)),
                (std::clamp)(bounds.bottom, 0L, (std::max)(0L, client.bottom - 1))};
        }
        else
        {
            ::ScreenToClient(hwnd, &point);
            const auto hit = self->Hit(point);
            if (!hit)
            {
                return 0;
            }
            self->Select(*hit, false, self->selected_.contains(*hit));
        }
        ::ClientToScreen(hwnd, &point);
        if (self->contextMenu_)
        {
            self->contextMenu_(point);
        }
        return 0;
    }
    case WM_NOTIFY:
        if (reinterpret_cast<const NMHDR*>(lp)->hwndFrom == self->tooltip_ &&
            reinterpret_cast<const NMHDR*>(lp)->code == TTN_GETDISPINFOW)
        {
            self->tip_ = self->hover_ ? self->nodes_[*self->hover_].label :
                L"左键拖动空白或中键拖动以平移；滚轮围绕鼠标缩放。";
            reinterpret_cast<NMTTDISPINFOW*>(lp)->lpszText = self->tip_.data();
            return 0;
        }
        break;
    case WM_NCDESTROY:
        self->hwnd_ = nullptr;
        self->tooltip_ = nullptr;
        ::SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
        break;
    }
    return ::DefWindowProcW(hwnd, message, wp, lp);
}

} // namespace Ksword::Features::BehaviorAnalysis
