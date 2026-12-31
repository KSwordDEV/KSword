#pragma once

#include "../../Core/Win32Lean.h"

#include <commctrl.h>
#include <functional>
#include <optional>
#include <set>
#include <string>
#include <vector>

namespace Ksword::Features::BehaviorAnalysis {

// 已发布关系树的只读画布投影；原树继续拥有节点身份、选择和业务动作。
class RelationshipCanvas final {
public:
    // 创建原生专业视口；回调只接入页面已有的定位及菜单路径。
    bool Create(HWND parent, int id, HWND sourceTree, std::function<void()> activate,
        std::function<void(POINT)> contextMenu, std::function<void(int)> scaleChanged);
    // 原树完成发布后调用；相同采样保留用户平移和倍率，新采样首次适应关系。
    void Publish(bool sameScope);
    // 原树为空时展示原事件自带引用，保持原页面的证据引用回退也可平移缩放。
    void PublishReferences(const std::vector<std::wstring>& labels);
    // 原树选择变化后刷新强调，不更改视角或重新投影业务数据。
    void SelectionChanged();
    // 按当前全部已发布关系边界适应视口；不读取归档或现场对象。
    void Fit();
    // 在视口中心恢复100%，保留该中心所对应的关系位置。
    void ActualSize();
    // 输入页面原有适屏/倍率按钮；移到画布内，命令仍交原页面处理。
    bool AttachViewControls(HWND fit, HWND actualSize);
    HWND zoomOutButton() const noexcept { return zoomOut_; }
    HWND zoomInButton() const noexcept { return zoomIn_; }
    // 父页面负责布局、可见性及键盘遍历，画布随父窗口销毁。
    HWND hwnd() const noexcept { return hwnd_; }

private:
    struct Node {
        HTREEITEM item = nullptr; // 当前发布代次的原树句柄，不跨Publish沿用。
        std::optional<std::size_t> parent; // 本次投影内的父节点编号。
        std::wstring label; // 原树完整文字，只用于绘制和tooltip。
        double x = 0, y = 0; // 96DPI逻辑世界坐标，与设备像素分开。
        double width = 0, height = 0; // 使用现有系统字体测量的节点尺寸。
        int kind = 2; // 节点类型（RelationNodeKind 的数值：0 分组、1 进程/线程、2 记录、3 规则命中），决定左侧色条颜色。
    };

    // 递归复制原树父子结构并按叶子分行；不推断新的传播关系。
    std::size_t Project(HTREEITEM item, std::optional<std::size_t> parent,
        int depth, double& nextY, HDC dc);
    // 世界坐标统一转换为视口像素，绘制和命中使用同一变换。
    RECT Bounds(const Node& node) const;
    // 输入客户区位置，返回本发布代次命中的原节点。
    std::optional<std::size_t> Hit(POINT point) const;
    // 多选只属于画布；当前动作对象仍通过原树单选回写及原身份检查。
    void Select(std::size_t index, bool toggle = false, bool preserve = false);
    // 以指定客户区锚点改变倍率，保持鼠标下世界位置不动。
    void Zoom(double scale, POINT anchor);
    // 向页面发布当前整数百分比，比例按钮及点击语义继续由页面拥有。
    void PublishScale();
    void LayoutViewControls(); // 缩放工具固定于视口右上，不随世界坐标平移。
    // 普通重绘与原生打印共用当前客户区和同一视角，不改变关系或选择。
    void Paint(HDC target);
    // 更新命中节点完整说明，tooltip文字由画布状态拥有。
    void Hover(POINT point);
    // 键盘只处理画布导航和原有节点激活，不登记全局快捷键。
    void Key(WPARAM key);
    // 在左下角绘制图例（节点颜色与连线含义），记录其位置供点击折叠；不随平移缩放移动。
    void PaintLegend(HDC dc, const RECT& client);
    // 多选时在左上角写明选中数量与操作范围（右键菜单只作用于当前节点）。
    void PaintSelectionNote(HDC dc, const RECT& client);
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp);

    HWND hwnd_ = nullptr, tree_ = nullptr, tooltip_ = nullptr; // 窗口均由原生父子生命周期管理。
    HWND zoomOut_ = nullptr, zoomIn_ = nullptr, fit_ = nullptr, actualSize_ = nullptr;
    int displayedPercent_ = 0; // 已显示整数百分比，避免相同倍率重复设置文字。
    std::vector<Node> nodes_; // 仅当前原树快照，不保存目标进程或控制器。
    std::set<std::size_t> selected_; // 可跨链路增选；仅本次发布代次有效。
    bool selecting_ = false; // 原树同步通知不能清空正在更新的画布多选。
    std::function<void()> activate_; // 既有证据定位入口。
    std::function<void(POINT)> contextMenu_; // 既有右键菜单入口，传入真实屏幕位置。
    std::function<void(int)> scaleChanged_; // 页面比例变化回调，不借用具体按钮句柄。
    std::wstring tip_; // tooltip借用本成员，更新时保持有效。
    std::optional<std::size_t> hover_; // 当前提示节点，不跨发布保留。
    double scale_ = 1, panX_ = 0, panY_ = 0; // 倍率及客户区像素平移量。
    double extentX_ = 0, extentY_ = 0; // 全部已发布关系的世界边界。
    bool fitPending_ = true, dragging_ = false, keyboardFocus_ = false; // 仅首次有效尺寸/关系就绪前等待适应。
    UINT dragButton_ = 0; // 区分空白左键与中键，防止其它松键提前结束平移。
    POINT dragPoint_{}; // 上一条拖动消息的客户区坐标。
    bool legendCollapsed_ = false; // 图例是否折叠为一个小标签；点击图例切换。
    RECT legendRect_{}; // 最近一次绘制的图例位置（客户区坐标），用于点击命中；未绘制时为空矩形。
};

} // namespace Ksword::Features::BehaviorAnalysis
