#pragma once

#include "BehaviorAnalysisPropagationGraph.h"

#include <functional>
#include <optional>

class QMenu;
class QWidget;

namespace ks::behavior_analysis
{
    // 节点右键菜单的冻结输入：打开菜单时一次取齐，菜单项触发时不再读取图元。
    struct PropagationNodeMenuRequest
    {
        PropagationObjectContext context; // 右键的节点、采样快照和来源。
        PropagationObjectCapabilities capabilities; // 打开菜单时监控会话给出的动作资格与原因。
        int selectedObjects = 1; // 右键节点所在选区内的对象数量；大于 1 时单目标操作全部禁用。
        bool canLocate = false; // 节点带有可定位的事件来源。
        std::optional<ObjectMenuRef> evidence; // 可选：已核验的同采样对象，用于“对象证据”子菜单。
    };

    // 节点菜单各项的执行入口；全部在菜单关闭后的下一轮事件循环调用。
    struct PropagationNodeMenuHandlers
    {
        std::function<void()> locate; // 定位到事件并回到主窗口。
        std::function<void(PropagationObjectAction)> execute; // 交给图再次核对监控会话后执行。
        std::function<void(QMenu*, const ObjectMenuRef&)> populateEvidence; // 可选：填充对象证据子菜单。
        std::function<void(const ObjectMenuRef&)> popupEvidence; // 可选：未接子菜单时单独弹出对象证据菜单。
    };

    // BuildPropagationNodeMenu：
    // - 作用：在空菜单里按“定位 / 详情 / 复制 / 对象证据 / 单目标操作”顺序填入节点菜单；
    // - 调用：图的右键或菜单键处理中，menu 已设置共享不透明样式，调用后由调用方 popup；
    // - 入参 menu：待填充的菜单；owner：关系图控件，用作延迟执行和提示框的父对象；
    //   request：冻结输入；handlers：执行入口；
    // - 返回：无。查看详情直接打开进程/线程详情窗口，不需要监控会话授权。
    void BuildPropagationNodeMenu(QMenu* menu, QWidget* owner, const PropagationNodeMenuRequest& request,
        const PropagationNodeMenuHandlers& handlers);

    // 落地文件菜单的执行入口；全部在菜单关闭后调用。
    struct PropagationFileMenuHandlers
    {
        std::function<void(bool)> exportFile; // 入参 true 表示按 ksword 逐字节异或后保存。
        std::function<void()> locate; // 定位到写入该文件的事件。
    };

    // BuildPropagationFileMenu：
    // - 作用：为落地文件节点填入“定位到事件 / 导出 / 在文件页定位 / 复制路径”；
    // - 调用：图的文件节点右键处理中；
    // - 入参 menu：待填充的菜单；owner：关系图控件；artifact：采样中保存的文件记录；
    //   exportAvailable：宿主是否接好了导出入口；handlers：执行入口；
    // - 返回：无。导出只读取采样里保存的内容，不读当前磁盘上的同名文件。
    void BuildPropagationFileMenu(QMenu* menu, QWidget* owner, const Ksword::BehaviorAnalysis::FileArtifact& artifact,
        bool exportAvailable, const PropagationFileMenuHandlers& handlers);
}
