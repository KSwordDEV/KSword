#pragma once

#include "../../Core/Win32Lean.h"
#include "EtwFilterModel.h"
#include "../../Ui/ParameterWorkspace.h"

#include <vector>
#include <string>
#include <functional>

namespace Ksword::Features::Monitor {

// 原 ETW 页与行为分析共用此弹窗，全部编辑保留为草稿，仅确认时输出。
class EtwFilterDialog final {
public:
    EtwFilterDialog(HWND parent, const EtwFilterState& initialState);

    // showModal runs the dialog's local message loop. Input is stateOut, filled
    // only on OK; output true means accepted, false means cancelled.
    bool showModal(EtwFilterState& stateOut);
    // 同一编辑器作为子页创建；确认回调成功后保留窗口，取消恢复已应用草稿。
    HWND createEmbedded(const RECT& bounds,
        std::function<bool(const EtwFilterState&, std::wstring&)> apply);

    // WndProc dispatches the pure Win32 modal window. Inputs are standard Win32
    // message parameters; output is the handled LRESULT.
    static LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);

private:
    LRESULT handleMessage(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam);
    void createControls();
    // 使用当前窗口和原控件布局紧凑工具行及滚动正文，无额外参数或返回值，不读写规则草稿。
    void layout();
    void loadStateToControls();
    bool saveControlsToState();
    void closeWithResult(bool accepted);
    // 切换前先冻结原编辑值，后重投影所选简易字段或详细规则组。
    void refreshFields();
    void saveField();
    void selectField();
    void saveGroupOptions();
    void changePage();
    void changeGroup();
    void transferConfig(bool importing, bool defaultPath);
    void setStatus(const std::wstring& text);
    void addTip(HWND control, const wchar_t* text);

    HWND parent_ = nullptr;
    HWND hwnd_ = nullptr;
    HWND providerList_ = nullptr;
    HWND pidEdit_ = nullptr;
    HWND levelCombo_ = nullptr;
    HWND currentProcessCheck_ = nullptr;
    HWND okButton_ = nullptr;
    HWND cancelButton_ = nullptr;
    Ksword::Ui::ParameterWorkspace workspace_; // 唯一参数滚动正文。
    HWND pageCombo_ = nullptr; // 订阅、前后置简易、前后置详细导航。
    HWND groupCombo_ = nullptr; // 当前详细组身份。
    HWND fieldsList_ = nullptr; // 原字段键和值的紧凑清单，操作条None。
    HWND valueEdit_ = nullptr; // 当前字段的待确认输入。
    HWND enabledCheck_ = nullptr; // 简易阶段/详细组启用状态。
    HWND caseCheck_ = nullptr; // 详细组大小写。
    HWND invertCheck_ = nullptr; // 详细组反向。
    HWND visibleCheck_ = nullptr; // 原详情可见列选项。
    HWND allFieldsCheck_ = nullptr; // 原详情全部字段选项。
    HWND modeCombo_ = nullptr; // 原 string_mode。
    HWND addGroup_ = nullptr; // 添加原详细规则组。
    HWND removeGroup_ = nullptr; // 删除当前详细组。
    HWND fieldLabel_ = nullptr; // 显式编辑字段提示。
    HWND status_ = nullptr; // 确认/导入失败的恢复信息。
    HWND tooltip_ = nullptr; // 文本按钮释义宿主。
    std::vector<HWND> configActions_; // 同格式导入/导出和默认配置动作。
    std::vector<HWND> subscriptionControls_; // 仅订阅页显示的控件。
    std::vector<std::string> fieldKeys_; // 列表行对应的原配置键。
    int page_ = 0; // 当前导航身份，避免切换时误写新页。
    int group_ = -1; // 当前详细组索引。
    int field_ = -1; // 当前待保存字段索引。
    bool loading_ = false; // 程序回填期间不提交EN_CHANGE。
    EtwFilterState state_;
    bool accepted_ = false;
    bool finished_ = false;
    bool embedded_ = false; // 子窗口由父窗口销毁，不进入模态消息循环。
    bool deleteOnDestroy_ = false; // factory创建的编辑器由WM_NCDESTROY释放。
    EtwFilterState appliedState_; // 取消时恢复最近一次成功应用的值。
    std::function<bool(const EtwFilterState&, std::wstring&)> apply_; // 原owner应用入口。
};

} // namespace Ksword::Features::Monitor

namespace Ksword::Features::Monitor {
// 独立复用入口：父窗口和同一模型输入，确认时才更新；不创建/启动 ETW 会话。
bool ShowEtwFilterDialog(HWND parent, EtwFilterState& state);
// 原筛选器可嵌入factory；仍使用同一控件、草稿验证和v1/v2文件格式。
HWND CreateEtwFilterPage(HWND parent, const RECT& bounds, const EtwFilterState& state,
    std::function<bool(const EtwFilterState&, std::wstring&)> apply);
}
