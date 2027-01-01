#pragma once

#include "ExecutionGroupSession.h"
#include <QString>
#include <QWidget>

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

class QComboBox;
class QEvent;
class QFormLayout;
class QLineEdit;
class QLabel;
class QPushButton;
namespace ks::ui { class AsyncOperation; }

namespace ks::behavior_analysis
{
    class PrivateAddressWatchFields;
    class RuleConditionEditor;

    // ExecutionGroupDefinitionChoice：项目里一条可选的 RVA 断点定义（只读副本，不授予任何控制资格）。
    struct ExecutionGroupDefinitionChoice
    {
        std::string id;                          // 定义 UUID，提交时原样发送。
        QString moduleName;                      // 定义记录的模块文件名。
        std::uint32_t rva = 0;                   // 模块内相对地址。
        std::optional<std::string> imageSha256;  // 定义要求的模块文件 SHA256，可空。
        QString condition;                       // 定义附带的命中条件原文，可空。
    };

    // 自然高度的断点位置表单；只解析用户输入，不附加或改写已开始的集合。
    // 调用方式：页面创建后放进参数区；加入/替换列表时调用 Prepare，载入列表项时调用 LoadDraft；
    //           项目文件夹变化时调用 SetProjectDirectory，读取该项目已保存的断点定义供下拉选择。
    class ExecutionGroupSiteEditor final : public QWidget
    {
    public:
        explicit ExecutionGroupSiteEditor(QWidget* parent); // 在父参数区创建进程、位置、散列、定义与条件输入。
        ~ExecutionGroupSiteEditor() override; // 先关闭后台读取的回投门禁。
        bool Prepare(execution_group_native::ExecutionGroupSite& site, QString& error) const; // 全部校验通过才输出完整位置。
        void LoadDraft(const execution_group_native::ExecutionGroupSite& site); // 载入列表项，不读取实际断点或附加目标。
        // SetProjectDirectory：
        // - 作用：后台读取该项目已保存且启用的 RVA 断点定义，填进“关联断点定义”下拉框；
        // - 入参 directory：项目文件夹或 project.ksaproj 路径；空字符串清空下拉框；
        // - 返回：无；同一路径重复调用不重复读取。
        void SetProjectDirectory(const QString& directory);
        // ProcessName / ProcessImagePath：表单当前所选进程的进程名与映像路径（来自共享进程选择器），未知时为空。
        QString ProcessName() const;
        QString ProcessImagePath() const;

    protected:
        void changeEvent(QEvent* event) override; // 语言切换时重写占位符与动态提示。

    private:
        void UpdateMode(); // 按断点类型显示对应行，保留各类型已有输入。
        void Retranslate(); // 重写占位符与随状态变化的提示。
        void ComputeImageSha256(); // 后台计算模块文件的 SHA256 并填入期望值。
        void PickExport(); // 打开模块选择窗（含导出函数列表），填入模块路径与导出名或 RVA。
        void ApplyDefinition(int index); // 选择定义后带入 RVA、期望散列与条件（条件框为空时）。
        void SelectDefinitionId(const std::string& id); // 载入列表项时按 ID 选中定义；未读到时保留一个临时项。
        void SetEditorStatus(const QString& text, bool warning); // 表单下方的说明行。

        PrivateAddressWatchFields* m_identity = nullptr; // 进程与私有地址/页数输入（共享组件）。
        QComboBox* m_kind = nullptr; // 导出、RVA、私有地址、私有页范围和映像页写入五种断点类型。
        QFormLayout* m_form = nullptr; // 自然高度表单，窄窗允许折行。
        QLineEdit* m_module = nullptr; // 模块完整路径。
        QPushButton* m_browse = nullptr; // 选择模块文件的图标按钮。
        QLineEdit* m_location = nullptr; // 导出名或 RVA。
        QPushButton* m_pickExport = nullptr; // 从进程模块选择导出函数的图标按钮。
        QWidget* m_locationRow = nullptr; // 导出名/RVA 输入与选择按钮共用一行。
        QLineEdit* m_imageSha256 = nullptr; // 期望的模块文件 SHA256；私有类型隐藏并保留。
        QPushButton* m_hashButton = nullptr; // 从模块文件计算 SHA256。
        QComboBox* m_definition = nullptr; // 关联的项目断点定义；只有模块 RVA 类型发送。
        RuleConditionEditor* m_condition = nullptr; // 命中条件原文（共享条件编辑器）。
        QWidget* m_moduleRow = nullptr; // 模块路径与浏览按钮共用一行。
        QWidget* m_hashRow = nullptr; // 期望散列与计算按钮共用一行。
        QLabel* m_writeHint = nullptr; // 映像页写入的支持范围说明。
        QLabel* m_editorStatus = nullptr; // 散列计算、定义读取的结果说明。
        ks::ui::AsyncOperation* m_hashWorker = nullptr; // 单个在途的散列计算任务。
        ks::ui::AsyncOperation* m_definitionWorker = nullptr; // 单个在途的定义读取任务。
        std::vector<ExecutionGroupDefinitionChoice> m_definitions; // 当前下拉框对应的定义副本。
        QString m_definitionsDirectory; // 最近一次请求读取的项目路径，避免重复读取。
        bool m_applyingDefinition = false; // 程序化选择定义时不覆盖表单。
    };
}
