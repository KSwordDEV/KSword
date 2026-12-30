#pragma once

// ============================================================
// ApplicationControlRuleDialogs.h
// 作用：
// 1) 应用控制页“新增 ASR 规则”“新增/编辑 AppLocker 路径规则”两个参数对话框；
// 2) ASR 规则从 ApplicationControlAsrCatalog.h 的官方名称目录中按官方名称选择（字段下方与悬停提示
//    显示 GUID），名称与确认框、Defender 表“说明”列一致；列表外的新规则仍可手动输入 GUID；
// 3) AppLocker 的“用户或组”提供常用组选择，SID 文本仍可直接编辑；
// 4) 对话框只收集并校验参数，不执行 PowerShell；写入脚本与二次确认仍由页面负责，
//    同样的输入产生与旧对话框完全相同的取值（规则 GUID、操作数值、Allow/Deny、SID 等）。
//
// 调用方式：
//   ks::misc::application_control::AsrRuleDialogResult asrResult;
//   if (ks::misc::application_control::ExecAddAsrRuleDialog(this, existingIds, &asrResult)) { ... }
//
//   ks::misc::application_control::AppLockerPathRuleFields fields; // 填入初始值
//   if (ks::misc::application_control::ExecAppLockerPathRuleDialog(this, fields, &fields)) { ... }
// ============================================================

#include <QString>
#include <QStringList>

class QWidget;

namespace ks::misc::application_control
{
    // AsrRuleDialogResult：新增 ASR 规则对话框的输出。
    struct AsrRuleDialogResult
    {
        QString ruleId;  // ruleId：规范化后的规则 GUID（不带花括号，与旧对话框 QUuid::WithoutBraces 相同）。
        int action = 0;  // action：Set-MpPreference 使用的操作数值（0 禁用、1 阻止、2 审核、6 警告）。
    };

    // ExecAddAsrRuleDialog：
    // - 作用：模态显示“新增 ASR 规则”对话框，用户确认后输出规则 GUID 与操作；
    // - 调用方式：页面在右键“新增 ASR 规则”时调用，返回 true 后再走原有确认与写入流程；
    // - 传入：parent 为对话框父窗口；existingRuleIds 为当前已配置的 ASR 规则 GUID（任意大小写，
    //         可为空列表），用于提示“已存在”并禁止重复新增；result 为输出参数，不可为空；
    // - 传出：用户点击“新增”且参数合法时返回 true 并写入 result；取消或 result 为空时返回 false。
    bool ExecAddAsrRuleDialog(QWidget* parent, const QStringList& existingRuleIds, AsrRuleDialogResult* result);

    // AppLockerPathRuleFields：AppLocker 路径规则对话框的输入与输出字段。
    struct AppLockerPathRuleFields
    {
        bool isNewRule = true;        // isNewRule：true 为新增，false 为编辑（编辑时规则集合不可更改）。
        QString collectionText;       // collectionText：初始规则集合（表格显示的 EXE/DLL/MSI/Script，大小写不敏感）。
        QString collectionType;       // collectionType：输出的规则集合类型（Exe/Dll/Msi/Script），写入脚本使用。
        QString actionText;           // actionText：Allow 或 Deny（输入时大小写不敏感，输出固定为这两个英文值）。
        QString sidText;              // sidText：用户或组 SID（输出已去掉首尾空白）。
        QString nameText;             // nameText：规则名称（输出已去掉首尾空白）。
        QString pathText;             // pathText：路径条件（输出已去掉首尾空白）。
        QString descriptionText;      // descriptionText：规则说明（与旧对话框一致，输出保留原文不裁剪）。
    };

    // ExecAppLockerPathRuleDialog：
    // - 作用：模态显示“新增/编辑 AppLocker 路径规则”对话框；
    // - 调用方式：页面准备好初始字段后调用，返回 true 后再走原有空值检查、确认与写入流程；
    // - 传入：parent 为父窗口；initial 为初始字段（isNewRule 决定标题与集合是否可改）；
    //         result 为输出参数，不可为空，可与 initial 指向同一对象；
    // - 传出：用户点击“新增/应用”时返回 true 并写入 result；取消或 result 为空时返回 false。
    bool ExecAppLockerPathRuleDialog(
        QWidget* parent,
        const AppLockerPathRuleFields& initial,
        AppLockerPathRuleFields* result);
}
