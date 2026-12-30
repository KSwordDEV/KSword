#pragma once

// ============================================================
// CallbackInterceptProcessProtectPage.h
// 作用：
// 1) 构建“内核 > 驱动回调 > 进程保护”页的参数区：全局开关、保护目标、内核 PP 层、
//    信任白名单四个分区，以及固定动作栏里的“应用/刷新/清空”按钮；
// 2) 每个字段用 ParameterForm 排成“标签 + 字段 + 说明”，拦截权限改为 FlagMaskEditor，
//    匹配方式、权限预设与内核保护档位改为 EnumValueCombo；
// 3) 负责字段适用性：巡检间隔只在开启自愈巡检时显示，内核 PP 层分区只在开启
//    “启用内核 PP 层”时显示，守护选项只在选择了内核保护档位时显示；
// 4) 保护目标与信任发起方的目标输入框下方各放一行“选择进程”（进程选择器 + 填入按钮），
//    该行始终可见，行本身由控制器经 hooks.createProcessPickerRow 创建。
//
// 分工：
// - 本模块只创建参数区控件与它们之间的联动，不读写驱动，不创建结果表；
// - CallbackInterceptController 负责按钮槽函数（含选择器“填入”按钮）、规则表、信任表和驱动通信，
//   通过 ProcessProtectParameterWidgets 拿到全部控件指针。
//
// 调用方式：
//   ksword::callback_intercept::ProcessProtectParameterHooks hooks;
//   hooks.kernelProtectionText = [](quint32 value) { return ...; };
//   hooks.styleLineEdit = [](QLineEdit* edit) { ... };
//   auto widgets = ksword::callback_intercept::BuildProcessProtectParameters(workspace, page, hooks);
//   ……向 workspace->results() 添加规则表与信任表……
//   ksword::callback_intercept::FinishProcessProtectParameters(workspace, widgets);
//   workspace->finish();
// ============================================================

#include <QString>
#include <QtGlobal>

#include <functional>

class QCheckBox;
class QGroupBox;
class QHBoxLayout;
class QLabel;
class QLineEdit;
class QPushButton;
class QSpinBox;
class QWidget;

namespace ks::ui
{
    class EnumValueCombo;
    class FlagMaskEditor;
    class ParameterFieldRow;
    class ParameterWorkspace;
    class ProcessSelector;
}

namespace ksword::callback_intercept
{
    // ProcessProtectParameterHooks：参数区需要向控制器借用的文字与样式能力。
    struct ProcessProtectParameterHooks
    {
        // kernelProtectionText：把 PS_PROTECTION 字节（0 表示不施加）转换为“PPL Antimalware [0x31]”这类展示文字。
        std::function<QString(quint32)> kernelProtectionText;
        // styleLineEdit：为目标、规则名、信任发起方输入框套用规则区统一样式；可为空。
        std::function<void(QLineEdit*)> styleLineEdit;
        // createProcessPickerRow：创建一行“进程选择器 + 填入按钮”，与 Minifilter 白名单的选择器行同一实现；
        // 入参依次为父控件、选择器占位文字、按钮悬停释义（均已翻译），以及接收选择器与按钮的出参；
        // 返回未装入控件的行布局。为空时不放选择器行。
        std::function<QHBoxLayout*(
            QWidget*,
            const QString&,
            const QString&,
            ks::ui::ProcessSelector**,
            QPushButton**)> createProcessPickerRow;
    };

    // ProcessProtectParameterWidgets：参数区全部控件句柄，归页面所有，随页面一起销毁。
    struct ProcessProtectParameterWidgets
    {
        // ---------- 页面说明 ----------
        QLabel* hintLabel = nullptr;                          // hintLabel：参数区顶部的页面说明。

        // ---------- 全局开关分区 ----------
        QGroupBox* switchGroup = nullptr;                     // switchGroup：全局开关分区。
        QCheckBox* enabledCheck = nullptr;                    // enabledCheck：启用进程保护。
        QCheckBox* logCheck = nullptr;                        // logCheck：命中写驱动日志。
        QCheckBox* trustSystemCheck = nullptr;                // trustSystemCheck：信任 System 进程。
        QCheckBox* trustPeersCheck = nullptr;                 // trustPeersCheck：受保护进程互信。
        QCheckBox* kernelCheck = nullptr;                     // kernelCheck：启用内核 PP 层。
        QCheckBox* selfHealCheck = nullptr;                   // selfHealCheck：自愈巡检。
        QSpinBox* scanIntervalSpin = nullptr;                 // scanIntervalSpin：巡检间隔（毫秒）。
        ks::ui::ParameterFieldRow* scanIntervalRow = nullptr; // scanIntervalRow：巡检间隔整行，按自愈巡检显隐。

        // ---------- 保护目标分区 ----------
        QGroupBox* ruleGroup = nullptr;                       // ruleGroup：保护目标分区。
        ks::ui::EnumValueCombo* kindCombo = nullptr;          // kindCombo：保护目标匹配方式。
        QLineEdit* targetEdit = nullptr;                      // targetEdit：保护目标（映像名/PID/路径）。
        ks::ui::ProcessSelector* targetSelector = nullptr;    // targetSelector：目标下方的进程选择器，可为空。
        QPushButton* targetFillButton = nullptr;              // targetFillButton：把选择器 PID 填入目标的“+”按钮，可为空。
        ks::ui::EnumValueCombo* presetCombo = nullptr;        // presetCombo：权限预设，选择后改写权限勾选。
        ks::ui::FlagMaskEditor* accessMaskEditor = nullptr;   // accessMaskEditor：拦截的权限位。
        QCheckBox* threadsCheck = nullptr;                    // threadsCheck：同时保护线程句柄。
        QLineEdit* ruleNameEdit = nullptr;                    // ruleNameEdit：规则名（可选）。
        QPushButton* addRuleButton = nullptr;                 // addRuleButton：按当前参数添加规则。

        // ---------- 内核 PP 层分区 ----------
        QGroupBox* kernelGroup = nullptr;                     // kernelGroup：内核 PP 层分区，按 kernelCheck 显隐。
        ks::ui::EnumValueCombo* kernelCombo = nullptr;        // kernelCombo：内核保护档位（PS_PROTECTION 字节）。
        QCheckBox* applyOnCreateCheck = nullptr;              // applyOnCreateCheck：创建即用。
        QCheckBox* selfHealRuleCheck = nullptr;               // selfHealRuleCheck：规则级自愈。
        QCheckBox* clearDebugPortCheck = nullptr;             // clearDebugPortCheck：清调试端口。
        ks::ui::ParameterFieldRow* applyOnCreateRow = nullptr;  // applyOnCreateRow：创建即用整行。
        ks::ui::ParameterFieldRow* selfHealRuleRow = nullptr;   // selfHealRuleRow：自愈整行。
        ks::ui::ParameterFieldRow* clearDebugPortRow = nullptr; // clearDebugPortRow：清调试端口整行。
        QPushButton* applyKernelButton = nullptr;             // applyKernelButton：套用内核档位到选中规则。

        // ---------- 信任白名单分区 ----------
        QGroupBox* trustedGroup = nullptr;                    // trustedGroup：信任白名单分区。
        ks::ui::EnumValueCombo* trustedKindCombo = nullptr;   // trustedKindCombo：信任发起方匹配方式。
        QLineEdit* trustedTargetEdit = nullptr;               // trustedTargetEdit：信任发起方。
        ks::ui::ProcessSelector* trustedSelector = nullptr;   // trustedSelector：发起方下方的进程选择器，可为空。
        QPushButton* trustedFillButton = nullptr;             // trustedFillButton：把选择器 PID 填入发起方的“+”按钮，可为空。
        QPushButton* trustedAddButton = nullptr;              // trustedAddButton：添加信任项。

        // ---------- 固定动作栏 ----------
        QPushButton* applyButton = nullptr;                   // applyButton：应用到驱动。
        QPushButton* refreshButton = nullptr;                 // refreshButton：从驱动刷新。
        QPushButton* clearButton = nullptr;                   // clearButton：清空并应用。
    };

    // BuildProcessProtectParameters：创建参数区全部分区与固定动作按钮，并接好分区内联动。
    // 调用方式：页面构造时调用一次，之后再向 workspace->results() 添加结果内容。
    // 输入：workspace 为页面的参数工作区；owner 为控件父对象（一般为页面本身）；
    //       hooks 为文字与样式回调（kernelProtectionText 为空时档位只显示十六进制字节）。
    // 输出：全部控件句柄；workspace 或 owner 为空时返回全空结构。
    ProcessProtectParameterWidgets BuildProcessProtectParameters(
        ks::ui::ParameterWorkspace* workspace,
        QWidget* owner,
        const ProcessProtectParameterHooks& hooks);

    // FinishProcessProtectParameters：把四个分区排成宽屏两列，并按当前开关刷新一次字段显隐。
    // 调用方式：结果区内容添加完成后、workspace->finish() 之前调用。
    // 输入：workspace 与 BuildProcessProtectParameters 返回的句柄；输出：无。
    void FinishProcessProtectParameters(
        ks::ui::ParameterWorkspace* workspace,
        const ProcessProtectParameterWidgets& widgets);

    // RefreshProcessProtectApplicability：按开关与档位刷新巡检间隔、内核 PP 层分区、守护选项的显隐。
    // 调用方式：开关或档位变化时由模块内联动自动调用；外部批量改写控件后也可手动调用。
    // 输入：参数区句柄；输出：无。
    void RefreshProcessProtectApplicability(const ProcessProtectParameterWidgets& widgets);
}
