#pragma once

// ============================================================
// GroupControlPresentation.h
// 作用：
// 1) 进程集合、执行组、网络流量三页共用的界面文字与交互小工具；
// 2) 把进程身份写成“进程名 (PID) · 启动于 本地时间”，FILETIME 原值只放技术信息；
// 3) 把原生枚举、阶段码、项目错误翻译成“发生了什么 + 怎么办（原始码）”；
// 4) 统一高危动作确认框、成员右键菜单和按钮悬停/灰显原因写法。
// 调用方式：页面在 UI 线程直接调用；这里不访问后台会话，也不改变任何控制状态。
// ============================================================

#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeDebugOwner.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectDocument.h"
#include "../UI/StructuredFieldView.h"

#include <QPair>
#include <QString>
#include <QStringList>
#include <QVector>

#include <cstdint>

class QAbstractButton;
class QAbstractItemView;
class QPoint;
class QWidget;

namespace ks::behavior_analysis
{
    // FileTimeLocalText：
    // - 作用：把 UTC FILETIME（100ns）转成本地时间文字 yyyy-MM-dd HH:mm:ss；
    // - 入参 fileTime：FILETIME 原值；0 或早于 1970 年返回空字符串；
    // - 返回：本地时间文字，不翻译（纯数字格式）。
    QString FileTimeLocalText(std::uint64_t fileTime);

    // ProcessStartText：
    // - 作用：返回“启动于 本地时间”；时间无效时返回“启动时间未知”；
    // - 入参 creationFileTime：进程创建 FILETIME；
    // - 返回：已按当前语言翻译的文字。
    QString ProcessStartText(std::uint64_t creationFileTime);

    // ProcessLabelText：
    // - 作用：返回“进程名 (PID)”；没有进程名时返回“PID n”；
    // - 入参 name：进程文件名，可空；pid：进程号；
    // - 返回：已翻译文字。
    QString ProcessLabelText(const QString& name, std::uint32_t pid);

    // ProcessIdentityText：
    // - 作用：返回“进程名 (PID) · 启动于 本地时间”，用于确认框、表格提示和详情；
    // - 入参 name/pid/creationFileTime：进程身份三项；
    // - 返回：已翻译文字。
    QString ProcessIdentityText(const QString& name, std::uint32_t pid, std::uint64_t creationFileTime);

    // ProcessNameFromPath：从完整映像路径取文件名；空路径返回空字符串。
    QString ProcessNameFromPath(const QString& path);

    // LookupProcessName：
    // - 作用：在点击时读取一次进程名，并核对创建时间，防止 PID 被复用后取到别的进程名；
    // - 入参 pid/creationFileTime：要核对的进程身份；
    // - 返回：进程文件名；进程已退出、身份不符或无权读取时返回空字符串；
    // - 注意：只在用户点击时调用，不在表格绘制或定时刷新里调用。
    QString LookupProcessName(std::uint32_t pid, std::uint64_t creationFileTime);

    // TechnicalSuffix：
    // - 作用：生成放在句末的原始码括号，如“（process-group-stale-stop，错误码 5）”；
    // - 入参 code：内部阶段码或错误名，可空；win32Error：系统错误码，0 表示无；
    // - 返回：已翻译的括号文字；两项都为空时返回空字符串。
    QString TechnicalSuffix(const QString& code, std::uint32_t win32Error);

    // StageText：
    // - 作用：把原生阶段码翻译成“发生了什么 + 怎么办（阶段码，错误码）”；
    // - 入参 stage：后端阶段码（可为空指针）；win32Error：系统错误码；
    // - 返回：正常阶段且错误码为 0 时返回空字符串，表示无需提示。
    QString StageText(const char* stage, std::uint32_t win32Error);

    // ProjectErrorSentenceSource：
    // - 作用：返回项目错误的中文源文句子（发生了什么 + 怎么办），不调用翻译；
    // - 用途：后台线程写字段文档时作为 translateValue 的值，界面显示时再翻译；
    // - 入参 error：项目错误枚举；None 返回空字符串。
    QString ProjectErrorSentenceSource(Ksword::BehaviorAnalysis::ProjectError error);

    // ProjectResultText：
    // - 作用：把项目读写结果翻译成“发生了什么 + 怎么办（错误名，错误码）”；
    // - 入参 result：项目接口返回值；成功时返回空字符串；
    // - 返回：已翻译文字。
    QString ProjectResultText(const Ksword::BehaviorAnalysis::ProjectResult& result);

    // YesNoText：返回已翻译的“是 / 否”。
    QString YesNoText(bool value);

    // 下列函数把原生枚举翻译成界面短词，返回已翻译文字；未知值返回“未知”。
    QString NativeControlStatusText(ks::cli::behavior_analysis::control::NativeControlStatus status);
    QString NativeStopReasonText(ks::cli::behavior_analysis::control::NativeStopReason reason);
    QString LedgerResultText(ks::cli::behavior_analysis::control::LedgerResult result);
    QString StopGroupStateText(ks::cli::behavior_analysis::control::GroupState state);
    QString ArmedPauseStateText(ks::cli::behavior_analysis::control::NativeArmedPauseState state);
    QString BreakpointStateText(ks::cli::behavior_analysis::control::NativeBreakpointState state);
    QString ReleaseResultText(ks::cli::behavior_analysis::control::ReleaseResult result);

    // MemberResultText：
    // - 作用：成员表“结果说明”列：失败或被拒绝时给出 StageText，正常时返回空字符串；
    // - 入参 control：成员当前原生回执；
    // - 返回：已翻译文字。
    QString MemberResultText(const ks::cli::behavior_analysis::control::NativeControlResult& control);

    // TechnicalFields：收集“技术信息”里的会话、代次、修订、散列与原始码；只保存值，不持控件。
    struct TechnicalFields
    {
        QVector<QPair<QString, QString>> items; // 字段名（中文源文）与原值，顺序即显示顺序。

        // add：追加一项；value 为空时跳过，避免一列空白。
        void add(const QString& name, const QString& value);
    };

    // AppendTechnicalGroup：
    // - 作用：把技术信息作为默认收起的子分组，插入当前分区末尾；
    // - 入参 document：规范字段文档；tech：本次收集的字段；为空时不插入；
    // - 返回：无。调用后继续 field() 仍写入同一个顶层分区，不改变后续字段归属。
    void AppendTechnicalGroup(ks::ui::FieldDocument& document, const TechnicalFields& tech);

    // GroupConfirmText：高危动作确认框的全部文字（均为已翻译文字）。
    struct GroupConfirmText
    {
        QString windowTitle;   // 窗口标题，如“暂停进程”。
        QString headline;      // 第一行结论，如“暂停 3 个进程？”。
        QString actionTitle;   // 确认按钮文字，写动作本身，如“暂停进程”。
        QStringList targets;   // 目标清单，每行一个“进程名 (PID) · 启动于 …”。
        QString risk;          // 会发生什么、能否撤销。
    };

    // ConfirmGroupAction：
    // - 作用：显示统一样式的高危确认框；目标超过 8 个时正文只列前 8 个，完整清单放进详细信息；
    // - 入参 parent：父窗口；text：确认框文字；
    // - 返回：用户点了确认按钮返回 true；取消、Esc、关窗返回 false。
    bool ConfirmGroupAction(QWidget* parent, const GroupConfirmText& text);

    // GroupMemberMenuTarget：右键菜单作用的成员身份，在弹菜单前冻结。
    struct GroupMemberMenuTarget
    {
        std::uint32_t pid = 0;                 // 进程号；0 表示右键点在空白处。
        std::uint64_t creationFileTime = 0;    // 进程创建时间，用于防止 PID 复用。
        QString processName;                   // 进程文件名，用于菜单说明。
        QString imagePath;                     // 进程映像完整路径；空时禁用“定位映像”。
        std::uint64_t address = 0;             // 可在内存工作台打开的用户态地址；0 时禁用。
        QString addressLabel;                  // 地址的含义，如“停下的位置”“断点地址”。
        QString modulePath;                    // 断点所在模块路径；空时不显示该项。
    };

    // ShowGroupMemberMenu：
    // - 作用：在成员表上弹出显式样式的右键菜单：打开进程详情、在内存工作台打开地址、在文件页定位映像/模块；
    // - 入参 owner：菜单父控件；view：表格视图（用于坐标换算）；position：视口坐标；target：冻结的成员身份；
    // - 返回：无；跳转通过 MainWindowNavigation 排队，不阻塞当前页面。
    void ShowGroupMemberMenu(QWidget* owner, QAbstractItemView* view, const QPoint& position,
        const GroupMemberMenuTarget& target);

    // SetActionHint：
    // - 作用：按钮可用时悬停显示动作说明，不可用时显示原因与前提；同时设置无障碍名称；
    // - 入参 button：目标按钮；name：动作短名；enabledTip：可用时的说明（空则用 name）；disabledReason：不可用原因；
    // - 返回：无；只改提示文字，不改按钮状态。调用方不要再对同一按钮 bindToolTip。
    void SetActionHint(QAbstractButton* button, const QString& name, const QString& enabledTip,
        const QString& disabledReason);
}
