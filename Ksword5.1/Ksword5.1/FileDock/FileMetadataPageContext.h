#pragma once

// ============================================================
// FileMetadataPageContext.h
// 作用：
// 1) 文件详情窗口“元数据编辑”中四个参数子页（名称与文件系统、Shell 属性、
//    安全描述符、重解析点 / PE / 签名）与所属详情窗口之间的接口；
// 2) 子页只负责收集参数、显示结果；暂存补丁、后台读取与文本投影仍由详情窗口拥有，
//    详情窗口通过 FileMetadataPageContext 把这些能力以函数形式交给子页；
// 3) 声明子页共用的小工具：三态下拉框、十六进制解析、编辑器字节读取、工作区外壳与分区。
//
// 调用方式（详情窗口内）：
//   ks::fileui::FileMetadataPageContext context = metadataPageContext();
//   QWidget* page = ks::fileui::BuildFileMetadataNamePage(context, parent);
// ============================================================

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <QByteArray>
#include <QList>
#include <QString>

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>

#include "../ksword/file/file_metadata_transaction.h"

class QComboBox;
class QGroupBox;
class QLabel;
class QObject;
class QPlainTextEdit;
class QPushButton;
class QWidget;

namespace ks::ui
{
    class ParameterForm;
    class ParameterWorkspace;
}

namespace ks::fileui
{
    // FileMetadataReadValue：一次后台元数据读取的结果（由工作线程填写，UI 线程消费）。
    struct FileMetadataReadValue
    {
        DWORD error = ERROR_SUCCESS; // error：Win32 错误码；ERROR_SUCCESS 表示读取成功。
        QString text;                // text：要显示的文本（如十六进制或 UTF-8 文本）。
        QByteArray bytes;            // bytes：读取到的原始字节，供暂存时直接复用。
        QString name;                // name：对象名称（如数据流名），部分页面使用。
        int format = -1;             // format：文本格式，0 为 UTF-8 文本，1 为十六进制，-1 未指定。
        ks::file::metadata::FileIdentity identity;
        bool needEa = false;         // needEa：EA 是否带 NEED_EA 标志，仅 EA 页面使用。
    };

    // FileMetadataReadCancel：后台读取的取消标志；文本被修改或页面关闭时置为 true。
    using FileMetadataReadCancel = std::shared_ptr<std::atomic_bool>;
    // FileMetadataReadWork：在后台线程执行的读取函数；传入取消标志，返回读取结果。
    using FileMetadataReadWork = std::function<FileMetadataReadValue(const FileMetadataReadCancel&)>;
    // FileMetadataReadApply：在 UI 线程消费读取结果；第二个参数是详情窗口的读取状态对象，
    // 返回 true 表示结果仍在分段写入编辑器（读取保持进行中），false 表示读取已结束。
    using FileMetadataReadApply = std::function<bool(const FileMetadataReadValue&, QObject*)>;

    // FileMetadataPageContext：详情窗口交给参数子页的能力集合。
    // 所有函数都只能在 UI 线程调用；函数内部持有详情窗口指针，子页随详情窗口一起销毁。
    struct FileMetadataPageContext
    {
        // owner：详情窗口本身；用作信号连接的上下文对象与消息框父窗口。
        // 暂存按钮必须以 owner 为接收者连接 clicked，详情窗口才能识别触发暂存的按钮。
        QWidget* owner = nullptr;
        // batchMode：是否为多目标批量模式；批量模式下重命名、短名与硬链接不可用。
        bool batchMode = false;
        // currentFilePath：返回当前第一个目标的完整路径（保存后可能因重命名而变化）。
        std::function<QString()> currentFilePath;
        std::function<bool(const QWidget*)> matchesDraftTarget;
        // ensurePendingPatches：确认暂存补丁已就绪；返回 false 时详情窗口会在后台读取
        // 目标快照，完成后自动再次点击触发暂存的按钮，调用方此时应直接返回。
        std::function<bool()> ensurePendingPatches;
        // forEachPendingPatch：按目标顺序遍历全部暂存补丁，调用方在回调里修改补丁内容。
        std::function<void(const std::function<void(ks::file::metadata::TargetPatch&)>&)> forEachPendingPatch;
        // updatePendingSaveUi：补丁修改后刷新窗口底部的待保存数量与保存按钮状态。
        std::function<void()> updatePendingSaveUi;
        // runRead：在后台读取元数据。参数依次为：结果显示控件（同一控件同时只允许一个读取）、
        // 触发按钮（读取期间禁用）、目标路径、后台读取函数、UI 线程结果函数、是否跟随重解析目标。
        std::function<void(QWidget*, QPushButton*, const QString&,
            FileMetadataReadWork, FileMetadataReadApply, bool)> runRead;
        // publishText：把读取结果分段写入编辑器；最后一个参数为需要保持不变的输入控件，
        // 写入期间这些控件或编辑器内容一旦变化，就丢弃不完整的结果。
        std::function<void(QPlainTextEdit*, QObject*, const FileMetadataReadValue&,
            const QList<QObject*>&)> publishText;
        // formatWin32Error：把 Win32 错误码格式化为“代码 (系统说明)”。
        std::function<QString(std::uint32_t)> formatWin32Error;
        // describeAccessMask：把文件访问掩码拆成常见权限名，例如 FILE_GENERIC_READ|DELETE。
        std::function<QString(DWORD)> describeAccessMask;
    };

    // MetadataPageShell：子页根控件与共享参数工作区。
    struct MetadataPageShell
    {
        QWidget* page = nullptr;                       // page：子页根控件，四边 6px 留白只由它负责。
        ks::ui::ParameterWorkspace* workspace = nullptr; // workspace：参数 / 动作 / 结果三区工作区。
    };

    // MetadataSection：带标题、说明与字段表单的参数分区。
    struct MetadataSection
    {
        QGroupBox* group = nullptr;          // group：分区分组框，已登记为参数分区。
        ks::ui::ParameterForm* form = nullptr; // form：分区内的字段行表单。
    };

    // CreateMetadataPageShell：创建子页根控件与参数工作区。
    // 输入：parent 为所属 Tab；parameterPercent 为宽屏时参数栏占比（0 表示固定宽度）。
    // 输出：页根与工作区；调用方添加完内容后必须调用 workspace->finish()。
    MetadataPageShell CreateMetadataPageShell(QWidget* parent, int parameterPercent);

    // CreateMetadataSection：创建一个参数分区（标题 + 一行用途说明 + 字段表单）。
    // 输入：parent 为页根；title / description 为中文源文。
    // 输出：分组框与表单；调用方把 group 加入 workspace->parameters()。
    MetadataSection CreateMetadataSection(QWidget* parent, const QString& title, const QString& description);

    // CreateMetadataResultGroup：创建结果区的一组只读内容（标题 + 可选中文字标签）。
    // 输入：parent 为页根；title 为中文源文；valueLabelOut 返回内容标签。
    // 输出：分组框（默认隐藏，首次有结果时由调用方显示）。
    QGroupBox* CreateMetadataResultGroup(QWidget* parent, const QString& title, QLabel** valueLabelOut);

    // CreateMetadataChangeStateCombo：创建“不修改 / 启用 / 禁用”三态下拉框。
    // 输入：parent 父控件。输出：下拉框，itemData 保存 ChangeState 数值。
    QComboBox* CreateMetadataChangeStateCombo(QWidget* parent);

    // MetadataChangeStateFromCombo：读取三态下拉框的当前取值；空指针返回 Unchanged。
    ks::file::metadata::ChangeState MetadataChangeStateFromCombo(const QComboBox* combo);

    // ParseMetadataHexText：把十六进制文本（允许空格、换行与其它分隔符）解析为字节。
    // 输入：text 原文；okOut 非空时写入是否为偶数个十六进制位。
    // 输出：解析出的字节；不合法时返回空数组。
    QByteArray ParseMetadataHexText(const QString& text, bool* okOut);

    // MetadataEditorBytes：取得数据编辑器当前表示的字节。
    // 规则：读取尚未完整写入时视为无效；内容自读取后未改动且格式一致时直接复用原始字节；
    //       否则按格式下拉框（索引 1 为十六进制，其它为 UTF-8 文本）解析编辑器文本。
    // 输入：editor 编辑器；formatCombo 格式下拉框，可为空（按文本处理）；okOut 写入是否有效。
    QByteArray MetadataEditorBytes(const QPlainTextEdit* editor, const QComboBox* formatCombo, bool* okOut);

    // FormatMetadataHex：把字节格式化为“每行 256 字节、空格分隔”的大写十六进制文本。
    // 输入：bytes 原始字节；cancel 取消标志，每 256 字节检查一次，取消时返回空字符串。
    QString FormatMetadataHex(const QByteArray& bytes, const FileMetadataReadCancel& cancel);
}
