// ============================================================
// FileMetadataPePage.cpp
// 作用：文件详情“元数据编辑 → 重解析点 / PE / 签名”子页。
// - 参数分为三个分区：重解析点（操作 + 原始缓冲）、PE 资源（常用资源、类型、名称、语言、
//   数据格式与数据）、数字签名；与当前操作无关的字段直接隐藏；
// - 资源类型从标准 RT_* 列表选择（也可输入编号或按名称指定），语言从常用语言列表选择
//   （也可输入 0x 编号），保存时仍按原页面的“#编号”文本与 LANGID 写入补丁；
// - 动作栏固定“暂存重解析点 / PE / 签名操作”，结果区显示暂存状态。
// ============================================================

#include "FileMetadataPages.h"
#include "../Internationalization/LanguageManager.h"
#include <QVariant>

#include "../UI/CodeTextEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ToolbarMetrics.h"

#include <QCheckBox>
#include <QComboBox>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QTextDocument>
#include <QVBoxLayout>

// MAXIMUM_REPARSE_DATA_BUFFER_SIZE：重解析缓冲上限（16 KiB），旧 SDK 未定义时补齐。
#ifndef MAXIMUM_REPARSE_DATA_BUFFER_SIZE
#define MAXIMUM_REPARSE_DATA_BUFFER_SIZE (16 * 1024)
#endif

namespace ks::fileui
{
    namespace
    {
        // 重解析点操作取值：与原下拉框索引一致（0 不修改，1 写入原始缓冲，2 删除）。
        constexpr qint64 kReparseKeep = 0;   // kReparseKeep：保留现有重解析数据。
        constexpr qint64 kReparseWrite = 1;  // kReparseWrite：用编辑器中的原始缓冲替换。
        constexpr qint64 kReparseRemove = 2; // kReparseRemove：删除重解析点。

        // kNamedResourceType：资源类型选项“按名称指定”的取值，不与任何 RT_* 编号冲突。
        constexpr qint64 kNamedResourceType = -1;
        // kVersionResourceType / kManifestResourceType：常用资源预设使用的类型编号。
        constexpr qint64 kVersionResourceType = 16;
        constexpr qint64 kManifestResourceType = 24;

        // buildResourceTypeOptions：标准资源类型列表（名称为中文源文，悬停与说明保留 RT_* 常量）。
        QList<ks::ui::EnumValueOption> buildResourceTypeOptions()
        {
            return {
                { 1, QStringLiteral("光标（RT_CURSOR）"), QString(), false },
                { 2, QStringLiteral("位图（RT_BITMAP）"), QString(), false },
                { 3, QStringLiteral("图标（RT_ICON）"), QString(), false },
                { 4, QStringLiteral("菜单（RT_MENU）"), QString(), false },
                { 5, QStringLiteral("对话框（RT_DIALOG）"), QString(), false },
                { 6, QStringLiteral("字符串表（RT_STRING）"), QString(), false },
                { 7, QStringLiteral("字体目录（RT_FONTDIR）"), QString(), false },
                { 8, QStringLiteral("字体（RT_FONT）"), QString(), false },
                { 9, QStringLiteral("快捷键表（RT_ACCELERATOR）"), QString(), false },
                { 10, QStringLiteral("原始数据（RT_RCDATA）"), QString(), false },
                { 11, QStringLiteral("消息表（RT_MESSAGETABLE）"), QString(), false },
                { 12, QStringLiteral("光标组（RT_GROUP_CURSOR）"), QString(), false },
                { 14, QStringLiteral("图标组（RT_GROUP_ICON）"), QString(), false },
                { kVersionResourceType, QStringLiteral("版本信息（RT_VERSION）"),
                    QStringLiteral("VERSIONINFO 结构，建议用十六进制编辑"), false },
                { 21, QStringLiteral("动画光标（RT_ANICURSOR）"), QString(), false },
                { 22, QStringLiteral("动画图标（RT_ANIICON）"), QString(), false },
                { 23, QStringLiteral("网页（RT_HTML）"), QString(), false },
                { kManifestResourceType, QStringLiteral("应用程序清单（RT_MANIFEST）"),
                    QStringLiteral("清单 XML，可用 UTF-8 文本编辑"), false },
                { kNamedResourceType, QStringLiteral("按名称指定"),
                    QStringLiteral("类型是文字名称，如 MUI、TYPELIB"), false } };
        }

        // buildLanguageOptions：常用资源语言（LANGID），列表外的编号可直接输入。
        QList<ks::ui::EnumValueOption> buildLanguageOptions()
        {
            return {
                { 0x0000, QStringLiteral("语言中性"), QStringLiteral("LANG_NEUTRAL，资源未指定语言"), false },
                { 0x0409, QStringLiteral("英语（美国）"), QString(), false },
                { 0x0809, QStringLiteral("英语（英国）"), QString(), false },
                { 0x0804, QStringLiteral("中文（简体，中国）"), QString(), false },
                { 0x0404, QStringLiteral("中文（繁体，台湾）"), QString(), false },
                { 0x0C04, QStringLiteral("中文（繁体，香港）"), QString(), false },
                { 0x0411, QStringLiteral("日语"), QString(), false },
                { 0x0412, QStringLiteral("韩语"), QString(), false },
                { 0x0407, QStringLiteral("德语"), QString(), false },
                { 0x040C, QStringLiteral("法语"), QString(), false },
                { 0x0419, QStringLiteral("俄语"), QString(), false },
                { 0x0C0A, QStringLiteral("西班牙语"), QString(), false } };
        }

        // resourceTypeText：把类型下拉框与名称输入转成补丁使用的类型文本。
        // 输入：typeCombo 类型下拉框；typeNameEdit 按名称指定时的名称输入；okOut 写入类型是否有效。
        // 输出：编号类型返回“#编号”（与原页面写法一致），名称类型返回名称原文（未去空白）。
        QString resourceTypeText(const ks::ui::EnumValueCombo* typeCombo, const QLineEdit* typeNameEdit, bool* okOut)
        {
            bool valid = false;
            const qint64 value = typeCombo->value(&valid);
            if (okOut != nullptr)
            {
                *okOut = valid;
            }
            if (!valid)
            {
                return {};
            }
            return value == kNamedResourceType
                ? typeNameEdit->text()
                : QStringLiteral("#%1").arg(value);
        }
    }

    QWidget* BuildFileMetadataPeAndReparsePage(const FileMetadataPageContext& context, QWidget* parent)
    {
        // shell：页根与共享参数工作区；owner：详情窗口（信号上下文与消息框父窗口）。
        const MetadataPageShell shell = CreateMetadataPageShell(parent, 62);
        QWidget* const page = shell.page;
        ks::ui::ParameterWorkspace* const workspace = shell.workspace;
        QWidget* const owner = context.owner;

        // 高风险提醒置于参数区顶部，保持原文案（危险语气，颜色由共享入口校准）。
        QLabel* warning = new QLabel(QStringLiteral(
            "原始重解析点、PE 资源和签名清除属于高风险操作，必须启用底部备份选项。"
            "VERSIONINFO 可用原始十六进制编辑，Manifest 可用 UTF-8 文本编辑，其它资源支持原始字节。"), page);
        warning->setWordWrap(true);
        ks::ui::StyleParameterSecondaryText(warning, ks::ui::ParameterTextTone::Danger);
        workspace->parameters()->addWidget(warning);

        // ---------------- 分区 1：重解析点 ----------------
        const MetadataSection reparseSection = CreateMetadataSection(page,
            QStringLiteral("重解析点"),
            QStringLiteral("替换或删除重解析数据，如符号链接、挂载点"));
        // reparseAction：重解析点操作，只能从列表选择；危险选项标红。
        auto* reparseAction = new ks::ui::EnumValueCombo(reparseSection.form);
        reparseAction->setRawInputAllowed(false);
        reparseAction->setValueDisplayRadix(0);
        reparseAction->addOption(kReparseKeep, QStringLiteral("不修改"),
            QStringLiteral("保留现有重解析数据"));
        reparseAction->addOption(kReparseWrite, QStringLiteral("写入原始缓冲"),
            QStringLiteral("用下方数据替换整个重解析缓冲"), true);
        reparseAction->addOption(kReparseRemove, QStringLiteral("删除重解析点"),
            QStringLiteral("删除后链接或挂载点失效"), true);
        reparseAction->addOption(3, QStringLiteral("修改链接目标"));
        reparseAction->setValue(kReparseKeep);
        reparseSection.form->addField(QStringLiteral("操作"), reparseAction);
        auto* linkTarget = new QLineEdit(reparseSection.form);
        linkTarget->setEnabled(false);
        auto* linkRow = reparseSection.form->addField(QStringLiteral("新链接目标"), linkTarget);
        auto* loadLinkTarget = new QPushButton(QStringLiteral("读取当前链接目标"), reparseSection.form);
        loadLinkTarget->setEnabled(!context.batchMode);
        auto* loadRow = reparseSection.form->addWideField(loadLinkTarget);
        auto* linkStatus = new QLabel(reparseSection.form);
        linkStatus->setTextFormat(Qt::PlainText);
        linkStatus->setWordWrap(true);
        linkStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
        auto* statusRow = reparseSection.form->addWideField(linkStatus);
        if (context.batchMode) linkStatus->setText(QStringLiteral("链接路径编辑需要单个目标。"));

        // reparseEdit：完整 REPARSE_DATA_BUFFER 的十六进制；各操作下都显示，便于先查看现有数据。
        //             只有“写入原始缓冲”时可编辑，其它操作下只读，暂存时也只在写入操作下读取它。
        auto* reparseEdit = new CodeTextEdit(reparseSection.form);
        reparseEdit->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        reparseEdit->setPlaceholderText(QStringLiteral("完整 REPARSE_DATA_BUFFER 十六进制，包含 Tag/Length/Reserved"));
        reparseEdit->setMinimumHeight(80);
        reparseEdit->setMaximumHeight(140);
        // reparseDataRow：原始缓冲字段行；说明行随操作切换为“只读查看”或“写入要求”，
        //                只读与说明行的初始状态由下方 refreshRows() 按默认操作“不修改”设置。
        ks::ui::ParameterFieldRow* reparseDataRow = reparseSection.form->addField(
            QStringLiteral("原始缓冲"), reparseEdit,
            QStringLiteral("当前只读；选择“写入原始缓冲”后可编辑"));
        // loadReparseButton：读取当前原始缓冲填入编辑器；只读取不写入，任何操作下都可用。
        QPushButton* loadReparseButton = new QPushButton(QStringLiteral("读取当前原始缓冲"), reparseSection.form);
        loadReparseButton->setToolTip(QStringLiteral("读取文件现有的重解析数据作为修改起点"));
        ks::ui::NormalizeToolbarControl(loadReparseButton);
        reparseSection.form->addWideField(
            ks::ui::ParameterForm::combineFields({ loadReparseButton }, -1, reparseSection.form));

        // ---------------- 分区 2：PE 资源 ----------------
        const MetadataSection resourceSection = CreateMetadataSection(page,
            QStringLiteral("PE 资源"),
            QStringLiteral("替换或删除可执行文件中的一个资源"));
        // 逐页引导目标：PE 资源分区。
        resourceSection.group->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_pe_resource"));
        // resourcePreset：常用资源预设，选择后自动填写类型、名称与数据格式。
        QComboBox* resourcePreset = new QComboBox(resourceSection.form);
        resourcePreset->addItems(QStringList{
            QStringLiteral("VERSIONINFO（RT_VERSION #16）"),
            QStringLiteral("Manifest（RT_MANIFEST #24）"),
            QStringLiteral("其它资源") });
        resourceSection.form->addField(QStringLiteral("常用资源"), resourcePreset,
            QStringLiteral("选择后自动填写类型、名称与数据格式"));
        // typeCombo：资源类型；接受列表外的编号（0-65535），“按名称指定”时显示名称输入。
        auto* typeCombo = new ks::ui::EnumValueCombo(resourceSection.form);
        typeCombo->setOptions(buildResourceTypeOptions());
        typeCombo->setRawRange(0, 65535);
        typeCombo->setValueDisplayRadix(10);
        typeCombo->setValue(kVersionResourceType);
        typeCombo->setToolTip(QStringLiteral("可从列表选择，也可直接输入类型编号"));
        resourceSection.form->addField(QStringLiteral("类型"), typeCombo);
        // typeNameEdit：文字形式的资源类型名称，仅“按名称指定”时显示。
        QLineEdit* typeNameEdit = new QLineEdit(resourceSection.form);
        ks::ui::ParameterFieldRow* typeNameRow = resourceSection.form->addField(
            QStringLiteral("类型名称"), typeNameEdit, QStringLiteral("文字形式的资源类型，如 MUI"));
        // resourceNameEdit：资源名称或编号，“#数字”表示编号。
        QLineEdit* resourceNameEdit = new QLineEdit(QStringLiteral("#1"), resourceSection.form);
        resourceSection.form->addField(QStringLiteral("名称 / ID"), resourceNameEdit,
            QStringLiteral("#数字表示编号，其它文字按名称匹配"));
        // languageCombo：资源语言 LANGID；接受列表外的编号（0-0xFFFF）。
        auto* languageCombo = new ks::ui::EnumValueCombo(resourceSection.form);
        languageCombo->setOptions(buildLanguageOptions());
        languageCombo->setRawRange(0, 0xFFFF);
        languageCombo->setValueDisplayRadix(16);
        languageCombo->setValue(0);
        languageCombo->setToolTip(QStringLiteral("可从列表选择，也可直接输入 0x 开头的语言编号"));
        resourceSection.form->addField(QStringLiteral("语言 ID"), languageCombo,
            QStringLiteral("须与文件中的资源语言一致"));
        // removeResourceCheck：删除该资源（勾选后隐藏数据相关字段）。
        QCheckBox* removeResourceCheck = new QCheckBox(QStringLiteral("删除该资源"), resourceSection.form);
        ks::ui::ParameterFieldRow* removeRow = resourceSection.form->addWideField(removeResourceCheck,
            QStringLiteral("保存后该资源从文件中移除"));
        removeRow->setRisky(true);
        // resourceFormatCombo / loadResourceButton：数据格式（索引 0 文本、1 十六进制）与读取按钮。
        QComboBox* resourceFormatCombo = new QComboBox(resourceSection.form);
        resourceFormatCombo->addItems(QStringList{ QStringLiteral("文本 UTF-8"), QStringLiteral("十六进制") });
        resourceFormatCombo->setCurrentIndex(1);
        QPushButton* loadResourceButton = new QPushButton(QStringLiteral("读取当前资源"), resourceSection.form);
        loadResourceButton->setToolTip(QStringLiteral("按上方类型、名称与语言读取现有资源"));
        ks::ui::NormalizeToolbarControl(loadResourceButton);
        ks::ui::ParameterFieldRow* formatRow = resourceSection.form->addField(QStringLiteral("数据格式"),
            ks::ui::ParameterForm::combineFields({ resourceFormatCombo, loadResourceButton }, -1, resourceSection.form),
            QStringLiteral("Manifest 用文本，其它资源用十六进制"));
        // resourceDataEdit：要写入的资源数据。
        auto* resourceDataEdit = new CodeTextEdit(resourceSection.form);
        resourceDataEdit->setMinimumHeight(90);
        resourceDataEdit->setMaximumHeight(160);
        ks::ui::ParameterFieldRow* dataRow = resourceSection.form->addField(
            QStringLiteral("资源数据"), resourceDataEdit);

        // ---------------- 分区 3：数字签名 ----------------
        const MetadataSection signatureSection = CreateMetadataSection(page,
            QStringLiteral("数字签名"),
            QStringLiteral("清除后文件不再带有嵌入式签名"));
        // 逐页引导目标：清除数字签名分区。
        signatureSection.group->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_signature"));
        QCheckBox* clearSignatureCheck = new QCheckBox(
            QStringLiteral("保存时清除嵌入式 Authenticode 签名（Catalog 签名不会被删除）"), signatureSection.form);
        ks::ui::ParameterFieldRow* signatureRow = signatureSection.form->addWideField(clearSignatureCheck,
            QStringLiteral("改写 PE 资源同样会使嵌入式签名失效"));
        signatureRow->setRisky(true);

        // 三个分区加入参数区：宽屏时重解析点与签名在左，资源在右。
        workspace->parameters()->addWidget(reparseSection.group);
        workspace->parameters()->addWidget(resourceSection.group);
        workspace->parameters()->addWidget(signatureSection.group);
        ks::ui::ArrangeParameterColumns(workspace->parameters(),
            { reparseSection.group, signatureSection.group }, { resourceSection.group }, 300);

        // ---------------- 字段显隐 ----------------
        // refreshRows：原始缓冲始终可查看，只有写入原始缓冲时可编辑；按名称指定时显示名称；删除资源时隐藏数据。
        const auto refreshRows = [reparseAction, reparseEdit, typeCombo, removeResourceCheck, reparseDataRow,
            typeNameRow, formatRow, dataRow, linkRow, loadRow, statusRow, loadReparseButton]()
            {
                // writeReparse：当前操作是否为“写入原始缓冲”；其它操作下缓冲只读，暂存也不会读取它。
                const bool writeReparse = reparseAction->value() == kReparseWrite;
                const bool typed = reparseAction->value() == 3;
                linkRow->setVisible(typed);
                loadRow->setVisible(typed);
                statusRow->setVisible(typed);
                reparseDataRow->setVisible(!typed);
                loadReparseButton->setVisible(!typed);
                reparseEdit->setReadOnly(!writeReparse);
                reparseDataRow->setHelpText(writeReparse
                    ? QStringLiteral("8 至 16384 字节，含标记、长度与保留字段")
                    : QStringLiteral("当前只读；选择“写入原始缓冲”后可编辑"));
                bool typeValid = false;
                const bool namedType = typeCombo->value(&typeValid) == kNamedResourceType && typeValid;
                typeNameRow->setVisible(namedType);
                const bool removeResource = removeResourceCheck->isChecked();
                formatRow->setVisible(!removeResource);
                dataRow->setVisible(!removeResource);
            };
        refreshRows();
        QObject::connect(reparseAction, &ks::ui::EnumValueCombo::valueChanged, page,
            [refreshRows](qint64) { refreshRows(); });
        QObject::connect(typeCombo, &ks::ui::EnumValueCombo::valueChanged, page,
            [refreshRows](qint64) { refreshRows(); });
        QObject::connect(removeResourceCheck, &QCheckBox::toggled, page,
            [refreshRows](bool) { refreshRows(); });

        // ---------------- 结果区与固定动作栏 ----------------
        QLabel* status = new QLabel(page);
        status->setWordWrap(true);
        workspace->results()->addWidget(status);
        workspace->results()->addStretch(1);
        workspace->setResultsPlaceholder(
            QStringLiteral("本页按钮只会暂存修改。窗口底部“保存全部修改”是唯一写入入口。"));
        QPushButton* stageButton = new QPushButton(QStringLiteral("暂存重解析点 / PE / 签名操作"), page);
        // 逐页引导目标：本页暂存按钮（各元数据子页同名，同一时刻只有当前子页可见）。
        stageButton->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_stage"));
        stageButton->setToolTip(QStringLiteral("加入待保存列表，在窗口底部统一保存"));
        ks::ui::NormalizeToolbarControl(stageButton);
        workspace->actions()->addStretch(1);
        workspace->actions()->addWidget(stageButton);

        // 常用资源预设：VERSIONINFO 与 Manifest 自动填写类型、名称和格式；“其它资源”保持当前输入。
        QObject::connect(resourcePreset, &QComboBox::currentIndexChanged, page,
            [typeCombo, resourceNameEdit, resourceFormatCombo](const int index)
            {
                if (index == 0)
                {
                    typeCombo->setValue(kVersionResourceType);
                    resourceNameEdit->setText(QStringLiteral("#1"));
                    resourceFormatCombo->setCurrentIndex(1);
                }
                else if (index == 1)
                {
                    typeCombo->setValue(kManifestResourceType);
                    resourceNameEdit->setText(QStringLiteral("#1"));
                    resourceFormatCombo->setCurrentIndex(0);
                }
            });

        // 读取当前原始缓冲：后台读取并按十六进制分段写入编辑器；编辑器已被修改则丢弃。
        const auto runRead = context.runRead;
        const auto publishText = context.publishText;
        const auto currentFilePath = context.currentFilePath;
        const auto formatError = context.formatWin32Error;
        QObject::connect(loadReparseButton, &QPushButton::clicked, owner,
            [owner, runRead, publishText, currentFilePath, formatError, loadReparseButton, reparseEdit]()
            {
                const QString path = currentFilePath();
                const int revision = reparseEdit->document()->revision();
                runRead(reparseEdit, loadReparseButton, path,
                    [path](const FileMetadataReadCancel& cancel)
                    {
                        // 后台线程：读取原始缓冲并格式化为十六进制文本。
                        FileMetadataReadValue result;
                        result.bytes = ks::file::metadata::readRawReparseData(path, &result.error);
                        result.format = 1;
                        if (result.error == ERROR_SUCCESS && !cancel->load())
                        {
                            result.text = FormatMetadataHex(result.bytes, cancel);
                        }
                        return result;
                    },
                    [owner, publishText, formatError, reparseEdit, revision](
                        const FileMetadataReadValue& result, QObject* state)
                    {
                        // UI 线程：编辑器已改动则不覆盖；失败弹出错误说明。
                        if (reparseEdit->document()->revision() != revision)
                        {
                            return false;
                        }
                        if (result.error != ERROR_SUCCESS)
                        {
                            QMessageBox::warning(owner, QStringLiteral("重解析点"),
                                QStringLiteral("读取原始缓冲失败：%1").arg(formatError(result.error)));
                            return false;
                        }
                        publishText(reparseEdit, state, result, {});
                        return true;
                    },
                    false);
            });

        // 读取当前资源：按类型、名称、语言读取；这些输入或编辑器在写入期间变化时丢弃结果。
        QObject::connect(loadResourceButton, &QPushButton::clicked, owner,
            [owner, runRead, publishText, currentFilePath, formatError, loadResourceButton, typeCombo,
             typeNameEdit, resourceNameEdit, languageCombo, resourceFormatCombo, resourceDataEdit]()
            {
                // 类型或语言输入不合法时不发起读取。
                bool typeOk = false;
                bool languageOk = false;
                const QString type = resourceTypeText(typeCombo, typeNameEdit, &typeOk);
                const qint64 language = languageCombo->value(&languageOk);
                if (!typeOk || !languageOk)
                {
                    QMessageBox::warning(owner, QStringLiteral("PE 资源"),
                        QStringLiteral("请先选择有效的资源类型和语言。"));
                    return;
                }
                const QString path = currentFilePath();
                const QString name = resourceNameEdit->text();
                const int format = resourceFormatCombo->currentIndex();
                const int revision = resourceDataEdit->document()->revision();
                runRead(resourceDataEdit, loadResourceButton, path,
                    [path, type, name, language, format](const FileMetadataReadCancel& cancel)
                    {
                        // 后台线程：读取资源字节，按所选格式生成文本。
                        FileMetadataReadValue result;
                        result.bytes = ks::file::metadata::readPeResource(
                            path, type, name, static_cast<WORD>(language), &result.error);
                        result.format = format;
                        if (result.error == ERROR_SUCCESS && !cancel->load())
                        {
                            result.text = format == 0
                                ? QString::fromUtf8(result.bytes)
                                : FormatMetadataHex(result.bytes, cancel);
                        }
                        return result;
                    },
                    [owner, publishText, formatError, typeCombo, typeNameEdit, resourceNameEdit,
                     languageCombo, resourceFormatCombo, resourceDataEdit, type, name, language, format,
                     revision](const FileMetadataReadValue& result, QObject* state)
                    {
                        // UI 线程：任一输入或编辑器已变化则不覆盖。
                        bool currentTypeOk = false;
                        bool currentLanguageOk = false;
                        const QString currentType = resourceTypeText(typeCombo, typeNameEdit, &currentTypeOk);
                        const qint64 currentLanguage = languageCombo->value(&currentLanguageOk);
                        if (!currentTypeOk || currentType != type ||
                            resourceNameEdit->text() != name ||
                            !currentLanguageOk || currentLanguage != language ||
                            resourceFormatCombo->currentIndex() != format ||
                            resourceDataEdit->document()->revision() != revision)
                        {
                            return false;
                        }
                        if (result.error != ERROR_SUCCESS)
                        {
                            QMessageBox::warning(owner, QStringLiteral("PE 资源"),
                                QStringLiteral("读取资源失败：%1").arg(formatError(result.error)));
                            return false;
                        }
                        publishText(resourceDataEdit, state, result,
                            { typeCombo, typeNameEdit, resourceNameEdit, languageCombo, resourceFormatCombo });
                        return true;
                    },
                    true);
            });

        // 暂存：校验原始缓冲与资源数据后，逐个目标写入补丁（与原页面字段一致）。
        QObject::connect(loadLinkTarget, &QPushButton::clicked, owner, [runRead, currentFilePath, loadLinkTarget, linkTarget, linkStatus]()
            {
                const QString path = currentFilePath();
                runRead(linkStatus, loadLinkTarget, path,
                    [path](const auto&)
                    {
                        FileMetadataReadValue result;
                        result.bytes = ks::file::metadata::readRawReparseData(path, &result.error);
                        return result;
                    },
                    [path, linkTarget, linkStatus](const FileMetadataReadValue& result, QObject*)
                    {
                        using namespace ks::file::metadata;
                        ReparsePathInfo current;
                        const auto error = result.error == ERROR_SUCCESS ? parseReparsePath(result.bytes, current) : result.error;
                        const QByteArray draftBase = linkTarget->property("ks_file_reparse_baseline").toByteArray();
                        if (error == ERROR_SUCCESS && linkTarget->isModified() && !draftBase.isEmpty()
                            && (draftBase != result.bytes || linkTarget->property("ks_metadata_draft_file").toULongLong() != result.identity.fileIndex
                                || linkTarget->property("ks_metadata_draft_volume").toUInt() != result.identity.volumeSerialNumber))
                        {
                            linkTarget->setEnabled(false);
                            linkStatus->setText(ks::i18n::sourceText(QStringLiteral(
                                "链接状态在起草后已变化。草稿已保留，请重新打开属性窗口后核对。")));
                            return false;
                        }
                        linkTarget->setProperty("ks_file_reparse_baseline", QVariant());
                        linkTarget->setEnabled(error == ERROR_SUCCESS && current.editable);
                        if (error != ERROR_SUCCESS)
                        {
                            linkStatus->setText(ks::i18n::sourceText(QStringLiteral("无法解码链接目标。Win32 错误 %1")).arg(error));
                            return false;
                        }
                        const QString kind = current.kind == ReparsePathKind::Junction ? QStringLiteral("目录联接")
                            : current.kind == ReparsePathKind::RelativeSymlink ? QStringLiteral("相对符号链接")
                            : QStringLiteral("绝对符号链接");
                        linkStatus->setText(ks::i18n::sourceText(QStringLiteral("当前类型：%1\n当前目标：%2"))
                            .arg(ks::i18n::sourceText(kind), current.target.isEmpty() ? current.substituteName : current.target));
                        if (current.editable)
                        {
                            linkTarget->setProperty("ks_file_reparse_baseline", result.bytes);
                            linkTarget->setProperty("ks_file_reparse_baseline_path", path);
                            {
                                linkTarget->setProperty("ks_metadata_draft_file", QVariant::fromValue<qulonglong>(result.identity.fileIndex));
                                linkTarget->setProperty("ks_metadata_draft_volume", QVariant::fromValue<quint32>(result.identity.volumeSerialNumber));
                            }
                            if (!linkTarget->isModified()) linkTarget->setText(current.target);
                        }
                        else linkStatus->setText(linkStatus->text() + QLatin1Char('\n')
                            + ks::i18n::sourceText(QStringLiteral("该目标不支持路径形式编辑。")));
                        return false;
                    }, false);
            });
        const auto matchesDraftTarget = context.matchesDraftTarget;
        const auto ensurePendingPatches = context.ensurePendingPatches;
        const auto forEachPendingPatch = context.forEachPendingPatch;
        const auto updatePendingSaveUi = context.updatePendingSaveUi;
        QObject::connect(stageButton, &QPushButton::clicked, owner,
            [owner, ensurePendingPatches, forEachPendingPatch, updatePendingSaveUi, reparseAction,
             reparseEdit, linkTarget, linkStatus, matchesDraftTarget, currentFilePath, typeCombo, typeNameEdit, resourceNameEdit, languageCombo, resourceFormatCombo,
             removeResourceCheck, resourceDataEdit, clearSignatureCheck, status, workspace]()
            {
                // 补丁尚未就绪时详情窗口会读取目标快照，完成后自动再次点击本按钮。
                if (!ensurePendingPatches())
                {
                    return;
                }

                // 重解析点：仅“写入原始缓冲”时解析并校验长度。
                ks::file::metadata::ReparsePatch reparsePatch;
                const qint64 reparseMode = reparseAction->value();
                if (reparseMode == 1)
                {
                    bool reparseOk = false;
                    reparsePatch.rawBuffer = ParseMetadataHexText(reparseEdit->toPlainText(), &reparseOk);
                    if (!reparseOk || reparsePatch.rawBuffer.size() < 8 ||
                        reparsePatch.rawBuffer.size() > MAXIMUM_REPARSE_DATA_BUFFER_SIZE)
                    {
                        QMessageBox::warning(owner, QStringLiteral("重解析点"),
                            QStringLiteral("原始重解析缓冲必须是 8 到 16384 字节的有效十六进制。"));
                        return;
                    }
                    reparsePatch.update = true;
                }
                else if (reparseMode == 2)
                {
                    reparsePatch.update = true;
                    reparsePatch.remove = true;
                }
                else if (reparseMode == 3)
                {
                    if (!linkTarget->isEnabled()
                        || linkTarget->property("ks_file_reparse_baseline_path").toString() != currentFilePath()
                        || !matchesDraftTarget(linkTarget))
                    {
                        linkStatus->setText(ks::i18n::sourceText(QStringLiteral("暂存前请读取可编辑的当前链接目标。")));
                        return;
                    }
                    const auto error = ks::file::metadata::buildReparsePathPatch(
                        linkTarget->property("ks_file_reparse_baseline").toByteArray(), linkTarget->text(), reparsePatch);
                    if (error != ERROR_SUCCESS)
                    {
                        linkStatus->setText(ks::i18n::sourceText(QStringLiteral("新路径不符合当前链接类型。Win32 错误 %1")).arg(error));
                        return;
                    }
                }

                // 资源：填写了名称且（勾选删除或有数据）才视为要修改资源。
                const bool removeResource = removeResourceCheck->isChecked();
                const QString resourceName = resourceNameEdit->text();
                const bool wantsResource = !resourceName.trimmed().isEmpty() &&
                    (removeResource || !resourceDataEdit->toPlainText().isEmpty());
                bool typeOk = false;
                bool languageOk = false;
                const QString resourceType = resourceTypeText(typeCombo, typeNameEdit, &typeOk);
                const qint64 language = languageCombo->value(&languageOk);
                if (wantsResource && (!typeOk || !languageOk))
                {
                    QMessageBox::warning(owner, QStringLiteral("PE 资源"),
                        QStringLiteral("请先选择有效的资源类型和语言。"));
                    return;
                }
                const bool hasResourceInput = wantsResource && !resourceType.trimmed().isEmpty();

                // 替换资源时取得数据字节（未改动的读取结果直接复用原始字节）。
                QByteArray resourceBytes;
                if (hasResourceInput && !removeResource)
                {
                    bool resourceOk = false;
                    resourceBytes = MetadataEditorBytes(resourceDataEdit, resourceFormatCombo, &resourceOk);
                    if (!resourceOk)
                    {
                        QMessageBox::warning(owner, QStringLiteral("PE 资源"),
                            QStringLiteral("资源十六进制格式无效。"));
                        return;
                    }
                }

                // 逐个目标写入补丁。
                forEachPendingPatch([&](ks::file::metadata::TargetPatch& patch)
                    {
                        if (reparsePatch.update) patch.reparse = reparsePatch;
                        patch.signatureDisposition = clearSignatureCheck->isChecked()
                            ? ks::file::metadata::SignatureDisposition::RemoveEmbedded
                            : ks::file::metadata::SignatureDisposition::Preserve;
                        if (hasResourceInput)
                        {
                            ks::file::metadata::PeResourcePatch resource;
                            resource.type = resourceType.trimmed();
                            resource.name = resourceName.trimmed();
                            resource.language = static_cast<WORD>(language);
                            resource.action = removeResource
                                ? ks::file::metadata::BinaryPatchAction::Remove
                                : ks::file::metadata::BinaryPatchAction::Replace;
                            resource.data = resourceBytes;
                            patch.peResources.push_back(resource);
                        }
                    });
                updatePendingSaveUi();

                // 结果区显示暂存成功。
                if (reparseMode == 3)
                    linkStatus->setText(ks::i18n::sourceText(reparsePatch.update
                        ? QStringLiteral("链接目标已暂存。请通过窗口底部保存。")
                        : QStringLiteral("新路径与读取的链接目标相同。")));
                status->setText(QStringLiteral("● 重解析点 / PE / 签名操作已暂存。"));
                workspace->setResultsReady(true);
            });

        // 参数、结果与固定动作栏由共享工作区统一完成底色、行高与圆角。
        workspace->finish();
        return page;
    }
}
