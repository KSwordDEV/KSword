// ============================================================
// FileMetadataNamePage.cpp
// 作用：文件详情“元数据编辑 → 名称与文件系统”子页。
// - 参数按用途分为四个分区：名称（重命名、8.3 短名）、文件系统属性（大小写敏感、压缩、
//   稀疏、EFS、完整性流）、对象 ID、硬链接；与当前目标无关的字段直接隐藏；
// - 动作栏固定“枚举现有硬链接”与“暂存名称与文件系统修改”；
// - 结果区显示暂存状态与现有硬链接列表，首次操作前显示空态说明；
// - 暂存只写入补丁，真正写入由详情窗口底部“保存全部修改”执行。
// ============================================================

#include "FileMetadataPages.h"

#include "../UI/CodeTextEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ToolbarMetrics.h"

#include <QCheckBox>
#include <QComboBox>
#include <QFileInfo>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QPushButton>
#include <QRegularExpression>
#include <QVBoxLayout>

namespace ks::fileui
{
    namespace
    {
        // 对象 ID 操作取值：与原下拉框的索引一致，保存时按此写入补丁。
        constexpr qint64 kObjectIdKeep = 0;   // kObjectIdKeep：不修改对象 ID。
        constexpr qint64 kObjectIdSet = 1;    // kObjectIdSet：写入下方填写的对象 ID。
        constexpr qint64 kObjectIdRemove = 2; // kObjectIdRemove：删除对象 ID。
    }

    QWidget* BuildFileMetadataNamePage(const FileMetadataPageContext& context, QWidget* parent)
    {
        // shell：页根与共享参数工作区；参数为主，宽屏参数栏占 62%。
        const MetadataPageShell shell = CreateMetadataPageShell(parent, 62);
        QWidget* const page = shell.page;
        ks::ui::ParameterWorkspace* const workspace = shell.workspace;
        // owner：详情窗口，作为信号上下文与消息框父窗口；batchMode：是否多目标。
        QWidget* const owner = context.owner;
        const bool batchMode = context.batchMode;

        // ---------------- 分区 1：名称（仅单个目标可用） ----------------
        const MetadataSection nameSection = CreateMetadataSection(page,
            QStringLiteral("名称"),
            QStringLiteral("修改文件名或 8.3 短名，只对单个目标生效"));
        // 逐页引导目标：名称分区。
        nameSection.group->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_name_section"));
        // renameCheck / renameEdit：是否暂存重命名与新文件名（单文件时预填当前文件名）。
        QCheckBox* renameCheck = new QCheckBox(QStringLiteral("暂存重命名"), nameSection.form);
        QLineEdit* renameEdit = new QLineEdit(nameSection.form);
        renameEdit->setText(batchMode ? QString() : QFileInfo(context.currentFilePath()).fileName());
        renameCheck->setEnabled(!batchMode);
        renameEdit->setEnabled(!batchMode);
        ks::ui::ParameterFieldRow* renameCheckRow = nameSection.form->addWideField(renameCheck);
        ks::ui::ParameterFieldRow* renameRow = nameSection.form->addField(
            QStringLiteral("新文件名"), renameEdit, QStringLiteral("只填写文件名，不含所在目录"));

        // shortNameCheck / shortNameEdit：是否设置 8.3 短名与短名内容（留空表示清除）。
        QCheckBox* shortNameCheck = new QCheckBox(QStringLiteral("设置 8.3 短文件名"), nameSection.form);
        QLineEdit* shortNameEdit = new QLineEdit(nameSection.form);
        shortNameEdit->setPlaceholderText(QStringLiteral("例如 SAMPLE~1.TXT；留空可清除短名"));
        shortNameCheck->setEnabled(!batchMode);
        shortNameEdit->setEnabled(!batchMode);
        ks::ui::ParameterFieldRow* shortNameCheckRow = nameSection.form->addWideField(shortNameCheck);
        ks::ui::ParameterFieldRow* shortNameRow = nameSection.form->addField(
            QStringLiteral("短文件名"), shortNameEdit, QStringLiteral("仅 NTFS 卷支持短名"));
        // nameBatchNote：批量模式下替代上面四行的说明。
        ks::ui::ParameterFieldRow* nameBatchNote = nameSection.form->addNote(
            QStringLiteral("批量模式下不能重命名或设置短名"));

        // ---------------- 分区 2：文件系统属性（三态：不修改 / 启用 / 禁用） ----------------
        const MetadataSection fsSection = CreateMetadataSection(page,
            QStringLiteral("文件系统属性"),
            QStringLiteral("选“启用”或“禁用”才写入，“不修改”保持原样"));
        // caseSensitiveCombo：目录大小写敏感；保存时文件目标会忽略此项。
        QComboBox* caseSensitiveCombo = CreateMetadataChangeStateCombo(fsSection.form);
        fsSection.form->addField(QStringLiteral("目录大小写敏感"), caseSensitiveCombo,
            QStringLiteral("只对目录生效，文件会忽略此项"));
        // compressionCombo：NTFS 透明压缩。
        QComboBox* compressionCombo = CreateMetadataChangeStateCombo(fsSection.form);
        fsSection.form->addField(QStringLiteral("NTFS 压缩"), compressionCombo,
            QStringLiteral("透明压缩文件内容，读取时自动解压"));
        // sparseCombo：稀疏文件；保存时目录目标会忽略此项。
        QComboBox* sparseCombo = CreateMetadataChangeStateCombo(fsSection.form);
        fsSection.form->addField(QStringLiteral("稀疏文件"), sparseCombo,
            QStringLiteral("只对文件生效，目录会忽略此项"));
        // encryptionCombo：EFS 加密。
        QComboBox* encryptionCombo = CreateMetadataChangeStateCombo(fsSection.form);
        fsSection.form->addField(QStringLiteral("EFS 加密"), encryptionCombo,
            QStringLiteral("使用当前账户的 EFS 证书加密内容"));
        // integrityCombo：完整性流（Integrity Stream），悬停提示保留原名称。
        QComboBox* integrityCombo = CreateMetadataChangeStateCombo(fsSection.form);
        ks::ui::ParameterFieldRow* integrityRow = fsSection.form->addField(QStringLiteral("完整性流"),
            integrityCombo, QStringLiteral("为数据保存校验和，仅 ReFS 卷支持"));
        integrityRow->setToolTip(QStringLiteral("Integrity Stream"));

        // ---------------- 分区 3：对象 ID ----------------
        const MetadataSection objectIdSection = CreateMetadataSection(page,
            QStringLiteral("对象 ID"),
            QStringLiteral("NTFS 用于跟踪文件的唯一标识"));
        // objectIdAction：对象 ID 操作，只能从列表选择；说明行随选项变化。
        auto* objectIdAction = new ks::ui::EnumValueCombo(objectIdSection.form);
        objectIdAction->setRawInputAllowed(false);
        objectIdAction->setValueDisplayRadix(0);
        objectIdAction->addOption(kObjectIdKeep, QStringLiteral("不修改"),
            QStringLiteral("保留现有对象 ID"));
        objectIdAction->addOption(kObjectIdSet, QStringLiteral("设置 Object ID"),
            QStringLiteral("写入下方填写的对象 ID"));
        objectIdAction->addOption(kObjectIdRemove, QStringLiteral("删除 Object ID"),
            QStringLiteral("删除后快捷方式可能找不到移动后的文件"), true);
        objectIdAction->setValue(kObjectIdKeep);
        objectIdSection.form->addField(QStringLiteral("操作"), objectIdAction);
        // objectIdEdit：要写入的对象 ID 十六进制，仅“设置”时显示。
        QLineEdit* objectIdEdit = new QLineEdit(objectIdSection.form);
        objectIdEdit->setPlaceholderText(QStringLiteral("16 字节或完整 64 字节十六进制"));
        ks::ui::ParameterFieldRow* objectIdValueRow = objectIdSection.form->addField(
            QStringLiteral("对象 ID 值"), objectIdEdit,
            QStringLiteral("64 字节时依次为对象 ID、出生卷、出生对象与域 ID"));

        // ---------------- 分区 4：硬链接（仅单个目标可用） ----------------
        const MetadataSection linkSection = CreateMetadataSection(page,
            QStringLiteral("硬链接"),
            QStringLiteral("为同一文件在同一卷上增加路径"));
        // hardLinksEdit：每行一个要新建的硬链接完整路径。
        auto* hardLinksEdit = new CodeTextEdit(linkSection.form);
        hardLinksEdit->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        hardLinksEdit->setLineNumbersVisible(false);
        hardLinksEdit->setCompactMode(true);
        hardLinksEdit->setPlaceholderText(QStringLiteral("每行一个要创建的硬链接完整路径；仅单文件模式可用"));
        hardLinksEdit->setMinimumHeight(64);
        hardLinksEdit->setMaximumHeight(110);
        hardLinksEdit->setEnabled(!batchMode);
        ks::ui::ParameterFieldRow* hardLinksRow = linkSection.form->addField(
            QStringLiteral("新增硬链接"), hardLinksEdit,
            QStringLiteral("每行一个完整路径，须与原文件在同一卷"));
        // linkBatchNote：批量模式下替代硬链接输入的说明。
        ks::ui::ParameterFieldRow* linkBatchNote = linkSection.form->addNote(
            QStringLiteral("批量模式下不能新增或枚举硬链接"));

        // 四个分区按原阅读顺序加入参数区，宽屏时排成两列。
        workspace->parameters()->addWidget(nameSection.group);
        workspace->parameters()->addWidget(fsSection.group);
        workspace->parameters()->addWidget(objectIdSection.group);
        workspace->parameters()->addWidget(linkSection.group);
        ks::ui::ArrangeParameterColumns(workspace->parameters(),
            { nameSection.group, fsSection.group },
            { objectIdSection.group, linkSection.group }, 300);

        // ---------------- 字段显隐：只显示与当前模式相关的行 ----------------
        // refreshRows：按批量模式、两个勾选框与对象 ID 操作刷新各行可见性。
        const auto refreshRows = [batchMode, renameCheck, shortNameCheck, objectIdAction,
            renameCheckRow, renameRow, shortNameCheckRow, shortNameRow, nameBatchNote,
            objectIdValueRow, hardLinksRow, linkBatchNote]()
            {
                renameCheckRow->setVisible(!batchMode);
                renameRow->setVisible(!batchMode && renameCheck->isChecked());
                shortNameCheckRow->setVisible(!batchMode);
                shortNameRow->setVisible(!batchMode && shortNameCheck->isChecked());
                nameBatchNote->setVisible(batchMode);
                objectIdValueRow->setVisible(objectIdAction->value() == kObjectIdSet);
                hardLinksRow->setVisible(!batchMode);
                linkBatchNote->setVisible(batchMode);
            };
        refreshRows();
        QObject::connect(renameCheck, &QCheckBox::toggled, page, [refreshRows](bool) { refreshRows(); });
        QObject::connect(shortNameCheck, &QCheckBox::toggled, page, [refreshRows](bool) { refreshRows(); });
        QObject::connect(objectIdAction, &ks::ui::EnumValueCombo::valueChanged, page,
            [refreshRows](qint64) { refreshRows(); });

        // ---------------- 结果区：暂存状态 + 现有硬链接 ----------------
        // stageStatus：暂存后的状态文字；linkResultGroup / hardLinkQueryResult：硬链接枚举结果。
        QLabel* stageStatus = new QLabel(page);
        stageStatus->setWordWrap(true);
        stageStatus->setVisible(false);
        QLabel* hardLinkQueryResult = nullptr;
        QGroupBox* linkResultGroup = CreateMetadataResultGroup(page,
            QStringLiteral("现有硬链接"), &hardLinkQueryResult);
        hardLinkQueryResult->setText(QStringLiteral("-"));
        workspace->results()->addWidget(stageStatus);
        workspace->results()->addWidget(linkResultGroup);
        workspace->results()->addStretch(1);
        workspace->setResultsPlaceholder(batchMode
            ? QStringLiteral("本页按钮只会暂存修改。窗口底部“保存全部修改”是唯一写入入口。")
            : QStringLiteral("点击“枚举现有硬链接”可列出此文件的全部路径"));

        // ---------------- 固定动作栏 ----------------
        // queryHardLinksButton：后台枚举现有硬链接；stageButton：把本页修改写入暂存补丁。
        QPushButton* queryHardLinksButton = new QPushButton(QStringLiteral("枚举现有硬链接"), page);
        queryHardLinksButton->setToolTip(QStringLiteral("列出此文件在同一卷上的全部路径"));
        queryHardLinksButton->setVisible(!batchMode);
        QPushButton* stageButton = new QPushButton(QStringLiteral("暂存名称与文件系统修改"), page);
        // 逐页引导目标：本页暂存按钮（各元数据子页同名，同一时刻只有当前子页可见）。
        stageButton->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_stage"));
        stageButton->setToolTip(QStringLiteral("加入待保存列表，在窗口底部统一保存"));
        ks::ui::NormalizeToolbarControl(queryHardLinksButton);
        ks::ui::NormalizeToolbarControl(stageButton);
        workspace->actions()->addWidget(queryHardLinksButton);
        workspace->actions()->addStretch(1);
        workspace->actions()->addWidget(stageButton);

        // 枚举硬链接：结果写入结果区标签；失败时显示 Win32 错误说明。
        const auto runRead = context.runRead;
        const auto currentFilePath = context.currentFilePath;
        const auto formatError = context.formatWin32Error;
        QObject::connect(queryHardLinksButton, &QPushButton::clicked, owner,
            [runRead, currentFilePath, formatError, queryHardLinksButton, hardLinkQueryResult,
             linkResultGroup, workspace]()
            {
                // 结果区立即显示硬链接分组，读取期间保留上一次的结果文字。
                const QString path = currentFilePath();
                linkResultGroup->setVisible(true);
                workspace->setResultsReady(true);
                runRead(hardLinkQueryResult, queryHardLinksButton, path,
                    [path](const FileMetadataReadCancel&)
                    {
                        // 后台线程：只读取硬链接名单，不触碰任何控件。
                        FileMetadataReadValue result;
                        const QStringList links = ks::file::metadata::enumerateHardLinks(path, &result.error);
                        result.text = links.join(QLatin1Char('\n'));
                        return result;
                    },
                    [formatError, hardLinkQueryResult](const FileMetadataReadValue& result, QObject*)
                    {
                        // UI 线程：每行一个路径显示；失败显示错误码与系统说明。
                        hardLinkQueryResult->setText(result.error == ERROR_SUCCESS ? result.text
                            : QStringLiteral("枚举失败：%1").arg(formatError(result.error)));
                        return false;
                    },
                    false);
            });

        // 暂存：与原页面相同的校验与补丁字段，批量模式下名称与硬链接保持不修改。
        const auto ensurePendingPatches = context.ensurePendingPatches;
        const auto forEachPendingPatch = context.forEachPendingPatch;
        const auto updatePendingSaveUi = context.updatePendingSaveUi;
        QObject::connect(stageButton, &QPushButton::clicked, owner,
            [owner, batchMode, ensurePendingPatches, forEachPendingPatch, updatePendingSaveUi,
             renameCheck, renameEdit, shortNameCheck, shortNameEdit, caseSensitiveCombo,
             compressionCombo, sparseCombo, encryptionCombo, integrityCombo, objectIdAction,
             objectIdEdit, hardLinksEdit, stageStatus, workspace]()
            {
                // 补丁尚未就绪时详情窗口会读取目标快照，完成后自动再次点击本按钮。
                if (!ensurePendingPatches())
                {
                    return;
                }

                // 对象 ID：仅“设置”时解析并校验长度（16 或 64 字节）。
                const qint64 objectIdMode = objectIdAction->value();
                QByteArray objectIdBytes;
                if (objectIdMode == kObjectIdSet)
                {
                    bool objectIdOk = false;
                    objectIdBytes = ParseMetadataHexText(objectIdEdit->text(), &objectIdOk);
                    if (!objectIdOk || (objectIdBytes.size() != 16 && objectIdBytes.size() != 64))
                    {
                        QMessageBox::warning(owner, QStringLiteral("Object ID"),
                            QStringLiteral("Object ID 必须是 16 字节或完整 64 字节十六进制。"));
                        return;
                    }
                }

                // 硬链接：按行拆分，忽略空行。
                const QStringList hardLinkPaths = hardLinksEdit->toPlainText()
                    .split(QRegularExpression(QStringLiteral("[\\r\\n]+")), Qt::SkipEmptyParts);

                // 逐个目标写入补丁；目录 / 文件不适用的属性保持不修改。
                forEachPendingPatch([&](ks::file::metadata::TargetPatch& patch)
                    {
                        patch.rename = !batchMode && renameCheck->isChecked();
                        patch.newName = renameEdit->text().trimmed();
                        patch.setShortName = !batchMode && shortNameCheck->isChecked();
                        patch.shortName = shortNameEdit->text().trimmed();
                        patch.caseSensitive = patch.snapshot.directory
                            ? MetadataChangeStateFromCombo(caseSensitiveCombo)
                            : ks::file::metadata::ChangeState::Unchanged;
                        patch.compression = MetadataChangeStateFromCombo(compressionCombo);
                        patch.sparse = patch.snapshot.directory
                            ? ks::file::metadata::ChangeState::Unchanged
                            : MetadataChangeStateFromCombo(sparseCombo);
                        patch.encryption = MetadataChangeStateFromCombo(encryptionCombo);
                        patch.integrityStream = MetadataChangeStateFromCombo(integrityCombo);
                        patch.objectId.update = objectIdMode != kObjectIdKeep;
                        patch.objectId.remove = objectIdMode == kObjectIdRemove;
                        patch.objectId.objectId = objectIdBytes;
                        patch.hardLinkPaths = batchMode ? QStringList() : hardLinkPaths;
                    });
                updatePendingSaveUi();

                // 结果区显示暂存成功，提示需要在窗口底部保存。
                stageStatus->setText(QStringLiteral("● 名称与文件系统修改已暂存。"));
                stageStatus->setVisible(true);
                workspace->setResultsReady(true);
            });

        // 参数、结果与固定动作栏由共享工作区统一完成底色、行高与圆角。
        workspace->finish();
        return page;
    }
}
