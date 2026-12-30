#include "DiskRawPeAnalysisDialog.h"

// ============================================================
// DiskRawPeAnalysisDialog.cpp
// 作用：实现原始 PE 分析结果窗口（结构化字段 + 反汇编入口点），内容与拆分前一致。
// ============================================================

#include "../../FileDock/FilePropertyPeAnalyzer.h"
#include "../../UI/DetailDialogChrome.h"
#include "../../UI/KernelDisassemblyDialog.h"
#include "../../UI/StructuredFieldView.h"

#include <QByteArray>
#include <QDialog>
#include <QDialogButtonBox>
#include <QPushButton>
#include <QVBoxLayout>

#include <algorithm>
#include <limits>

namespace ks::misc
{
    void showRawPeAnalysisDialog(
        QWidget* parent,
        const QString& sourcePath,
        const std::vector<std::uint8_t>& fileBytes,
        const ks::file::PeAnalysisResult& analysis)
    {
        // 窗口主体：共享结构化字段视图显示 PE 解析文档。
        QDialog dialog(parent);
        dialog.setWindowTitle(QStringLiteral("原始 PE 分析"));
        dialog.resize(980, 700);
        auto* layout = new QVBoxLayout(&dialog);
        auto* editor = new ks::ui::StructuredFieldView(&dialog);
        editor->setDocument(file_dock_detail::buildPeAnalysisDocument(analysis));
        layout->addWidget(editor, 1);

        // 按钮：关闭 + 反汇编入口点（入口点文件偏移与虚拟地址都合法时才可用）。
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, &dialog);
        auto* disassembleButton = buttons->addButton(
            QStringLiteral("反汇编入口点"),
            QDialogButtonBox::ActionRole);
        disassembleButton->setEnabled(
            analysis.success
            && analysis.entryPointFileOffsetValid
            && analysis.imageBase <= std::numeric_limits<std::uint64_t>::max() - analysis.entryPointRva
            && analysis.entryPointFileOffset < static_cast<std::uint64_t>(fileBytes.size()));
        QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);

        // 反汇编：从入口点文件偏移截取最多 64 KiB，按 PE 位数选择架构。
        QObject::connect(disassembleButton, &QPushButton::clicked, &dialog,
            [&dialog, sourcePath, &fileBytes, &analysis]()
            {
                const qsizetype entryOffset = static_cast<qsizetype>(analysis.entryPointFileOffset);
                const qsizetype codeLength = std::min<qsizetype>(
                    64 * 1024,
                    static_cast<qsizetype>(fileBytes.size()) - entryOffset);
                const QByteArray codeBytes(
                    reinterpret_cast<const char*>(fileBytes.data() + static_cast<std::size_t>(entryOffset)),
                    codeLength);
                ks::ui::KernelDisassemblyDialog disassembly(&dialog);
                disassembly.setSnapshot(
                    codeBytes,
                    analysis.imageBase + analysis.entryPointRva,
                    analysis.isPe64
                        ? ks::ui::DisassemblyArchitecture::X64
                        : ks::ui::DisassemblyArchitecture::X86,
                    QStringLiteral("原始文件 %1 的 PE 入口点").arg(sourcePath));
                disassembly.exec();
            });

        // 详情窗口共享外框：不透明背景与深浅主题由共享入口负责。
        layout->addWidget(buttons);
        ks::ui::ApplyDetailDialogChrome(&dialog);
        dialog.exec();
    }
}
