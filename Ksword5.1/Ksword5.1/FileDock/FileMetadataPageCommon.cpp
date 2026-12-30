// ============================================================
// FileMetadataPageCommon.cpp
// 作用：元数据参数子页共用的小工具实现（工作区外壳、分区、结果分组、三态下拉框、
//       十六进制解析与编辑器字节读取）。接口说明见 FileMetadataPageContext.h。
// ============================================================

#include "FileMetadataPageContext.h"

#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"

#include <QComboBox>
#include <QGroupBox>
#include <QLabel>
#include <QPlainTextEdit>
#include <QRegularExpression>
#include <QTextDocument>
#include <QVariant>
#include <QVBoxLayout>

namespace ks::fileui
{
    MetadataPageShell CreateMetadataPageShell(QWidget* parent, const int parameterPercent)
    {
        // 页根四边 6px 留白只由这一层负责，工作区自身不再叠加外边距。
        MetadataPageShell shell;
        shell.page = new QWidget(parent);
        QVBoxLayout* pageLayout = new QVBoxLayout(shell.page);
        pageLayout->setContentsMargins(6, 6, 6, 6);
        pageLayout->setSpacing(6);

        // 参数正文独立滚动、动作栏固定、结果区保留剩余高度（共享 ParameterWorkspace）。
        shell.workspace = new ks::ui::ParameterWorkspace(shell.page, 500);
        if (parameterPercent > 0)
        {
            // 这些子页以参数为主，宽屏时参数栏占较大比例，结果栏只放状态与读取结果。
            shell.workspace->useWideParameterLayout(parameterPercent);
        }
        pageLayout->addWidget(shell.workspace, 1);
        return shell;
    }

    MetadataSection CreateMetadataSection(QWidget* parent, const QString& title, const QString& description)
    {
        // 分组框 + 垂直布局 + 字段表单：表单只取自然高度，剩余高度交给结果区。
        MetadataSection section;
        section.group = new QGroupBox(title, parent);
        QVBoxLayout* sectionLayout = new QVBoxLayout(section.group);
        section.form = new ks::ui::ParameterForm(section.group);
        sectionLayout->addWidget(section.form);

        // 登记为参数分区并在标题下方写一行用途说明。
        ks::ui::StyleParameterSection(section.group);
        if (!description.isEmpty())
        {
            ks::ui::SetParameterSectionDescription(section.group, description);
        }
        return section;
    }

    QGroupBox* CreateMetadataResultGroup(QWidget* parent, const QString& title, QLabel** valueLabelOut)
    {
        // 结果分组：标题 + 可选中、自动换行的内容标签；首次有结果前保持隐藏。
        QGroupBox* group = new QGroupBox(title, parent);
        QVBoxLayout* groupLayout = new QVBoxLayout(group);
        QLabel* valueLabel = new QLabel(group);
        valueLabel->setWordWrap(true);
        valueLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        groupLayout->addWidget(valueLabel);
        ks::ui::StyleParameterSection(group);
        group->setVisible(false);

        // 把内容标签交给调用方，便于读取结果直接写入。
        if (valueLabelOut != nullptr)
        {
            *valueLabelOut = valueLabel;
        }
        return group;
    }

    QComboBox* CreateMetadataChangeStateCombo(QWidget* parent)
    {
        // 三个选项依次为“不修改 / 启用 / 禁用”，itemData 保存 ChangeState 数值，
        // 文字与原页面一致，保存时按 itemData 写入补丁。
        QComboBox* combo = new QComboBox(parent);
        combo->addItem(QStringLiteral("不修改"),
            static_cast<int>(ks::file::metadata::ChangeState::Unchanged));
        combo->addItem(QStringLiteral("启用"),
            static_cast<int>(ks::file::metadata::ChangeState::Enabled));
        combo->addItem(QStringLiteral("禁用"),
            static_cast<int>(ks::file::metadata::ChangeState::Disabled));
        return combo;
    }

    ks::file::metadata::ChangeState MetadataChangeStateFromCombo(const QComboBox* combo)
    {
        // 空指针视为“不修改”，避免页面未创建时误写补丁。
        return combo == nullptr
            ? ks::file::metadata::ChangeState::Unchanged
            : static_cast<ks::file::metadata::ChangeState>(combo->currentData().toInt());
    }

    QByteArray ParseMetadataHexText(const QString& text, bool* okOut)
    {
        // 去掉全部非十六进制字符后，必须剩下偶数个十六进制位才算合法。
        QString normalized = text;
        normalized.remove(QRegularExpression(QStringLiteral("[^0-9A-Fa-f]")));
        const bool valid = (normalized.size() % 2) == 0;
        if (okOut != nullptr)
        {
            *okOut = valid;
        }
        return valid ? QByteArray::fromHex(normalized.toLatin1()) : QByteArray();
    }

    QByteArray MetadataEditorBytes(const QPlainTextEdit* editor, const QComboBox* formatCombo, bool* okOut)
    {
        // 编辑器不存在或读取尚未完整写入时都视为无效，避免把半截数据当作替换内容。
        if (editor == nullptr || editor->property("ks_file_metadata_incomplete").toBool())
        {
            if (okOut != nullptr)
            {
                *okOut = false;
            }
            return {};
        }

        // 自读取后内容与格式都没变：直接复用读取到的原始字节，避免文本往返损失。
        const QVariant original = editor->property("ks_file_metadata_original_bytes");
        const int format = formatCombo == nullptr ? 0 : formatCombo->currentIndex();
        if (original.isValid() &&
            editor->property("ks_file_metadata_original_revision").toInt() == editor->document()->revision() &&
            editor->property("ks_file_metadata_original_format").toInt() == format)
        {
            if (okOut != nullptr)
            {
                *okOut = true;
            }
            return original.toByteArray();
        }

        // 内容已修改：索引 1 按十六进制解析，其它按 UTF-8 文本取字节。
        if (formatCombo != nullptr && formatCombo->currentIndex() == 1)
        {
            return ParseMetadataHexText(editor->toPlainText(), okOut);
        }
        if (okOut != nullptr)
        {
            *okOut = true;
        }
        return editor->toPlainText().toUtf8();
    }

    QString FormatMetadataHex(const QByteArray& bytes, const FileMetadataReadCancel& cancel)
    {
        // digits：十六进制字符表；text：按字节预留“两位 + 分隔符”的输出缓冲。
        static constexpr char digits[] = "0123456789ABCDEF";
        QByteArray text;
        if (!bytes.isEmpty())
        {
            text.reserve(bytes.size() * 3 - 1);
        }

        // 每 256 字节换行并检查一次取消标志，取消时返回空字符串。
        for (qsizetype index = 0; index < bytes.size(); ++index)
        {
            if (index % 256 == 0 && cancel != nullptr && cancel->load())
            {
                return {};
            }
            if (index > 0)
            {
                text.append(index % 256 == 0 ? '\n' : ' ');
            }
            const auto byte = static_cast<unsigned char>(bytes.at(index));
            text.append(digits[byte >> 4]);
            text.append(digits[byte & 15]);
        }
        return QString::fromLatin1(text);
    }
}
