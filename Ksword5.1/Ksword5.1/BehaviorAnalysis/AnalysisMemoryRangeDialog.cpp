#include "../Framework.h"
#include "AnalysisMemoryRangeDialog.h"
#include "BehaviorInputFormat.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemeStatusRole.h"
#include "../theme.h"

#include <QDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <limits>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    namespace
    {
        // 输入字节数文本：默认十进制，带 0x 前缀时按十六进制；不将前导零解释为八进制。
        std::optional<quint64> ByteCount(const QString& text)
        {
            const auto trimmed = text.trimmed(); // 只忽略首尾空白，不拼接不完整字节或表达式。
            if (trimmed.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
            {
                const auto value = ParseHexAddressText(trimmed); // 与地址共用十六进制解析。
                return value && *value ? std::optional<quint64>(*value) : std::nullopt;
            }
            for (const auto digit : trimmed)
            {
                if (digit < QLatin1Char('0') || digit > QLatin1Char('9'))
                {
                    return std::nullopt;
                }
            }
            bool ok = false; // Qt负责无损64位转换及溢出检测。
            const auto number = trimmed.toULongLong(&ok, 10);
            return ok && number ? std::optional<quint64>(number) : std::nullopt;
        }
    }

    // 导航：行为分析→关系图对象→导出内存；参数执行弹窗复用ParameterWorkspace，结果是范围草稿而非读取成功。
    std::optional<AnalysisMemoryRange> RequestAnalysisMemoryRange(QWidget* parent, quint32 pid,
        quint64 creationTime, bool kernel, std::optional<AnalysisMemoryRange> initial)
    {
        QDialog dialog(parent); // 唯一局部弹窗，取消不修改采样或监控状态。
        // 两种导出都读取目标进程的内存：kernel 为 true 时经驱动读取，否则在用户态读取。
        dialog.setWindowTitle(sourceText(kernel ? QStringLiteral("通过驱动导出进程内存") : QStringLiteral("导出进程内存")));
        dialog.setObjectName(QStringLiteral("behavior_analysis_memory_range"));
        dialog.resize(620, 340);
        auto* root = new QVBoxLayout(&dialog); // 四边留白由共享页根负责。
        root->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(&dialog); // 参数滚动、动作固定、摘要结果独立。
        workspace->useStackedLayout();
        root->addWidget(workspace);
        ks::ui::StylePrimaryContentPanel(&dialog, false); // 显式不透明底色，避免继承工作台透明背景。

        auto* form = new QFormLayout(); // 两个自然高度字段，长标签与窄窗由表单换行。
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        auto* addressInput = new QLineEdit(workspace); // 用户范围起点，支持粘贴原范围地址。
        auto* bytesInput = new QLineEdit(workspace); // 用户范围长度，不自动扩为整个分配。
        addressInput->setObjectName(QStringLiteral("behavior_analysis_dump_address"));
        bytesInput->setObjectName(QStringLiteral("behavior_analysis_dump_bytes"));
        addressInput->setMaxLength(20);
        bytesInput->setMaxLength(20);
        addressInput->setPlaceholderText(QStringLiteral("0x..."));
        addressInput->setToolTip(sourceText(QStringLiteral("十六进制，可带 0x。")));
        bytesInput->setToolTip(sourceText(QStringLiteral("要导出的字节数，默认十进制；带 0x 时按十六进制。")));
        auto* addressRow = new QWidget(workspace); // 地址输入与解析回显同行。
        auto* addressLayout = new QHBoxLayout(addressRow);
        addressLayout->setContentsMargins(0, 0, 0, 0);
        addressLayout->setSpacing(8);
        auto* addressEcho = new QLabel(addressRow); // “= 0x…”解析回显。
        addressLayout->addWidget(addressInput, 1);
        addressLayout->addWidget(addressEcho);
        form->addRow(sourceText(QStringLiteral("起始地址")), addressRow);
        form->addRow(sourceText(QStringLiteral("字节数")), bytesInput);
        workspace->parameters()->addLayout(form);
        if (initial)
        {
            addressInput->setText(QStringLiteral("0x%1").arg(initial->address, 0, 16));
            bytesInput->setText(QString::number(initial->bytes));
        }

        // 摘要始终标明本次冻结对象：进程名 (PID) · 启动于 本地时间。
        auto* summary = new QLabel(workspace);
        summary->setWordWrap(true);
        summary->setTextInteractionFlags(Qt::TextSelectableByMouse);
        summary->setText(sourceText(QStringLiteral("目标：%1")).arg(
            FormatProcessInstance(pid, creationTime, SameInstanceProcessName(pid, creationTime))));
        summary->setToolTip(sourceText(QStringLiteral("创建时间 FILETIME：%1")).arg(creationTime));
        workspace->results()->addWidget(summary);
        auto* status = new QLabel(workspace); // 编辑只产生范围预览，不读取现场、不写输出文件。
        status->setWordWrap(true);
        workspace->results()->addWidget(status);
        workspace->results()->addStretch();

        // 确认按钮写动作本身：先选文件，再执行导出。
        auto* accept = new QPushButton(sourceText(QStringLiteral("选择文件并导出")), workspace);
        accept->setToolTip(sourceText(QStringLiteral("确认范围后选择保存位置，再读取并写入文件。")));
        ks::ui::ApplyFlatButtonTheme(accept, ks::ui::FlatButtonTone::Accent, ks::ui::FlatButtonAppearance::Solid);
        auto* cancel = new QPushButton(sourceText(QStringLiteral("取消")), workspace); // 放弃本次范围，保留原分析对象。
        cancel->setToolTip(sourceText(QStringLiteral("关闭窗口，不导出。")));
        workspace->actions()->addStretch();
        workspace->actions()->addWidget(accept);
        workspace->actions()->addWidget(cancel);

        std::optional<AnalysisMemoryRange> draft; // 当前有效草稿，只在全部数字与范围均有效时产生。
        const auto updateDraft = [&]()
        {
            const auto parsedAddress = ParseHexAddressText(addressInput->text()); // 默认十六进制的起点。
            const auto address = parsedAddress && *parsedAddress ? parsedAddress : std::nullopt;
            const auto bytes = ByteCount(bytesInput->text());
            addressEcho->setText(HexAddressEchoText(addressInput->text()));
            draft.reset();
            if (address && bytes && *bytes <= std::numeric_limits<quint64>::max() - *address &&
                *bytes <= static_cast<quint64>(std::numeric_limits<qint64>::max()))
            {
                draft = AnalysisMemoryRange{*address, *bytes};
            }
            accept->setEnabled(draft.has_value());
            status->setText(draft
                ? sourceText(QStringLiteral("将导出：0x%1 – 0x%2（%3 字节）"))
                    .arg(draft->address, 0, 16).arg(draft->address + draft->bytes - 1, 0, 16).arg(draft->bytes)
                : !address ? sourceText(QStringLiteral("请填写十六进制起始地址。"))
                : sourceText(QStringLiteral("请填写大于 0 的字节数；范围需位于同一块已分配的内存内。")));
            ks::ui::ApplyStatusRole(status, draft ? ks::ui::StatusRole::Info : ks::ui::StatusRole::Warning);
        };
        QObject::connect(addressInput, &QLineEdit::textChanged, &dialog, updateDraft);
        QObject::connect(bytesInput, &QLineEdit::textChanged, &dialog, updateDraft);
        QObject::connect(accept, &QPushButton::clicked, &dialog, &QDialog::accept);
        QObject::connect(cancel, &QPushButton::clicked, &dialog, &QDialog::reject);
        workspace->finish(); // 同类参数页共用输入、滚动和窄窗准备，不另写控件皮肤。
        updateDraft();
        addressInput->setFocus();
        return dialog.exec() == QDialog::Accepted ? draft : std::nullopt;
    }
}
