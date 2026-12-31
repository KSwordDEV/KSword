#include "BehaviorAnalysisNewProjectDialog.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ThemeStatusRole.h"
#include "../theme.h"

#include <QDateTime>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // NameProblem 作用：检查项目名称能否作为 Windows 文件夹名。
    // 入参 name：已去掉首尾空白的名称；返回：问题说明，合法时为空字符串。
    QString NameProblem(const QString& name)
    {
        if (name.isEmpty())
        {
            return sourceText(QStringLiteral("请输入项目名称。"));
        }
        static const QString forbidden = QStringLiteral("\\/:*?\"<>|"); // Windows 文件名禁用字符。
        for (const QChar character : name)
        {
            if (forbidden.contains(character) || character.unicode() < 32)
            {
                return sourceText(QStringLiteral("名称里有 Windows 文件夹名不允许的字符。"));
            }
        }
        if (name == QLatin1String(".") || name == QLatin1String("..") || name.endsWith(u'.'))
        {
            return sourceText(QStringLiteral("名称不能以句点结尾。"));
        }
        if (name.size() > 120)
        {
            return sourceText(QStringLiteral("名称太长，请控制在 120 个字符以内。"));
        }
        return {};
    }
}

// 构造对话框、实时校验名称与同名文件夹，确认后返回清单路径。
QString ChooseNewBehaviorProject(QWidget* parent, const QString& initialParent)
{
    QDialog dialog(parent); // 模态小窗口，关闭即销毁。
    dialog.setWindowTitle(sourceText(QStringLiteral("新建行为分析项目")));
    ks::ui::StyleSecondaryWindow(&dialog);
    auto* layout = new QVBoxLayout(&dialog); // 表单、预览和底部按钮自上而下排列。
    ks::ui::StyleSecondaryContentLayout(layout);

    // 保存位置：只读路径 + 选择按钮；名称：普通输入框。
    auto* form = new QFormLayout(); // 标签与输入同列对齐。
    auto* folderRow = new QWidget(&dialog); // 路径与选择按钮同行。
    auto* folderLayout = new QHBoxLayout(folderRow);
    folderLayout->setContentsMargins(0, 0, 0, 0);
    auto* folder = new QLineEdit(folderRow); // 父文件夹，只能通过选择按钮修改。
    folder->setReadOnly(true);
    folder->setText(QDir::toNativeSeparators(initialParent.isEmpty() ? QDir::homePath() : initialParent));
    auto* browse = new QPushButton(folderRow); // 打开系统文件夹选择器。
    ks::ui::SetThemeButtonIcon(browse, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
    KswordTheme::ApplyStandardIconButtonMetrics(browse);
    browse->setToolTip(sourceText(QStringLiteral("选择保存项目的文件夹")));
    browse->setAccessibleName(browse->toolTip());
    folderLayout->addWidget(folder, 1);
    folderLayout->addWidget(browse);
    form->addRow(sourceText(QStringLiteral("保存位置")), folderRow);
    auto* name = new QLineEdit(&dialog); // 新项目文件夹名，同时作为初始项目标题。
    name->setText(sourceText(QStringLiteral("行为分析-%1"))
        .arg(QDateTime::currentDateTime().toString(QStringLiteral("yyyyMMdd-HHmm"))));
    name->selectAll();
    form->addRow(sourceText(QStringLiteral("项目名称")), name);
    ks::ui::StyleSecondaryForm(form, 96);
    layout->addLayout(form);

    // 预览行：合法时显示将创建的完整路径，否则直接写出问题。
    auto* preview = new QLabel(&dialog); // 实时结果，不弹出额外提示框。
    preview->setWordWrap(true);
    preview->setTextFormat(Qt::PlainText);
    preview->setTextInteractionFlags(Qt::TextSelectableByMouse);
    layout->addWidget(preview);
    layout->addStretch(1);

    auto* buttons = new QDialogButtonBox(&dialog); // 主动作写动作本身。
    QPushButton* create = buttons->addButton(sourceText(QStringLiteral("创建项目")), QDialogButtonBox::AcceptRole);
    buttons->addButton(sourceText(QStringLiteral("取消")), QDialogButtonBox::RejectRole);
    QObject::connect(buttons, &QDialogButtonBox::accepted, &dialog, &QDialog::accept);
    QObject::connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
    layout->addWidget(buttons);
    ks::ui::StyleSecondaryButtonBox(buttons);

    // target：当前输入对应的新项目文件夹绝对路径；校验失败时为空。
    QString target;
    // refresh：每次输入变化时重新校验，并同步按钮可用性和预览文字。
    const auto refresh = [&]()
    {
        const QString trimmed = name->text().trimmed(); // 首尾空白不进入文件夹名。
        const QString problem = NameProblem(trimmed); // 名称本身的问题。
        const QDir parentDir(QDir::fromNativeSeparators(folder->text())); // 当前保存位置。
        const QString candidate = parentDir.absoluteFilePath(trimmed); // 将要创建的文件夹。
        QString message; // 显示在预览行的结论。
        auto role = ks::ui::StatusRole::Error; // 默认按错误着色。
        target.clear();
        if (!problem.isEmpty())
        {
            message = problem;
        }
        else if (!parentDir.exists())
        {
            message = sourceText(QStringLiteral("保存位置不存在，请重新选择。"));
        }
        else if (QFileInfo::exists(candidate))
        {
            message = sourceText(QStringLiteral("已存在同名文件夹，请换一个名称，或用“打开项目”打开它。"));
        }
        else
        {
            target = candidate;
            message = sourceText(QStringLiteral("将创建：%1")).arg(QDir::toNativeSeparators(candidate));
            role = ks::ui::StatusRole::Idle;
        }
        preview->setText(message);
        ks::ui::ApplyStatusRole(preview, role);
        create->setEnabled(!target.isEmpty());
    };
    QObject::connect(name, &QLineEdit::textChanged, &dialog, [&refresh](const QString&) { refresh(); });
    QObject::connect(browse, &QPushButton::clicked, &dialog, [&]()
    {
        const QString chosen = QFileDialog::getExistingDirectory(&dialog,
            sourceText(QStringLiteral("选择保存项目的文件夹")), QDir::fromNativeSeparators(folder->text())); // 取消时不改原位置。
        if (!chosen.isEmpty())
        {
            folder->setText(QDir::toNativeSeparators(chosen));
            refresh();
        }
    });
    refresh();
    dialog.resize(560, dialog.sizeHint().height());
    if (dialog.exec() != QDialog::Accepted || target.isEmpty())
    {
        return {};
    }
    // 确认后文件夹若被别的程序抢先建出，后台创建会按“文件夹已存在”报告，这里不再静默丢弃输入。
    return QDir(target).absoluteFilePath(QStringLiteral("project.ksaproj"));
}
}
