// ============================================================
// FileMetadataShellPage.cpp
// 作用：文件详情“元数据编辑 → Shell 属性”子页。
// - 参数分为“描述”（标题、主题、注释、版权）与“作者与分类”（作者、标签、评分）两个分区；
//   每个字段前有“修改”勾选框，只有勾选的字段才写入；
// - 动作栏固定“读取当前值”（后台读取第一个目标）与“暂存 Shell 属性”；
// - 结果区显示读取 / 暂存状态，首次操作前显示空态说明。
// ============================================================

#include "FileMetadataPages.h"

#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ToolbarMetrics.h"

#include <QApplication>
#include <QCheckBox>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QMetaObject>
#include <QPointer>
#include <QPushButton>
#include <QRunnable>
#include <QSpinBox>
#include <QThreadPool>
#include <QVBoxLayout>

#include <array>
#include <cstddef>

namespace ks::fileui
{
    namespace
    {
        // ShellRow：一个文本属性字段（“修改”勾选框 + 输入框）。
        struct ShellRow
        {
            QCheckBox* update = nullptr; // update：勾选后保存时写入此字段。
            QLineEdit* editor = nullptr; // editor：字段内容，读取当前值时被填充。
        };

        // kShellRowCount：文本属性数量，顺序固定为 标题、主题、作者、标签、注释、版权。
        constexpr std::size_t kShellRowCount = 6;
    }

    QWidget* BuildFileMetadataShellPage(const FileMetadataPageContext& context, QWidget* parent)
    {
        // shell：页根与共享参数工作区；owner：详情窗口（信号上下文）。
        const MetadataPageShell shell = CreateMetadataPageShell(parent, 62);
        QWidget* const page = shell.page;
        ks::ui::ParameterWorkspace* const workspace = shell.workspace;
        QWidget* const owner = context.owner;

        // ---------------- 两个分区 ----------------
        const MetadataSection describeSection = CreateMetadataSection(page,
            QStringLiteral("描述"),
            QStringLiteral("勾选“修改”的字段才会写入，其它保持原值"));
        const MetadataSection categorySection = CreateMetadataSection(page,
            QStringLiteral("作者与分类"),
            QStringLiteral("多个值用英文分号 ; 分隔"));

        // labels：六个文本属性的标签中文源文，下标与补丁字段一一对应。
        const QStringList labels{
            QStringLiteral("标题"),
            QStringLiteral("主题"),
            QStringLiteral("作者（分号分隔）"),
            QStringLiteral("标签 / 关键字（分号分隔）"),
            QStringLiteral("注释"),
            QStringLiteral("版权") };
        // placementOrder：阅读顺序；作者（2）与标签（3）放入“作者与分类”，其余放入“描述”。
        const std::array<int, kShellRowCount> placementOrder{ 0, 1, 4, 5, 2, 3 };
        std::array<ShellRow, kShellRowCount> rows{};

        // 逐行创建“修改”勾选框与输入框，并组合成同一行字段。
        for (const int index : placementOrder)
        {
            const bool categoryField = (index == 2 || index == 3);
            ks::ui::ParameterForm* form = categoryField ? categorySection.form : describeSection.form;
            ShellRow& row = rows[static_cast<std::size_t>(index)];
            row.update = new QCheckBox(QStringLiteral("修改"), form);
            row.update->setToolTip(QStringLiteral("勾选后保存时写入此字段"));
            row.editor = new QLineEdit(form);
            form->addField(labels.at(index),
                ks::ui::ParameterForm::combineFields({ row.update, row.editor }, 1, form));
        }

        // ratingCheck / ratingSpin：评分（0-99），资源管理器按区间显示为 1 至 5 星。
        QCheckBox* ratingCheck = new QCheckBox(QStringLiteral("修改"), categorySection.form);
        ratingCheck->setToolTip(QStringLiteral("勾选后保存时写入此字段"));
        QSpinBox* ratingSpin = new QSpinBox(categorySection.form);
        ratingSpin->setRange(0, 99);
        categorySection.form->addField(QStringLiteral("评分（0-99）"),
            ks::ui::ParameterForm::combineFields({ ratingCheck, ratingSpin }, -1, categorySection.form),
            QStringLiteral("1/25/50/75/99 分别对应 1 至 5 星"));

        // 两个分区加入参数区，宽屏时左右并排。
        workspace->parameters()->addWidget(describeSection.group);
        workspace->parameters()->addWidget(categorySection.group);
        ks::ui::ArrangeParameterColumns(workspace->parameters(),
            { describeSection.group }, { categorySection.group }, 300);

        // ---------------- 结果区：读取与暂存状态 ----------------
        QLabel* status = new QLabel(page);
        status->setWordWrap(true);
        workspace->results()->addWidget(status);
        workspace->results()->addStretch(1);
        workspace->setResultsPlaceholder(QStringLiteral("可从第一个目标读取当前 Shell 属性。"));

        // ---------------- 固定动作栏 ----------------
        QPushButton* loadButton = new QPushButton(QStringLiteral("读取当前值"), page);
        // 逐页引导目标：读取当前值按钮。
        loadButton->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_load"));
        loadButton->setToolTip(QStringLiteral("读取第一个目标的当前值并填入各字段"));
        QPushButton* stageButton = new QPushButton(QStringLiteral("暂存 Shell 属性"), page);
        // 逐页引导目标：本页暂存按钮（各元数据子页同名，同一时刻只有当前子页可见）。
        stageButton->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_stage"));
        stageButton->setToolTip(QStringLiteral("加入待保存列表，在窗口底部统一保存"));
        ks::ui::NormalizeToolbarControl(loadButton);
        ks::ui::NormalizeToolbarControl(stageButton);
        workspace->actions()->addWidget(loadButton);
        workspace->actions()->addStretch(1);
        workspace->actions()->addWidget(stageButton);

        // 读取当前值：后台线程读取，UI 线程填充输入框；页面关闭后迟到的结果直接丢弃。
        const auto currentFilePath = context.currentFilePath;
        const auto formatError = context.formatWin32Error;
        QObject::connect(loadButton, &QPushButton::clicked, owner,
            [owner, currentFilePath, formatError, rows, ratingSpin, status, workspace]()
            {
                status->setText(QStringLiteral("● 正在后台读取 Shell 属性..."));
                workspace->setResultsReady(true);
                // path：第一个目标；各 QPointer 只在 UI 线程读取，用于判断页面是否仍存在。
                const QString path = currentFilePath();
                const QPointer<QWidget> ownerGuard(owner);
                const QPointer<QLabel> statusGuard(status);
                const QPointer<QSpinBox> ratingGuard(ratingSpin);
                auto* task = QRunnable::create([ownerGuard, statusGuard, ratingGuard, path, rows, formatError]()
                    {
                        // 后台线程：只读取 Shell 属性，结果按值投递回 UI 线程。
                        const ks::file::metadata::ShellProperties properties =
                            ks::file::metadata::readShellProperties(path);
                        QMetaObject::invokeMethod(qApp,
                            [ownerGuard, statusGuard, ratingGuard, properties, rows, formatError]()
                            {
                                // 详情窗口或本页已销毁：丢弃结果。
                                if (ownerGuard == nullptr || statusGuard == nullptr || ratingGuard == nullptr)
                                {
                                    return;
                                }
                                if (!properties.ok)
                                {
                                    statusGuard->setText(QStringLiteral("● Shell 属性读取失败：%1")
                                        .arg(formatError(properties.win32Error)));
                                    return;
                                }
                                // values：与 rows 下标一致的六个文本值，多值字段用“; ”连接。
                                const QStringList values{
                                    properties.title,
                                    properties.subject,
                                    properties.authors.join(QStringLiteral("; ")),
                                    properties.keywords.join(QStringLiteral("; ")),
                                    properties.comment,
                                    properties.copyright };
                                for (int index = 0; index < values.size(); ++index)
                                {
                                    QLineEdit* editor = rows[static_cast<std::size_t>(index)].editor;
                                    if (editor != nullptr)
                                    {
                                        editor->setText(values.at(index));
                                    }
                                }
                                ratingGuard->setValue(static_cast<int>(properties.rating));
                                statusGuard->setText(QStringLiteral("● 已读取第一个目标的当前值。"));
                            }, Qt::QueuedConnection);
                    });
                task->setAutoDelete(true);
                QThreadPool::globalInstance()->start(task);
            });

        // 暂存：与原页面相同，逐个目标写入勾选字段与内容。
        const auto ensurePendingPatches = context.ensurePendingPatches;
        const auto forEachPendingPatch = context.forEachPendingPatch;
        const auto updatePendingSaveUi = context.updatePendingSaveUi;
        QObject::connect(stageButton, &QPushButton::clicked, owner,
            [ensurePendingPatches, forEachPendingPatch, updatePendingSaveUi, rows, ratingCheck,
             ratingSpin, status, workspace]()
            {
                // 补丁尚未就绪时详情窗口会读取目标快照，完成后自动再次点击本按钮。
                if (!ensurePendingPatches())
                {
                    return;
                }
                forEachPendingPatch([&](ks::file::metadata::TargetPatch& patch)
                    {
                        auto& shellPatch = patch.shellProperties;
                        shellPatch.updateTitle = rows[0].update->isChecked();
                        shellPatch.title = rows[0].editor->text();
                        shellPatch.updateSubject = rows[1].update->isChecked();
                        shellPatch.subject = rows[1].editor->text();
                        shellPatch.updateAuthors = rows[2].update->isChecked();
                        shellPatch.authors = rows[2].editor->text().split(QLatin1Char(';'), Qt::SkipEmptyParts);
                        shellPatch.updateKeywords = rows[3].update->isChecked();
                        shellPatch.keywords = rows[3].editor->text().split(QLatin1Char(';'), Qt::SkipEmptyParts);
                        shellPatch.updateComment = rows[4].update->isChecked();
                        shellPatch.comment = rows[4].editor->text();
                        shellPatch.updateCopyright = rows[5].update->isChecked();
                        shellPatch.copyright = rows[5].editor->text();
                        shellPatch.updateRating = ratingCheck->isChecked();
                        shellPatch.rating = static_cast<quint32>(ratingSpin->value());
                    });
                status->setText(QStringLiteral("● Shell 属性已暂存。"));
                workspace->setResultsReady(true);
                updatePendingSaveUi();
            });

        // 参数、结果与固定动作栏由共享工作区统一完成底色、行高与圆角。
        workspace->finish();
        return page;
    }
}
