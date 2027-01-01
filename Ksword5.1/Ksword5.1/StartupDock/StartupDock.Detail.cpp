#include "StartupDock.Internal.h"
#include "StartupEntryDetail.h" // 启动项字段文档：弹窗与页内详情共用同一份构造函数。
#include "../UI/DetailDialogChrome.h"

#include "../UI/StructuredFieldView.h"

using namespace startup_dock_detail;

namespace
{
    // 条目与注册表节点的字段文档构造已移到 StartupEntryDetail.cpp：
    // 弹窗与页内详情（StartupDock.DetailPane.cpp）调用同一份 BuildStartupEntryDetailDocument /
    // BuildStartupRegistryNodeDetailDocument，两处字段、顺序与复制/导出范围保持一致。

    // showStartupDetailDialog：
    // - 作用：统一弹出启动项/注册表节点详细信息窗口；
    // - 调用：右键菜单“查看启动项详细信息”动作触发；
    // - 传入 titleText/detailText：窗口标题与正文；
    // - 传出：无，直接模态显示。
    void showStartupDetailDialog(QWidget* parentWidget, const QString& titleText, const ks::ui::FieldDocument& detailText)
    {
        QDialog detailDialog(parentWidget);
        detailDialog.setObjectName(QStringLiteral("StartupDockDetailDialog"));
        detailDialog.setWindowTitle(titleText);
        detailDialog.resize(1000, 700);
        // 详情弹窗强制使用不透明背景，避免浅色模式下出现黑底。
        detailDialog.setStyleSheet(KswordTheme::OpaqueDialogStyle(detailDialog.objectName()));

        QVBoxLayout* layout = new QVBoxLayout(&detailDialog);
        layout->setContentsMargins(0, 0, 0, 0);
        layout->setSpacing(0);
        layout->addWidget(ks::ui::CreateDetailSummaryHeader(&detailDialog, titleText));
        // 全部字段保留在同一规范文档内，复制全部和导出仍覆盖整个启动项。
        auto* body = new QWidget(&detailDialog);
        auto* bodyLayout = new QVBoxLayout(body);
        bodyLayout->setContentsMargins(16, 12, 16, 12);
        auto* source = new ks::ui::StructuredFieldView(body);
        source->setDocument(detailText);
        bodyLayout->addWidget(ks::ui::CreateDetailFieldProjection(source, body), 1);
        layout->addWidget(body, 1);

        QDialogButtonBox* buttonBox = new QDialogButtonBox(QDialogButtonBox::Close, &detailDialog);
        QObject::connect(buttonBox, &QDialogButtonBox::rejected, &detailDialog, &QDialog::reject);
        QObject::connect(buttonBox, &QDialogButtonBox::accepted, &detailDialog, &QDialog::accept);

        layout->addWidget(buttonBox, 0);
        ks::ui::ApplyDetailDialogChrome(&detailDialog);
        ks::ui::InstallDetailWindowFramework(&detailDialog);
        detailDialog.exec();
    }

    // openFilePropertiesByPath：
    // - 作用：打开 Windows 自带的文件属性对话框；
    // - 调用：右键菜单“Windows 文件属性”动作触发（“KSword 文件属性”走主窗口跳转入口，不经过这里）；
    // - 传入 filePathText：目标文件路径；
    // - 传入 errorTextOut：失败原因输出，可为空；
    // - 传出：返回 true 表示 ShellExecute 成功触发。
    bool openFilePropertiesByPath(const QString& filePathText, QString* errorTextOut)
    {
        if (filePathText.trimmed().isEmpty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = startupText(
                    "startup.dialog.file_properties.error.empty_path",
                    QStringLiteral("文件路径为空。"));
            }
            return false;
        }

        const HINSTANCE shellResult = ::ShellExecuteW(
            nullptr,
            L"properties",
            reinterpret_cast<LPCWSTR>(QDir::toNativeSeparators(filePathText).utf16()),
            nullptr,
            nullptr,
            SW_SHOW);
        if (reinterpret_cast<INT_PTR>(shellResult) <= 32)
        {
            if (errorTextOut != nullptr)
            {
                // 返回值不大于 32 表示 Windows 没有打开属性窗口，常见原因是文件已被删除或移动；
                // 先写用户能做什么，返回值放在末尾括号里。
                *errorTextOut = ks::i18n::sourceText(
                    QStringLiteral("确认文件仍然存在后重试（返回值 %1）"))
                    .arg(reinterpret_cast<INT_PTR>(shellResult));
            }
            return false;
        }
        return true;
    }
}

void StartupDock::showSelectedEntryDetails(const StartupCategory category, QTableWidget* tableWidget)
{
    if (category == StartupCategory::Registry)
    {
        QTreeWidgetItem* currentItem = (m_registryTree != nullptr) ? m_registryTree->currentItem() : nullptr;
        if (currentItem == nullptr)
        {
            return;
        }

        const int entryIndex = findEntryIndexByRegistryTreeItem(currentItem);
        if (entryIndex >= 0 && entryIndex < static_cast<int>(m_entryList.size()))
        {
            const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
            showStartupDetailDialog(
                this,
                startupText("startup.dialog.entry_detail.title", QStringLiteral("启动项详细信息 - %1"))
                    .arg(entry.itemNameText),
                BuildStartupEntryDetailDocument(entry));
        }
        else
        {
            showStartupDetailDialog(
                this,
                startupText("startup.dialog.registry_detail.title", QStringLiteral("注册表位置详细信息")),
                BuildStartupRegistryNodeDetailDocument(currentItem));
        }
        return;
    }

    if (tableWidget == nullptr || tableWidget->currentRow() < 0)
    {
        return;
    }

    const int entryIndex = findEntryIndexByTableRow(category, tableWidget->currentRow());
    if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
    {
        return;
    }

    const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
    showStartupDetailDialog(
        this,
        startupText("startup.dialog.entry_detail.title", QStringLiteral("启动项详细信息 - %1"))
            .arg(entry.itemNameText),
        BuildStartupEntryDetailDocument(entry));
}

void StartupDock::openSelectedFileProperties(const StartupCategory category, QTableWidget* tableWidget)
{
    int entryIndex = -1;
    if (category == StartupCategory::Registry)
    {
        entryIndex = findEntryIndexByRegistryTreeItem(
            m_registryTree != nullptr ? m_registryTree->currentItem() : nullptr);
    }
    else if (tableWidget != nullptr && tableWidget->currentRow() >= 0)
    {
        entryIndex = findEntryIndexByTableRow(category, tableWidget->currentRow());
    }
    if (entryIndex < 0 || entryIndex >= static_cast<int>(m_entryList.size()))
    {
        return;
    }

    const StartupEntry& entry = m_entryList.at(static_cast<std::size_t>(entryIndex));
    if (!entry.canOpenFileLocation || entry.imagePathText.trimmed().isEmpty())
    {
        QMessageBox::information(
            this,
            startupText("startup.dialog.title", QStringLiteral("启动项")),
            startupText(
                "startup.dialog.file_properties.no_path",
                QStringLiteral("该条目没有可查看属性的文件路径。")));
        return;
    }

    QString errorText;
    if (!openFilePropertiesByPath(entry.imagePathText, &errorText))
    {
        QMessageBox::warning(
            this,
            startupText("startup.dialog.title", QStringLiteral("启动项")),
            startupText("startup.dialog.file_properties.failed", QStringLiteral("打开文件属性失败：%1"))
                .arg(errorText));
    }
}
