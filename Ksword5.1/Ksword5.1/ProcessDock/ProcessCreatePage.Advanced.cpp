#include "ProcessCreatePage.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TableContextMenu.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/VisibleTableWidget.h"
#include "../theme.h"

#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QFileDialog>
#include <QGroupBox>
#include <QHeaderView>
#include <QIcon>
#include <QLineEdit>
#include <QMenu>
#include <QPoint>
#include <QPushButton>
#include <QStringList>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QVBoxLayout>

#include <limits>
#include <string>
#include <utility>
#include <vector>

// ============================================================
// ProcessCreatePage.Advanced.cpp
// 作用：创建进程页中的低频分区——令牌特权调整、高级启动信息（默认展开）、安全属性、
//       输出结构初值，以及浏览按钮和特权表的交互。
// ============================================================

namespace
{
    // kUInt16Maximum / kUInt32Maximum / kUInt64Maximum：各宽度字段允许的最大值。
    constexpr quint64 kUInt16Maximum = std::numeric_limits<std::uint16_t>::max();
    constexpr quint64 kUInt32Maximum = std::numeric_limits<std::uint32_t>::max();
    constexpr quint64 kUInt64Maximum = std::numeric_limits<std::uint64_t>::max();
    // kPrivilegeTableMinimumHeight：特权表最小高度，保证在参数滚动区里至少能看到约 6 行。
    constexpr int kPrivilegeTableMinimumHeight = 220;

    // tokenPrivilegeNames 作用：返回完整令牌特权名列表（复用进程模块维护的 Se*Privilege 目录）。
    // 调用方式：构造特权表时调用一次。传入：无。传出：特权名列表，顺序与目录一致。
    QStringList tokenPrivilegeNames()
    {
        QStringList privilegeNames;
        privilegeNames.reserve(static_cast<qsizetype>(ks::process::KnownTokenPrivilegeNames().size()));
        for (const std::string& privilegeName : ks::process::KnownTokenPrivilegeNames())
        {
            privilegeNames.push_back(QString::fromLatin1(privilegeName.c_str()));
        }
        return privilegeNames;
    }
}

QGroupBox* ProcessCreatePage::buildTokenPrivilegeSection()
{
    // 1) 分区骨架：标题 + 用途说明；特权表直接放在分区布局里，保证足够高度。
    auto* group = new QGroupBox(QStringLiteral("令牌特权调整"), m_workspace);
    auto* groupLayout = new QVBoxLayout(group);
    ks::ui::StyleParameterSection(group);
    ks::ui::SetParameterSectionDescription(group, QStringLiteral("逐项选择启用、禁用或移除，“保持”的特权不变"));

    // 2) 特权表：两列（特权名 + 动作下拉框），配置控件不显示表格操作条。
    const QStringList privilegeNames = tokenPrivilegeNames();
    // 行数显式转为 int：QTableWidget 构造参数是 int，QStringList::size() 是 qsizetype。
    m_tokenPrivilegeTable = new ks::ui::VisibleTableWidget(static_cast<int>(privilegeNames.size()), 2, group);
    ks::ui::SetTableActionBarMode(m_tokenPrivilegeTable, ks::ui::TableActionBarMode::None);
    m_tokenPrivilegeTable->setHorizontalHeaderLabels(QStringList{ QStringLiteral("特权"), QStringLiteral("动作") });
    m_tokenPrivilegeTable->horizontalHeader()->setStretchLastSection(true);
    m_tokenPrivilegeTable->verticalHeader()->setVisible(false);
    m_tokenPrivilegeTable->setSelectionMode(QAbstractItemView::NoSelection);
    m_tokenPrivilegeTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_tokenPrivilegeTable->setAlternatingRowColors(true);
    m_tokenPrivilegeTable->setMinimumHeight(kPrivilegeTableMinimumHeight);
    m_tokenPrivilegeTable->setContextMenuPolicy(Qt::CustomContextMenu);
    connect(m_tokenPrivilegeTable, &QTableWidget::customContextMenuRequested, this,
        [this](const QPoint& localPosition) {
            showTokenPrivilegeContextMenu(localPosition);
        });

    // 3) 逐行填充：特权名只读，动作默认“保持”；动作变化时刷新折叠摘要。
    for (int row = 0; row < privilegeNames.size(); ++row)
    {
        auto* nameItem = new QTableWidgetItem(privilegeNames.at(row));
        nameItem->setFlags(nameItem->flags() & ~Qt::ItemIsEditable);
        m_tokenPrivilegeTable->setItem(row, 0, nameItem);

        auto* actionCombo = new QComboBox(m_tokenPrivilegeTable);
        actionCombo->addItem(QStringLiteral("保持"), static_cast<int>(ks::process::TokenPrivilegeAction::Keep));
        actionCombo->addItem(QStringLiteral("启用"), static_cast<int>(ks::process::TokenPrivilegeAction::Enable));
        actionCombo->addItem(QStringLiteral("禁用"), static_cast<int>(ks::process::TokenPrivilegeAction::Disable));
        actionCombo->addItem(QStringLiteral("移除"), static_cast<int>(ks::process::TokenPrivilegeAction::Remove));
        actionCombo->setCurrentIndex(0);
        ks::ui::StylePrimaryCombo(actionCombo);
        connect(actionCombo, &QComboBox::currentIndexChanged, this, [this](int) {
            updateTokenPrivilegeSummary();
        });
        m_tokenPrivilegeTable->setCellWidget(row, 1, actionCombo);
    }
    groupLayout->addWidget(m_tokenPrivilegeTable, 1);

    // 4) 分区内动作：只作用于特权表，纵向排列避免窄列裁切长文字。
    auto* buttonLayout = new QVBoxLayout();
    m_applyTokenPrivilegeButton = new QPushButton(QStringLiteral("仅应用令牌调整（不创建）"), group);
    m_applyTokenPrivilegeButton->setToolTip(QStringLiteral("按来源 PID 打开令牌并调整特权，不创建进程"));
    m_resetTokenPrivilegeButton = new QPushButton(QStringLiteral("重置全部特权动作为保持"), group);
    m_resetTokenPrivilegeButton->setToolTip(QStringLiteral("全部动作改回“保持”，不会修改令牌"));
    ks::ui::ApplyFlatButtonTheme(m_applyTokenPrivilegeButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    ks::ui::ApplyFlatButtonTheme(m_resetTokenPrivilegeButton, ks::ui::FlatButtonTone::Neutral, ks::ui::FlatButtonAppearance::Solid);
    ks::ui::NormalizeToolbarControl(m_applyTokenPrivilegeButton);
    ks::ui::NormalizeToolbarControl(m_resetTokenPrivilegeButton);
    buttonLayout->addWidget(m_applyTokenPrivilegeButton);
    buttonLayout->addWidget(m_resetTokenPrivilegeButton);
    groupLayout->addLayout(buttonLayout);
    return group;
}

QGroupBox* ProcessCreatePage::buildAdvancedStartupSection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("高级启动信息"),
        QStringLiteral("结构大小、保留字段与标准句柄，通常保持默认"),
        &form);

    // 1) 结构大小与保留字段：只用于测试系统对异常值的处理。
    m_cbEdit = createNumberEdit(form, kUInt32Maximum);
    form->addField(QStringLiteral("结构大小"), m_cbEdit, QStringLiteral("0 表示使用结构的实际大小"))
        ->setToolTip(QStringLiteral("cb"));
    m_reservedEdit = new QLineEdit(form);
    form->addField(QStringLiteral("保留字符串"), m_reservedEdit, QStringLiteral("系统要求为空，仅用于测试"))
        ->setToolTip(QStringLiteral("lpReserved"));
    m_cbReserved2Edit = createNumberEdit(form, kUInt16Maximum);
    form->addField(QStringLiteral("保留数据长度"), m_cbReserved2Edit, QStringLiteral("通常为 0"))
        ->setToolTip(QStringLiteral("cbReserved2"));
    m_reserved2PtrEdit = createNumberEdit(form, kUInt64Maximum);
    form->addField(QStringLiteral("保留数据地址"), m_reserved2PtrEdit, QStringLiteral("通常为 0"))
        ->setToolTip(QStringLiteral("lpReserved2"));

    // 2) 标准句柄：需在启动标志中勾选“使用标准句柄”才会被系统使用。
    m_stdInputEdit = createNumberEdit(form, kUInt64Maximum);
    form->addField(QStringLiteral("标准输入句柄"), m_stdInputEdit, QStringLiteral("需勾选使用标准句柄；使用热键时填热键值"))
        ->setToolTip(QStringLiteral("hStdInput"));
    m_stdOutputEdit = createNumberEdit(form, kUInt64Maximum);
    form->addField(QStringLiteral("标准输出句柄"), m_stdOutputEdit, QStringLiteral("需勾选使用标准句柄"))
        ->setToolTip(QStringLiteral("hStdOutput"));
    m_stdErrorEdit = createNumberEdit(form, kUInt64Maximum);
    form->addField(QStringLiteral("标准错误句柄"), m_stdErrorEdit, QStringLiteral("需勾选使用标准句柄"))
        ->setToolTip(QStringLiteral("hStdError"));
    return group;
}

QGroupBox* ProcessCreatePage::buildSecuritySection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("安全属性"),
        QStringLiteral("进程与主线程对象的安全设置，通常无需修改"),
        &form);

    // 1) 进程安全属性：勾选后显示长度、描述符地址与继承选项。
    m_useProcessSecurityCheck = new QCheckBox(QStringLiteral("自定义进程安全属性"), form);
    m_useProcessSecurityCheck->setToolTip(QStringLiteral("lpProcessAttributes"));
    form->addWideField(m_useProcessSecurityCheck);
    m_processSecurityLengthEdit = createNumberEdit(form, kUInt32Maximum);
    m_processSecurityRows.push_back(form->addField(
        QStringLiteral("结构长度"), m_processSecurityLengthEdit, QStringLiteral("0 表示使用结构的实际大小")));
    m_processSecurityDescriptorEdit = createNumberEdit(form, kUInt64Maximum);
    m_processSecurityRows.push_back(form->addField(
        QStringLiteral("安全描述符地址"), m_processSecurityDescriptorEdit, QStringLiteral("当前进程内的地址，0 表示默认安全设置")));
    m_processSecurityInheritCheck = new QCheckBox(QStringLiteral("进程句柄可被继承"), form);
    m_processSecurityInheritCheck->setToolTip(QStringLiteral("bInheritHandle"));
    m_processSecurityRows.push_back(form->addWideField(m_processSecurityInheritCheck));

    // 2) 线程安全属性：结构与进程安全属性相同，作用于主线程对象。
    m_useThreadSecurityCheck = new QCheckBox(QStringLiteral("自定义线程安全属性"), form);
    m_useThreadSecurityCheck->setToolTip(QStringLiteral("lpThreadAttributes"));
    form->addWideField(m_useThreadSecurityCheck);
    m_threadSecurityLengthEdit = createNumberEdit(form, kUInt32Maximum);
    m_threadSecurityRows.push_back(form->addField(
        QStringLiteral("结构长度"), m_threadSecurityLengthEdit, QStringLiteral("0 表示使用结构的实际大小")));
    m_threadSecurityDescriptorEdit = createNumberEdit(form, kUInt64Maximum);
    m_threadSecurityRows.push_back(form->addField(
        QStringLiteral("安全描述符地址"), m_threadSecurityDescriptorEdit, QStringLiteral("当前进程内的地址，0 表示默认安全设置")));
    m_threadSecurityInheritCheck = new QCheckBox(QStringLiteral("线程句柄可被继承"), form);
    m_threadSecurityInheritCheck->setToolTip(QStringLiteral("bInheritHandle"));
    m_threadSecurityRows.push_back(form->addWideField(m_threadSecurityInheritCheck));
    return group;
}

QGroupBox* ProcessCreatePage::buildProcessInfoSection()
{
    ks::ui::ParameterForm* form = nullptr;
    QGroupBox* group = createSection(
        QStringLiteral("输出结构初值"),
        QStringLiteral("创建时由系统填写，这里的初值不会传给系统"),
        &form);

    // 输出结构初值：保留旧页面字段，便于对照；勾选后才显示四个初值。
    m_useProcessInfoCheck = new QCheckBox(QStringLiteral("填写初值"), form);
    m_useProcessInfoCheck->setToolTip(QStringLiteral("lpProcessInformation"));
    m_useProcessInfoCheck->setChecked(true);
    form->addWideField(m_useProcessInfoCheck);

    // 四个初值行：说明行与分区说明一致——成功后由系统填写，初值只作对照、不传给系统。
    // （后端始终传入自己的零初始化缓冲区，这里只读取并校验格式。）
    m_piProcessHandleEdit = createNumberEdit(form, kUInt64Maximum);
    m_processInfoRows.push_back(form->addField(
        QStringLiteral("进程句柄初值"),
        m_piProcessHandleEdit,
        QStringLiteral("成功后系统填入新进程句柄；此值只作对照，不传给系统")));
    m_piThreadHandleEdit = createNumberEdit(form, kUInt64Maximum);
    m_processInfoRows.push_back(form->addField(
        QStringLiteral("线程句柄初值"),
        m_piThreadHandleEdit,
        QStringLiteral("成功后系统填入主线程句柄；此值只作对照，不传给系统")));
    m_piPidEdit = createNumberEdit(form, kUInt32Maximum);
    m_processInfoRows.push_back(form->addField(
        QStringLiteral("进程 ID 初值"),
        m_piPidEdit,
        QStringLiteral("成功后系统填入新进程 PID；此值只作对照，不传给系统")));
    m_piTidEdit = createNumberEdit(form, kUInt32Maximum);
    m_processInfoRows.push_back(form->addField(
        QStringLiteral("线程 ID 初值"),
        m_piTidEdit,
        QStringLiteral("成功后系统填入主线程 ID；此值只作对照，不传给系统")));
    return group;
}

void ProcessCreatePage::showTokenPrivilegeContextMenu(const QPoint& localPosition)
{
    // 特权表复制菜单：只把“特权名\t动作”写入剪贴板，不修改令牌。
    if (m_tokenPrivilegeTable == nullptr)
    {
        return;
    }
    const int rowIndex = m_tokenPrivilegeTable->rowAt(localPosition.y());
    if (rowIndex < 0 || rowIndex >= m_tokenPrivilegeTable->rowCount())
    {
        return;
    }
    m_tokenPrivilegeTable->setCurrentCell(rowIndex, 0);

    // 菜单显式使用不透明主题样式，避免继承透明父级出现黑底黑字。
    QMenu contextMenu(m_tokenPrivilegeTable);
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    QAction* copyRowAction = contextMenu.addAction(
        QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
        QStringLiteral("复制当前行"));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    if (contextMenu.exec(m_tokenPrivilegeTable->viewport()->mapToGlobal(localPosition)) != copyRowAction)
    {
        return;
    }

    // 读取特权名与动作下拉框当前文字，拼成一行 TSV。
    const QTableWidgetItem* privilegeItem = m_tokenPrivilegeTable->item(rowIndex, 0);
    const auto* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(rowIndex, 1));
    QStringList rowFields;
    rowFields.reserve(2);
    rowFields << (privilegeItem != nullptr ? privilegeItem->text() : QString());
    rowFields << (actionCombo != nullptr ? actionCombo->currentText() : QString());
    QApplication::clipboard()->setText(rowFields.join(QChar('\t')));
}

void ProcessCreatePage::resetTokenPrivilegeActions()
{
    if (m_tokenPrivilegeTable == nullptr)
    {
        return;
    }
    // 全部动作改回“保持”；每个下拉框的变化会顺带刷新折叠摘要。
    for (int row = 0; row < m_tokenPrivilegeTable->rowCount(); ++row)
    {
        auto* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(row, 1));
        if (actionCombo != nullptr)
        {
            actionCombo->setCurrentIndex(0);
        }
    }
}

void ProcessCreatePage::updateTokenPrivilegeSummary()
{
    if (m_tokenPrivilegeGroup == nullptr)
    {
        return;
    }
    // 折叠时在标题后写出将调整的特权数量，避免收起的分区里藏着改动。
    // 传中文源文（含已填入的数字），折叠标题绘制时按当前语言翻译，切换语言后自动更新。
    const std::size_t editCount = collectTokenPrivilegeEdits().size();
    const QString summaryText = editCount == 0U
        ? QStringLiteral("全部保持")
        : QStringLiteral("将调整 %1 项").arg(static_cast<qulonglong>(editCount));
    ks::ui::SetFoldParameterSectionSummary(m_tokenPrivilegeGroup, summaryText);
}

std::vector<ks::process::TokenPrivilegeEdit> ProcessCreatePage::collectTokenPrivilegeEdits() const
{
    std::vector<ks::process::TokenPrivilegeEdit> edits;
    if (m_tokenPrivilegeTable == nullptr)
    {
        return edits;
    }

    // 逐行读取：跳过缺失控件与“保持”，其余动作按表格顺序收集（与旧页面一致）。
    for (int row = 0; row < m_tokenPrivilegeTable->rowCount(); ++row)
    {
        const QTableWidgetItem* privilegeItem = m_tokenPrivilegeTable->item(row, 0);
        const auto* actionCombo = qobject_cast<QComboBox*>(m_tokenPrivilegeTable->cellWidget(row, 1));
        if (privilegeItem == nullptr || actionCombo == nullptr)
        {
            continue;
        }
        const auto actionValue = static_cast<ks::process::TokenPrivilegeAction>(actionCombo->currentData().toInt());
        if (actionValue == ks::process::TokenPrivilegeAction::Keep)
        {
            continue;
        }
        ks::process::TokenPrivilegeEdit editItem{};
        editItem.privilegeName = privilegeItem->text().trimmed().toStdString();
        editItem.action = actionValue;
        edits.push_back(std::move(editItem));
    }
    return edits;
}

void ProcessCreatePage::browseApplicationPath()
{
    // 选择可执行文件后自动勾选“指定程序路径”，路径行随即显示。
    const QString filePath = QFileDialog::getOpenFileName(
        this,
        QStringLiteral("选择可执行文件"),
        m_applicationNameEdit != nullptr ? m_applicationNameEdit->text().trimmed() : QString(),
        QStringLiteral("Executable (*.exe);;All Files (*.*)"));
    if (filePath.isEmpty())
    {
        return;
    }
    if (m_applicationNameEdit != nullptr)
    {
        m_applicationNameEdit->setText(filePath);
    }
    if (m_useApplicationNameCheck != nullptr)
    {
        m_useApplicationNameCheck->setChecked(true);
    }
}

void ProcessCreatePage::browseCurrentDirectory()
{
    // 选择目录后自动勾选“指定工作目录”，目录行随即显示。
    const QString startPath = m_currentDirectoryEdit != nullptr
        ? m_currentDirectoryEdit->text().trimmed()
        : QString();
    const QString directoryPath = QFileDialog::getExistingDirectory(
        this,
        QStringLiteral("选择工作目录"),
        startPath);
    if (directoryPath.isEmpty())
    {
        return;
    }
    if (m_currentDirectoryEdit != nullptr)
    {
        m_currentDirectoryEdit->setText(directoryPath);
    }
    if (m_useCurrentDirectoryCheck != nullptr)
    {
        m_useCurrentDirectoryCheck->setChecked(true);
    }
}
