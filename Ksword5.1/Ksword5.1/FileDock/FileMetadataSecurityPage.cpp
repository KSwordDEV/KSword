// ============================================================
// FileMetadataSecurityPage.cpp
// 作用：文件详情“元数据编辑 → 安全描述符”子页。
// - 参数分为三个分区：SDDL 文本、写入范围（位标志勾选 + 原始 SECURITY_INFORMATION）、
//   有效权限检查的账户；
// - 动作栏固定“读取当前 SDDL”“检查有效权限”“暂存安全描述符”；
// - 结果区显示读取 / 暂存状态与有效权限结果，首次操作前显示空态说明。
// 写入范围与原页面的六个勾选框完全等价：阻止继承会同时写入对应的 DACL / SACL。
// ============================================================

#include "FileMetadataPages.h"

#include "../UI/CodeTextEdit.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ToolbarMetrics.h"

#include <QApplication>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPointer>
#include <QPushButton>
#include <QRunnable>
#include <QThreadPool>
#include <QVBoxLayout>

#include <Sddl.h>

#ifndef LABEL_SECURITY_INFORMATION
#define LABEL_SECURITY_INFORMATION 0x00000010L
#endif

namespace ks::fileui
{
    namespace
    {
        // securityBit：把 SECURITY_INFORMATION 常量转成无符号 64 位掩码，避免 L 后缀的符号扩展。
        constexpr quint64 securityBit(const unsigned long value)
        {
            return static_cast<quint64>(static_cast<DWORD>(value));
        }
    }

    QWidget* BuildFileMetadataSecurityPage(const FileMetadataPageContext& context, QWidget* parent)
    {
        // shell：页根与共享参数工作区；owner：详情窗口（信号上下文与消息框父窗口）。
        const MetadataPageShell shell = CreateMetadataPageShell(parent, 62);
        QWidget* const page = shell.page;
        ks::ui::ParameterWorkspace* const workspace = shell.workspace;
        QWidget* const owner = context.owner;

        // ---------------- 分区 1：SDDL 文本 ----------------
        const MetadataSection sddlSection = CreateMetadataSection(page,
            QStringLiteral("安全描述符（SDDL）"),
            QStringLiteral("可先读取当前值，修改后暂存"));
        // 逐页引导目标：SDDL 文本分区。
        sddlSection.group->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_sddl"));
        // sddlEdit：安全描述符的 SDDL 文本，保存事务中通过 Windows 安全 API 写入。
        auto* sddlEdit = new CodeTextEdit(sddlSection.form);
        sddlEdit->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        sddlEdit->setLineNumbersVisible(false);
        sddlEdit->setCompactMode(true);
        sddlEdit->setPlaceholderText(QStringLiteral("例如 O:...G:...D:...S:..."));
        sddlEdit->setMinimumHeight(140);
        sddlSection.form->addWideField(sddlEdit,
            QStringLiteral("O: 所有者，G: 主要组，D: 访问列表，S: 审核列表"));

        // ---------------- 分区 2：写入范围 ----------------
        const MetadataSection scopeSection = CreateMetadataSection(page,
            QStringLiteral("写入范围"),
            QStringLiteral("只写入勾选的部分，其余保持原样"));
        // scopeEditor：SECURITY_INFORMATION 位标志；勾选框按宽度换行，原始值可直接输入。
        auto* scopeEditor = new ks::ui::FlagMaskEditor(scopeSection.form);
        scopeEditor->setFlags({
            { securityBit(OWNER_SECURITY_INFORMATION), QStringLiteral("所有者"),
                QStringLiteral("OWNER_SECURITY_INFORMATION") },
            { securityBit(GROUP_SECURITY_INFORMATION), QStringLiteral("主要组"),
                QStringLiteral("GROUP_SECURITY_INFORMATION") },
            { securityBit(DACL_SECURITY_INFORMATION), QStringLiteral("访问列表（DACL）"),
                QStringLiteral("DACL_SECURITY_INFORMATION") },
            { securityBit(SACL_SECURITY_INFORMATION) | securityBit(LABEL_SECURITY_INFORMATION),
                QStringLiteral("审核列表与完整性标签（SACL）"),
                QStringLiteral("SACL_SECURITY_INFORMATION | LABEL_SECURITY_INFORMATION") },
            { securityBit(PROTECTED_DACL_SECURITY_INFORMATION), QStringLiteral("阻止继承 DACL"),
                QStringLiteral("PROTECTED_DACL_SECURITY_INFORMATION") },
            { securityBit(PROTECTED_SACL_SECURITY_INFORMATION), QStringLiteral("阻止继承 SACL"),
                QStringLiteral("PROTECTED_SACL_SECURITY_INFORMATION") } });
        // 默认只写 DACL，与原页面默认勾选一致。
        scopeEditor->setValue(securityBit(DACL_SECURITY_INFORMATION));
        scopeSection.form->addWideField(scopeEditor,
            QStringLiteral("阻止继承时会同时写入对应的列表；原始值按十六进制"));

        // ---------------- 分区 3：有效权限检查 ----------------
        const MetadataSection effectiveSection = CreateMetadataSection(page,
            QStringLiteral("检查有效权限"),
            QStringLiteral("查询某个账户对此文件实际拥有的权限"));
        // effectiveTrusteeEdit：要检查的账户名或 SID。
        QLineEdit* effectiveTrusteeEdit = new QLineEdit(effectiveSection.form);
        effectiveTrusteeEdit->setPlaceholderText(QStringLiteral(
            "账户或 SID，例如 BUILTIN\\Users / Everyone / S-1-5-32-545"));
        effectiveSection.form->addField(QStringLiteral("账户或 SID"), effectiveTrusteeEdit,
            QStringLiteral("按文件当前的安全描述符计算，不含未保存的修改"));

        // 三个分区加入参数区；宽屏时 SDDL 在左，范围与检查在右。
        workspace->parameters()->addWidget(sddlSection.group);
        workspace->parameters()->addWidget(scopeSection.group);
        workspace->parameters()->addWidget(effectiveSection.group);
        ks::ui::ArrangeParameterColumns(workspace->parameters(),
            { sddlSection.group }, { scopeSection.group, effectiveSection.group }, 300);

        // ---------------- 结果区：状态 + 有效权限 ----------------
        // status：读取 / 暂存状态；effectiveGroup / effectiveResult：有效权限掩码与权限名。
        QLabel* status = new QLabel(page);
        status->setWordWrap(true);
        status->setVisible(false);
        QLabel* effectiveResult = nullptr;
        QGroupBox* effectiveGroup = CreateMetadataResultGroup(page,
            QStringLiteral("有效权限"), &effectiveResult);
        effectiveResult->setText(QStringLiteral("Mask: -"));
        workspace->results()->addWidget(status);
        workspace->results()->addWidget(effectiveGroup);
        workspace->results()->addStretch(1);
        workspace->setResultsPlaceholder(QStringLiteral("可从第一个目标读取 Owner、Group 与 DACL SDDL。"));

        // ---------------- 固定动作栏 ----------------
        QPushButton* loadButton = new QPushButton(QStringLiteral("读取当前 SDDL"), page);
        loadButton->setToolTip(QStringLiteral("读取第一个目标的所有者、组与 DACL"));
        QPushButton* effectiveButton = new QPushButton(QStringLiteral("检查有效权限"), page);
        // 逐页引导目标：检查有效权限按钮。
        effectiveButton->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_effective"));
        effectiveButton->setToolTip(QStringLiteral("计算上方账户对此文件的实际权限"));
        QPushButton* stageButton = new QPushButton(QStringLiteral("暂存安全描述符"), page);
        // 逐页引导目标：本页暂存按钮（各元数据子页同名，同一时刻只有当前子页可见）。
        stageButton->setProperty("ks_tour_target", QStringLiteral("ks_file_metadata_stage"));
        stageButton->setToolTip(QStringLiteral("加入待保存列表，在窗口底部统一保存"));
        ks::ui::NormalizeToolbarControl(loadButton);
        ks::ui::NormalizeToolbarControl(effectiveButton);
        ks::ui::NormalizeToolbarControl(stageButton);
        workspace->actions()->addWidget(loadButton);
        workspace->actions()->addWidget(effectiveButton);
        workspace->actions()->addStretch(1);
        workspace->actions()->addWidget(stageButton);

        // showStatus：在结果区显示一行状态文字并结束空态。
        const auto showStatus = [status, workspace](const QString& text)
            {
                status->setText(text);
                status->setVisible(true);
                workspace->setResultsReady(true);
            };

        // 读取当前 SDDL：后台读取第一个目标，UI 线程写入编辑器；页面关闭后丢弃迟到结果。
        const auto currentFilePath = context.currentFilePath;
        const auto formatError = context.formatWin32Error;
        QObject::connect(loadButton, &QPushButton::clicked, owner,
            [currentFilePath, formatError, sddlEdit, status, showStatus]()
            {
                showStatus(QStringLiteral("● 正在后台读取安全描述符..."));
                const QString path = currentFilePath();
                const QPointer<QPlainTextEdit> editorGuard(sddlEdit);
                const QPointer<QLabel> statusGuard(status);
                auto* task = QRunnable::create([path, editorGuard, statusGuard, formatError]()
                    {
                        // 后台线程：只读取 SDDL 文本与错误码。
                        DWORD error = ERROR_SUCCESS;
                        const QString sddl = ks::file::metadata::readSecurityDescriptorSddl(path, &error);
                        QMetaObject::invokeMethod(qApp,
                            [editorGuard, statusGuard, sddl, error, formatError]()
                            {
                                // 编辑器或状态标签已销毁：丢弃结果。
                                if (editorGuard == nullptr || statusGuard == nullptr)
                                {
                                    return;
                                }
                                if (error != ERROR_SUCCESS)
                                {
                                    statusGuard->setText(QStringLiteral("● SDDL 读取失败：%1")
                                        .arg(formatError(error)));
                                    return;
                                }
                                editorGuard->setPlainText(sddl);
                                statusGuard->setText(QStringLiteral("● 当前 SDDL 已读取。"));
                            }, Qt::QueuedConnection);
                    });
                task->setAutoDelete(true);
                QThreadPool::globalInstance()->start(task);
            });

        // 检查有效权限：按文件当前安全描述符计算；账户输入已变化时丢弃旧结果。
        const auto runRead = context.runRead;
        const auto describeAccessMask = context.describeAccessMask;
        QObject::connect(effectiveButton, &QPushButton::clicked, owner,
            [runRead, currentFilePath, formatError, describeAccessMask, effectiveButton,
             effectiveTrusteeEdit, effectiveResult, effectiveGroup, workspace]()
            {
                const QString path = currentFilePath();
                const QString trustee = effectiveTrusteeEdit->text();
                effectiveGroup->setVisible(true);
                workspace->setResultsReady(true);
                runRead(effectiveResult, effectiveButton, path,
                    [path, trustee, describeAccessMask](const FileMetadataReadCancel&)
                    {
                        // 后台线程：查询掩码并生成“Mask: 0x… · 权限名”文本。
                        FileMetadataReadValue result;
                        DWORD mask = 0;
                        result.error = ks::file::metadata::queryEffectiveAccessMask(path, trustee, &mask);
                        result.text = QStringLiteral("Mask: 0x%1 · %2")
                            .arg(mask, 8, 16, QLatin1Char('0'))
                            .arg(describeAccessMask(mask));
                        return result;
                    },
                    [formatError, effectiveTrusteeEdit, effectiveResult, trustee](
                        const FileMetadataReadValue& result, QObject*)
                    {
                        // UI 线程：账户已改动则不覆盖；否则显示结果或错误说明。
                        if (effectiveTrusteeEdit->text() != trustee)
                        {
                            return false;
                        }
                        effectiveResult->setText(result.error == ERROR_SUCCESS ? result.text
                            : QStringLiteral("检查失败：%1").arg(formatError(result.error)));
                        return false;
                    },
                    false);
            });

        // 暂存：校验 SDDL 语法与写入范围后，逐个目标写入补丁。
        const auto ensurePendingPatches = context.ensurePendingPatches;
        const auto forEachPendingPatch = context.forEachPendingPatch;
        const auto updatePendingSaveUi = context.updatePendingSaveUi;
        QObject::connect(stageButton, &QPushButton::clicked, owner,
            [owner, ensurePendingPatches, forEachPendingPatch, updatePendingSaveUi, formatError,
             sddlEdit, scopeEditor, showStatus]()
            {
                // 补丁尚未就绪时详情窗口会读取目标快照，完成后自动再次点击本按钮。
                if (!ensurePendingPatches())
                {
                    return;
                }

                // 原始值输入不合法时不使用旧值暂存，提示用户先修正。
                if (!scopeEditor->isValid())
                {
                    QMessageBox::warning(owner, QStringLiteral("安全描述符"),
                        QStringLiteral("写入范围的数值无效，请修正后再暂存。"));
                    return;
                }

                // information：勾选的写入范围；阻止继承时补上对应的 DACL / SACL 位。
                SECURITY_INFORMATION information = static_cast<SECURITY_INFORMATION>(scopeEditor->value());
                if ((information & PROTECTED_DACL_SECURITY_INFORMATION) != 0U)
                {
                    information |= DACL_SECURITY_INFORMATION;
                }
                if ((information & PROTECTED_SACL_SECURITY_INFORMATION) != 0U)
                {
                    information |= SACL_SECURITY_INFORMATION;
                }

                // SDDL 与写入范围都必须提供。
                const QString sddl = sddlEdit->toPlainText().trimmed();
                if (information == 0U || sddl.isEmpty())
                {
                    QMessageBox::warning(owner, QStringLiteral("安全描述符"),
                        QStringLiteral("请填写 SDDL 并至少选择一个写入范围。"));
                    return;
                }

                // 先用系统 API 试转换一次，语法错误时直接提示，不进入保存事务。
                PSECURITY_DESCRIPTOR descriptor = nullptr;
                if (::ConvertStringSecurityDescriptorToSecurityDescriptorW(
                    sddl.toStdWString().c_str(), SDDL_REVISION_1, &descriptor, nullptr) == FALSE)
                {
                    // conversionError：转换失败的 Win32 错误码，先保存再构造提示文字。
                    const DWORD conversionError = ::GetLastError();
                    QMessageBox::warning(owner, QStringLiteral("安全描述符"),
                        QStringLiteral("SDDL 格式无效：%1").arg(formatError(conversionError)));
                    return;
                }
                ::LocalFree(descriptor);

                // 逐个目标写入补丁。
                forEachPendingPatch([&](ks::file::metadata::TargetPatch& patch)
                    {
                        patch.security.replaceSddl = true;
                        patch.security.sddl = sddl;
                        patch.security.securityInformation = information;
                    });
                showStatus(QStringLiteral("● 安全描述符已暂存。"));
                updatePendingSaveUi();
            });

        // 参数、结果与固定动作栏由共享工作区统一完成底色、行高与圆角。
        workspace->finish();
        return page;
    }
}
