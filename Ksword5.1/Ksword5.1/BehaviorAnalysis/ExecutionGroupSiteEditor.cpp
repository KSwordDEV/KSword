#include "../Framework.h"
#include "ExecutionGroupSiteEditor.h"
#include "GroupControlPresentation.h"
#include "PrivateAddressWatchFields.h"
#include "ProcessModulePickerDialog.h"
#include "RuleConditionEditor.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeBreakpointImageIdentity.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QCryptographicHash>
#include <QDir>
#include <QEvent>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>
#include <QPushButton>
#include <QSignalBlocker>
#include <QVBoxLayout>
#include <algorithm>
#include <limits>
#include <variant>

namespace ks::behavior_analysis
{
    namespace
    {
        using ks::i18n::sourceText;

        // HashResult：后台散列计算的结果，只含值。
        struct HashResult
        {
            QString hex;      // 64 位小写十六进制 SHA256；失败时为空。
            QString error;    // 打开或读取失败的系统说明。
            bool canceled = false; // 被新请求取代时为 true。
        };

        // DefinitionLoad：后台读取项目断点定义的结果，只含值。
        struct DefinitionLoad
        {
            Ksword::BehaviorAnalysis::ProjectResult status; // 打开项目的结果。
            std::vector<ExecutionGroupDefinitionChoice> choices; // 已启用的 RVA 定义。
        };

        // ComputeFileSha256：工作线程按 1 MB 分块读取文件并计算 SHA256；可被取消。
        HashResult ComputeFileSha256(const QString& path, const ks::ui::AsyncOperationToken& token)
        {
            HashResult result; // 本次计算结果。
            QFile file(path);
            if (!file.open(QIODevice::ReadOnly))
            {
                result.error = file.errorString();
                return result;
            }
            QCryptographicHash hash(QCryptographicHash::Sha256); // 流式散列器。
            while (!file.atEnd())
            {
                if (token.isCanceled())
                {
                    result.canceled = true;
                    return result;
                }
                const QByteArray block = file.read(1 << 20); // 本次读取的块。
                if (block.isEmpty() && file.error() != QFileDevice::NoError)
                {
                    result.error = file.errorString();
                    return result;
                }
                hash.addData(block);
            }
            result.hex = QString::fromLatin1(hash.result().toHex()); // toHex 输出小写，符合后台校验格式。
            return result;
        }

        // ReadDefinitions：工作线程只读打开项目，取出已启用、带 ID 的 RVA 断点定义。
        DefinitionLoad ReadDefinitions(const std::wstring& directory, const ks::ui::AsyncOperationToken&)
        {
            DefinitionLoad load; // 本次读取结果。
            Ksword::BehaviorAnalysis::ProjectDocument document; // 只读项目租约，函数返回即释放。
            load.status = document.Open(directory, Ksword::BehaviorAnalysis::ProjectAccess::ReadOnly);
            if (!load.status || document.Info() == nullptr || !document.Info()->settings.breakpointDefinitions)
            {
                return load;
            }
            for (const auto& definition : *document.Info()->settings.breakpointDefinitions)
            {
                const auto* rva = std::get_if<Ksword::BehaviorAnalysis::BreakpointRva>(&definition.location); // 只接受 RVA 定义。
                if (!definition.enabled || rva == nullptr || definition.breakpointDefinitionId.empty())
                {
                    continue;
                }
                ExecutionGroupDefinitionChoice choice; // 下拉框一项。
                choice.id = definition.breakpointDefinitionId;
                choice.moduleName = QString::fromStdString(definition.module.name);
                choice.rva = rva->rva;
                choice.imageSha256 = definition.module.imageSha256;
                if (definition.condition)
                {
                    choice.condition = QString::fromStdString(definition.condition->source);
                }
                load.choices.push_back(std::move(choice));
            }
            return load;
        }
    }

    // 输入父参数区，创建进程、类型、模块位置、散列、定义与条件；无目标控制副作用。
    ExecutionGroupSiteEditor::ExecutionGroupSiteEditor(QWidget* parent) : QWidget(parent)
    {
        auto& language = ks::i18n::LanguageManager::instance(); // 动态双语由共享绑定管理。
        auto* root = new QVBoxLayout(this); // 外层参数分区负责四边留白。
        root->setContentsMargins(0, 0, 0, 0);
        m_identity = new PrivateAddressWatchFields(this);
        root->addWidget(m_identity);
        auto* body = new QWidget(this); // 表单保持自然高度，滚动由 ParameterWorkspace 负责。
        m_form = new QFormLayout(body);
        ks::ui::StyleSecondaryForm(m_form, 100);
        m_form->setContentsMargins(0, 0, 0, 0);
        const auto addRow = [&](const QString& title, QWidget* field)
        {
            auto* label = new QLabel(body); // 标签与真实输入建立键盘伙伴关系。
            label->setBuddy(field);
            language.bindText(label, {}, title);
            m_form->addRow(label, field);
        };

        // 断点类型：索引稳定，翻译不改变解析方式。
        m_kind = new QComboBox(body);
        m_kind->setObjectName(QStringLiteral("execution_group_site_kind"));
        for (const auto& title : {QStringLiteral("模块导出执行"), QStringLiteral("模块 RVA 执行"),
            QStringLiteral("私有地址执行"), QStringLiteral("私有页范围执行"), QStringLiteral("监视映像页写入")})
        {
            m_kind->addItem({});
            language.bindComboBoxItem(m_kind, m_kind->count() - 1, {}, title);
        }
        addRow(QStringLiteral("断点类型"), m_kind);

        // 模块路径：输入框 + 浏览图标按钮。
        m_moduleRow = new QWidget(body);
        auto* moduleLayout = new QHBoxLayout(m_moduleRow);
        moduleLayout->setContentsMargins(0, 0, 0, 0);
        moduleLayout->setSpacing(8);
        m_module = new QLineEdit(m_moduleRow);
        m_module->setObjectName(QStringLiteral("execution_group_module_path"));
        m_module->setMaxLength(32767);
        m_browse = new QPushButton(m_moduleRow);
        language.bindToolTip(m_browse, {}, QStringLiteral("选择模块文件；模块尚未加载时，开始后会等它首次加载再设断点。"));
        m_browse->setAccessibleName(sourceText(QStringLiteral("选择模块文件")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_browse);
        ks::ui::SetThemeButtonIcon(m_browse, QIcon(QStringLiteral(":/Icon/process_open_folder.svg")));
        moduleLayout->addWidget(m_module, 1);
        moduleLayout->addWidget(m_browse);
        ks::ui::NormalizeToolbarLayout(moduleLayout);
        addRow(QStringLiteral("模块路径"), m_moduleRow);

        // 导出名或 RVA：输入框 + “从进程模块选择导出函数”图标按钮；仍可手填。
        m_locationRow = new QWidget(body);
        auto* locationLayout = new QHBoxLayout(m_locationRow);
        locationLayout->setContentsMargins(0, 0, 0, 0);
        locationLayout->setSpacing(8);
        m_location = new QLineEdit(m_locationRow);
        m_location->setMaxLength(4096);
        m_pickExport = new QPushButton(m_locationRow);
        m_pickExport->setObjectName(QStringLiteral("execution_group_pick_export"));
        language.bindToolTip(m_pickExport, {}, QStringLiteral("从进程已加载的模块里选择导出函数，填入模块路径和导出名或 RVA。"));
        m_pickExport->setAccessibleName(sourceText(QStringLiteral("从进程模块选择导出函数")));
        KswordTheme::ApplyStandardIconButtonMetrics(m_pickExport);
        ks::ui::SetThemeButtonIcon(m_pickExport, QIcon(QStringLiteral(":/Icon/process_list.svg")));
        locationLayout->addWidget(m_location, 1);
        locationLayout->addWidget(m_pickExport);
        ks::ui::NormalizeToolbarLayout(locationLayout);
        addRow(QStringLiteral("导出名或 RVA"), m_locationRow);
        language.bindToolTip(m_location, {}, QStringLiteral("导出名区分大小写；RVA 按十六进制填写（可带 0x），须落在指令开头。"));

        // 期望文件 SHA256：输入框 + “从文件计算”。
        m_hashRow = new QWidget(body);
        auto* hashLayout = new QHBoxLayout(m_hashRow);
        hashLayout->setContentsMargins(0, 0, 0, 0);
        hashLayout->setSpacing(8);
        m_imageSha256 = new QLineEdit(m_hashRow);
        m_imageSha256->setObjectName(QStringLiteral("execution_group_expected_image_sha256"));
        m_imageSha256->setMaxLength(128); // 超过 64 位仍保留为非法输入，不截成有效散列后发送。
        language.bindToolTip(m_imageSha256, {}, QStringLiteral("留空不检查。填写后，只有实际加载的模块文件与之相符才设断点。"));
        m_hashButton = new QPushButton(m_hashRow);
        m_hashButton->setObjectName(QStringLiteral("execution_group_compute_sha256"));
        language.bindText(m_hashButton, {}, QStringLiteral("从文件计算"));
        language.bindToolTip(m_hashButton, {}, QStringLiteral("计算“模块路径”中文件的 SHA256 并填入。"));
        hashLayout->addWidget(m_imageSha256, 1);
        hashLayout->addWidget(m_hashButton);
        ks::ui::NormalizeToolbarLayout(hashLayout);
        addRow(QStringLiteral("期望文件 SHA256（可选）"), m_hashRow);

        // 关联断点定义：从项目已保存定义中选择。
        m_definition = new QComboBox(body);
        m_definition->setObjectName(QStringLiteral("execution_group_definition_id"));
        m_definition->addItem(sourceText(QStringLiteral("不关联")), QString());
        language.bindToolTip(m_definition, {}, QStringLiteral("从项目已保存的断点定义中选择，带入 RVA、文件散列和条件。开始前会核对，不符时不附加任何成员。"));
        addRow(QStringLiteral("关联断点定义（可选）"), m_definition);

        // 命中条件：共享条件编辑器，可展开查看可用字段。
        m_condition = new RuleConditionEditor(body);
        m_condition->setObjectName(QStringLiteral("execution_group_condition"));
        m_condition->setMaxLength(8192);
        language.bindToolTip(m_condition, {}, QStringLiteral("只作用于这个成员，加入列表时检查语法；无法判断时保持停下。展开编辑器可查看可用字段。"));
        addRow(QStringLiteral("命中条件"), m_condition);
        root->addWidget(body);

        // 映像页写入的支持范围说明，只在该类型下显示。
        m_writeHint = new QLabel(this);
        m_writeHint->setWordWrap(true);
        language.bindText(m_writeHint, {}, QStringLiteral("只支持 4 KB 对齐、初始可写的映像页，写入前停下。能识别的写入指令（MOV、读改写、交换等）可继续或单步推进，其余保持停下；写入前不能跳出。"));
        ks::ui::StyleParameterSecondaryText(m_writeHint);
        root->addWidget(m_writeHint);

        // 表单下方的说明行：散列计算与定义读取结果。
        m_editorStatus = new QLabel(this);
        m_editorStatus->setWordWrap(true);
        m_editorStatus->setTextFormat(Qt::PlainText);
        m_editorStatus->setVisible(false);
        ks::ui::StyleParameterSecondaryText(m_editorStatus);
        root->addWidget(m_editorStatus);

        // 后台任务：散列计算与定义读取各自单个在途。
        m_hashWorker = new ks::ui::AsyncOperation(this);
        m_hashWorker->setStateChangedCallback([this]()
        {
            m_hashButton->setEnabled(!m_hashWorker->isBusy());
        });
        m_definitionWorker = new ks::ui::AsyncOperation(this);

        // 信号连接：只修改表单，不附加目标。
        connect(m_browse, &QPushButton::clicked, this, [this]
        {
            const auto path = QFileDialog::getOpenFileName(this, sourceText(QStringLiteral("选择模块文件")), m_module->text());
            if (!path.isEmpty())
            {
                m_module->setText(QDir::toNativeSeparators(path)); // 取消选择时保留原输入。
            }
        });
        connect(m_pickExport, &QPushButton::clicked, this, [this] { PickExport(); });
        connect(m_hashButton, &QPushButton::clicked, this, [this] { ComputeImageSha256(); });
        connect(m_definition, &QComboBox::currentIndexChanged, this, [this](int index) { ApplyDefinition(index); });
        connect(m_kind, &QComboBox::currentIndexChanged, this, [this] { UpdateMode(); });
        Retranslate();
        UpdateMode();
    }

    ExecutionGroupSiteEditor::~ExecutionGroupSiteEditor()
    {
        m_hashWorker->close(); // 先关闭回投门禁，迟到结果不再访问本控件。
        m_definitionWorker->close();
    }

    // 语言切换：重写占位符与“不关联”项文字。
    void ExecutionGroupSiteEditor::changeEvent(QEvent* event)
    {
        QWidget::changeEvent(event);
        if (event->type() == QEvent::LanguageChange && m_condition != nullptr)
        {
            Retranslate();
        }
    }

    void ExecutionGroupSiteEditor::Retranslate()
    {
        m_condition->setPlaceholderText(sourceText(QStringLiteral("留空 = 每次命中都停")));
        m_definition->setItemText(0, sourceText(QStringLiteral("不关联")));
    }

    // 输入当前类型索引，只调整对应行；隐藏行原值留作下次编辑。
    void ExecutionGroupSiteEditor::UpdateMode()
    {
        const bool image = m_kind->currentIndex() < 2; // 模块两种定位都不读取私有地址。
        const bool imageWrite = m_kind->currentIndex() == 4; // 映像页写入沿用地址和页数输入。
        m_identity->SetPageExecutionMode(m_kind->currentIndex() == 3 || imageWrite, image, imageWrite);
        m_form->setRowVisible(m_moduleRow, image);
        m_form->setRowVisible(m_locationRow, image);
        m_form->setRowVisible(m_hashRow, image); // 不清除隐藏输入；Prepare 只在模块类型发送。
        m_form->setRowVisible(m_definition, m_kind->currentIndex() == 1); // 定义只发送给模块 RVA 类型。
        m_form->setRowVisible(m_condition, !imageWrite); // 映像页写入暂不支持条件；隐藏的原文保留。
        m_writeHint->setVisible(imageWrite);
    }

    void ExecutionGroupSiteEditor::SetEditorStatus(const QString& text, bool warning)
    {
        m_editorStatus->setText(text);
        m_editorStatus->setVisible(!text.isEmpty());
        ks::ui::SetParameterSecondaryTextTone(m_editorStatus,
            warning ? ks::ui::ParameterTextTone::Warning : ks::ui::ParameterTextTone::Secondary);
    }

    // 后台计算模块文件 SHA256；结果回到界面线程后填入期望值。
    void ExecutionGroupSiteEditor::ComputeImageSha256()
    {
        const QString path = m_module->text().trimmed(); // 点击时冻结的模块路径。
        if (path.isEmpty())
        {
            SetEditorStatus(sourceText(QStringLiteral("先选择模块文件，再计算 SHA256。")), true);
            return;
        }
        SetEditorStatus(sourceText(QStringLiteral("正在计算 SHA256…")), false);
        m_hashWorker->submit<QString, HashResult>(path, ComputeFileSha256,
            [this, path](const HashResult& result, std::uint64_t)
            {
                if (result.canceled)
                {
                    return true;
                }
                if (result.hex.isEmpty())
                {
                    SetEditorStatus(sourceText(QStringLiteral("无法读取模块文件：%1。确认路径正确且有读取权限。")).arg(result.error), true);
                    return true;
                }
                m_imageSha256->setText(result.hex);
                SetEditorStatus(sourceText(QStringLiteral("已从 %1 计算 SHA256。")).arg(QFileInfo(path).fileName()), false);
                return true;
            },
            [this](std::exception_ptr)
            {
                SetEditorStatus(sourceText(QStringLiteral("计算 SHA256 时出错，请重试。")), true);
            });
    }

    // 打开模块选择窗（带导出函数列表）：填入模块路径，选了导出函数时按当前类型填导出名或 RVA；不改目标进程。
    void ExecutionGroupSiteEditor::PickExport()
    {
        PrivateAddressWatchTarget process; // 表单当前所选进程；没选时在选择窗里再选。
        const bool hasProcess = m_identity->Prepare(process, false, false);
        const bool rva = m_kind->currentIndex() == 1; // 模块 RVA 类型填偏移，模块导出类型填名称。
        const QPointer<ExecutionGroupSiteEditor> alive(this); // 模态选择窗期间编辑器可能被销毁。
        const auto picked = PickProcessModule(this, hasProcess ? process.pid : 0U, hasProcess ? process.creation : 0U,
            QFileInfo(m_module->text().trimmed()).fileName(), rva ? ModuleExportUse::Rva : ModuleExportUse::Name,
            m_location->text().trimmed());
        if (!alive || !picked)
        {
            return;
        }
        m_module->setText(QDir::toNativeSeparators(picked->modulePath));
        if (picked->exportEntry)
        {
            m_location->setText(rva ? QStringLiteral("0x%1").arg(picked->exportEntry->rva, 0, 16) : picked->exportEntry->name);
        }
        // 模块来自别的进程（或表单还没选进程）时提醒：目标进程仍以上方选择为准。
        if (!hasProcess || picked->pid != process.pid || picked->creation != process.creation)
        {
            SetEditorStatus(sourceText(QStringLiteral("模块来自 PID %1，上方的目标进程没有随之改变。")).arg(picked->pid), true);
        }
        else
        {
            SetEditorStatus({}, false);
        }
    }

    // 后台读取项目里的断点定义，重建下拉框并保留当前选择。
    void ExecutionGroupSiteEditor::SetProjectDirectory(const QString& directory)
    {
        const QString trimmed = directory.trimmed(); // 项目文件夹或清单路径。
        if (trimmed == m_definitionsDirectory)
        {
            return;
        }
        m_definitionsDirectory = trimmed;
        if (trimmed.isEmpty())
        {
            const QString current = m_definition->currentData().toString(); // 当前选择，载入的列表项可能仍引用它。
            const QSignalBlocker blocker(m_definition);
            m_definitions.clear();
            while (m_definition->count() > 1)
            {
                m_definition->removeItem(1);
            }
            if (!current.isEmpty())
            {
                SelectDefinitionId(current.toStdString());
            }
            SetEditorStatus({}, false);
            return;
        }
        m_definitionWorker->submit<std::wstring, DefinitionLoad>(trimmed.toStdWString(), ReadDefinitions,
            [this, trimmed](const DefinitionLoad& load, std::uint64_t)
            {
                if (trimmed != m_definitionsDirectory)
                {
                    return true; // 读取期间路径又变了，丢弃旧结果。
                }
                const QString current = m_definition->currentData().toString(); // 重建前的选择。
                const QSignalBlocker blocker(m_definition); // 重建期间不触发带入。
                m_definitions = load.choices;
                while (m_definition->count() > 1)
                {
                    m_definition->removeItem(1);
                }
                for (const auto& choice : m_definitions)
                {
                    m_definition->addItem(QStringLiteral("%1!0x%2").arg(choice.moduleName).arg(choice.rva, 0, 16),
                        QString::fromStdString(choice.id));
                }
                if (!current.isEmpty())
                {
                    SelectDefinitionId(current.toStdString());
                }
                if (!load.status)
                {
                    SetEditorStatus(sourceText(QStringLiteral("读不到项目里的断点定义：")) + ProjectResultText(load.status), true);
                }
                else
                {
                    SetEditorStatus(m_definitions.empty()
                        ? sourceText(QStringLiteral("项目里还没有启用的 RVA 断点定义，可在“断点”页保存。")) : QString(), false);
                }
                return true;
            },
            [this](std::exception_ptr)
            {
                SetEditorStatus(sourceText(QStringLiteral("读取断点定义时出错，请重新选择项目文件夹。")), true);
            });
    }

    // 载入列表项时按 ID 选中定义；下拉框中没有时加一个临时项，保证提交时仍发送原 ID。
    void ExecutionGroupSiteEditor::SelectDefinitionId(const std::string& id)
    {
        const QString value = QString::fromStdString(id); // 要选中的定义 ID。
        m_applyingDefinition = true;
        int index = m_definition->findData(value);
        if (index < 0 && !value.isEmpty())
        {
            m_definition->addItem(sourceText(QStringLiteral("定义 %1（未在当前项目找到）")).arg(value.left(8)), value);
            index = m_definition->count() - 1;
        }
        m_definition->setCurrentIndex(index < 0 ? 0 : index);
        m_applyingDefinition = false;
    }

    // 选择定义后带入 RVA、期望散列，条件框为空时带入定义条件；模块路径仍由用户选择本机文件。
    void ExecutionGroupSiteEditor::ApplyDefinition(int index)
    {
        if (m_applyingDefinition || index <= 0)
        {
            return;
        }
        const std::string id = m_definition->itemData(index).toString().toStdString(); // 选中的定义 ID。
        const auto found = std::find_if(m_definitions.begin(), m_definitions.end(), [&](const auto& choice) {
            return choice.id == id;
        });
        if (found == m_definitions.end())
        {
            return;
        }
        m_location->setText(QStringLiteral("0x%1").arg(found->rva, 0, 16));
        if (found->imageSha256)
        {
            m_imageSha256->setText(QString::fromStdString(*found->imageSha256));
        }
        if (!found->condition.isEmpty() && m_condition->text().trimmed().isEmpty())
        {
            m_condition->setText(found->condition);
        }
        // 模块文件名与定义不一致时提醒：开始前的核对会拒绝。
        const QString moduleFile = QFileInfo(m_module->text().trimmed()).fileName(); // 当前模块文件名。
        if (!moduleFile.isEmpty() && moduleFile.compare(found->moduleName, Qt::CaseInsensitive) != 0)
        {
            SetEditorStatus(sourceText(QStringLiteral("所选模块文件与定义的模块（%1）不一致，开始时会被拒绝。")).arg(found->moduleName), true);
        }
        else
        {
            SetEditorStatus(sourceText(QStringLiteral("已带入定义：%1，RVA 0x%2。模块路径请选择本机上的同名文件。"))
                .arg(found->moduleName).arg(found->rva, 0, 16), false);
        }
    }

    // 当前所选进程的进程名：转交共享进程组件，未知时为空。
    QString ExecutionGroupSiteEditor::ProcessName() const
    {
        return m_identity->ProcessName();
    }

    // 当前所选进程的映像路径：转交共享进程组件，未选候选行时为空。
    QString ExecutionGroupSiteEditor::ProcessImagePath() const
    {
        return m_identity->ProcessImagePath();
    }

    // 输入保存的列表项，回填全部参数；实际断点测得的散列不能覆盖期望值。
    void ExecutionGroupSiteEditor::LoadDraft(const execution_group_native::ExecutionGroupSite& site)
    {
        const int kind = site.imageWritePages ? 4 : site.address ? (site.rangeBytes ? 3 : 2) : (site.rva ? 1 : 0); // 写入标志优先。
        m_identity->LoadDraft({site.pid, site.creationFileTime, site.address, site.rangeBytes});
        m_module->setText(QString::fromStdWString(site.modulePath));
        m_location->setText(site.rva ? QStringLiteral("0x%1").arg(*site.rva, 0, 16) : QString::fromStdString(site.exactExport));
        if (!site.address)
        {
            m_imageSha256->setText(site.imageSha256 ? QString::fromStdString(*site.imageSha256) : QString());
        }
        if (site.rva)
        {
            SelectDefinitionId(site.definitionId); // 载入完整保存项，隐藏类型保留之前的输入。
        }
        if (!site.imageWritePages)
        {
            m_condition->setText(QString::fromStdWString(site.conditionSource)); // 写入类型不覆盖隐藏的执行条件。
        }
        m_kind->setCurrentIndex(kind);
        UpdateMode(); // 同类型重载也同步行可见性。
    }

    // 输入表单，输出固定的断点位置或明确错误；条件在任何附加前编译成功。
    bool ExecutionGroupSiteEditor::Prepare(execution_group_native::ExecutionGroupSite& site, QString& error) const
    {
        execution_group_native::ExecutionGroupSite parsed; // 全部校验完成后才替换调用方值。
        PrivateAddressWatchTarget target; // 共享组件解析的进程身份与地址。
        const bool image = m_kind->currentIndex() < 2;
        const bool imageWrite = m_kind->currentIndex() == 4; // 类型在加入/替换时固定，不由地址内容猜测。
        if (!m_identity->Prepare(target, m_kind->currentIndex() == 3 || imageWrite, !image))
        {
            // 优先使用共享组件给出的具体原因（没选进程、读不到启动时间、地址无效等）。
            error = m_identity->MissingReason(m_kind->currentIndex() == 3 || imageWrite, !image);
            if (error.isEmpty())
            {
                error = sourceText(QStringLiteral("请先选择进程，并填写有效地址；页范围须按 4 KB 对齐且不越界。"));
            }
            return false;
        }
        parsed.pid = target.pid;
        parsed.creationFileTime = target.creation;
        parsed.address = target.address;
        parsed.rangeBytes = target.rangeBytes;
        parsed.imageWritePages = imageWrite; // 交给同一后台会话，不创建旁路。
        if (image)
        {
            // 模块路径：与后台一致，只接受带盘符的完整路径。
            const auto module = QDir::toNativeSeparators(m_module->text().trimmed());
            const bool drive = module.size() > 3 && ((module[0] >= QLatin1Char('A') && module[0] <= QLatin1Char('Z')) ||
                (module[0] >= QLatin1Char('a') && module[0] <= QLatin1Char('z')));
            if (!drive || module[1] != QLatin1Char(':') || module[2] != QLatin1Char('\\') ||
                module.contains(QLatin1Char('"')) || module.contains(QLatin1Char('\r')) || module.contains(QLatin1Char('\n')) ||
                module.contains(QChar(0)))
            {
                error = sourceText(QStringLiteral("模块路径须是带盘符的完整路径。"));
                return false;
            }
            parsed.modulePath = module.toStdWString();
            const auto imageSha256 = m_imageSha256->text().toUtf8().toStdString(); // 原文严格校验，不自动转小写或修剪。
            if (!imageSha256.empty())
            {
                if (!execution_group_native::ValidNativeImageSha256(imageSha256))
                {
                    error = sourceText(QStringLiteral("期望文件 SHA256 须为空或 64 位小写十六进制。"));
                    return false;
                }
                parsed.imageSha256 = imageSha256; // 后台对实际加载的文件核对；这里不访问模块文件。
            }
            if (m_kind->currentIndex() == 1)
            {
                parsed.rva = ParseImageExecutionRva(m_location->text()); // 拒绝零、负数及 32 位溢出。
                if (!parsed.rva)
                {
                    error = sourceText(QStringLiteral("请输入非零的 32 位模块 RVA。"));
                    return false;
                }
                parsed.definitionId = m_definition->currentData().toString().toUtf8().toStdString(); // 定义 ID 原样发送。
                if (!parsed.definitionId.empty() && !Ksword::BehaviorAnalysis::ProjectStorage::IsUuid(parsed.definitionId))
                {
                    error = sourceText(QStringLiteral("关联的断点定义无效。重新选择定义。"));
                    return false;
                }
            }
            else
            {
                parsed.exactExport = m_location->text().trimmed().toUtf8().toStdString(); // 保留导出名大小写。
                if (parsed.exactExport.empty() || parsed.exactExport.size() > 4096 || parsed.exactExport.find('\0') != std::string::npos)
                {
                    error = sourceText(QStringLiteral("请输入完整的导出名（区分大小写）。"));
                    return false;
                }
            }
        }
        if (parsed.rangeBytes && parsed.address > (std::numeric_limits<std::uint64_t>::max)() - parsed.rangeBytes)
        {
            error = sourceText(QStringLiteral("执行范围超出地址边界。"));
            return false;
        }

        // 条件：加入列表时编译，失败给出位置，不加入成员。
        parsed.conditionSource = imageWrite ? std::wstring() : m_condition->text().toStdWString(); // 映像页写入不发送隐藏条件。
        auto condition = execution_group_native::PrepareDataWatchCondition(parsed.conditionSource);
        if (condition.diagnostic)
        {
            error = sourceText(QStringLiteral("命中条件有误：%1")).arg(QString::fromLatin1(condition.diagnostic));
            if (condition.location)
            {
                const auto& location = *condition.location; // 共享准备器给出的 UTF-8 行列。
                error += QLatin1Char(' ') + sourceText(QStringLiteral("位置：第 %1 行，第 %2 字节（偏移 %3）"))
                    .arg(location.line).arg(location.byteColumn).arg(location.offset);
            }
            return false;
        }
        parsed.condition = std::move(condition.predicate);
        site = std::move(parsed);
        error.clear();
        return true;
    }
}
