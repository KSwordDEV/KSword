#include "../Framework.h"
#include "ExecutionGroupSiteEditor.h"
#include "PrivateAddressWatchFields.h"
#include "../../../KswordCLI/BehaviorAnalysis/Control/NativeBreakpointImageIdentity.h"
#include "../../../KswordCLI/BehaviorAnalysis/Project/ProjectStorage.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/ThemeAccentIcon.h"
#include "../UI/ToolbarMetrics.h"
#include "../theme.h"

#include <QComboBox>
#include <QDir>
#include <QFileDialog>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>
#include <limits>

namespace ks::behavior_analysis
{
    // 输入父参数区，创建身份、模式、模块位置与条件；无目标控制副作用。
    ExecutionGroupSiteEditor::ExecutionGroupSiteEditor(QWidget* parent) : QWidget(parent)
    {
        auto& language = ks::i18n::LanguageManager::instance(); // 动态双语由共享绑定管理。
        auto* root = new QVBoxLayout(this); // 外层参数分区独占四边留白。
        root->setContentsMargins(0, 0, 0, 0);
        m_identity = new PrivateAddressWatchFields(this);
        root->addWidget(m_identity);
        auto* body = new QWidget(this); // 表单保持自然高度，滚动由ParameterWorkspace负责。
        m_form = new QFormLayout(body);
        ks::ui::StyleSecondaryForm(m_form, 100);
        m_form->setContentsMargins(0, 0, 0, 0);
        const auto addRow = [&](const QString& title, QWidget* field)
        {
            auto* label = new QLabel(body); // 标签与真实输入建立键盘buddy关系。
            label->setBuddy(field);
            language.bindText(label, {}, title);
            m_form->addRow(label, field);
        };

        m_kind = new QComboBox(body); // 模式索引稳定，翻译不会改变解析方式。
        for (const auto& title : {QStringLiteral("模块导出执行"), QStringLiteral("模块 RVA 执行"),
            QStringLiteral("私有地址执行"), QStringLiteral("私有页范围执行"), QStringLiteral("映像页写前监控")})
        {
            m_kind->addItem({});
            language.bindComboBoxItem(m_kind, m_kind->count() - 1, {}, title);
        }
        addRow(QStringLiteral("执行站点类型"), m_kind);
        m_moduleRow = new QWidget(body);
        auto* moduleLayout = new QHBoxLayout(m_moduleRow); // 原生文件选择器选单个模块，输入也可直接填写。
        moduleLayout->setContentsMargins(0, 0, 0, 0);
        moduleLayout->setSpacing(8);
        m_module = new QLineEdit(m_moduleRow);
        m_module->setMaxLength(32767);
        auto* browse = new QPushButton(QStringLiteral("…"), m_moduleRow); // 标准紧凑选择器，不创建另一套路径模型。
        language.bindToolTip(browse, {}, QStringLiteral("选择模块绝对路径；尚未加载时沿本轮会话等待首次加载，设点成功前不提供执行覆盖。"));
        KswordTheme::ApplyStandardIconButtonMetrics(browse);
        moduleLayout->addWidget(m_module, 1);
        moduleLayout->addWidget(browse);
        ks::ui::NormalizeToolbarLayout(moduleLayout);
        addRow(QStringLiteral("模块绝对路径"), m_moduleRow);
        m_location = new QLineEdit(body); // 导出字节名与RVA由模式明确区分，不接受模糊符号。
        m_location->setMaxLength(4096);
        addRow(QStringLiteral("导出名或 RVA"), m_location);
        language.bindToolTip(m_location, {}, QStringLiteral("导出名区分大小写；RVA 支持十进制或 0x 十六进制，须由用户确认指令边界。"));
        m_imageSha256 = new QLineEdit(body); // 不采集文件散列，只编辑用户给出的可选约束。
        m_imageSha256->setObjectName(QStringLiteral("execution_group_expected_image_sha256"));
        m_imageSha256->setMaxLength(128); // 超过64位仍保留为非法输入，不能截成有效散列后发送。
        addRow(QStringLiteral("期望映像 SHA256（可选）"), m_imageSha256);
        language.bindToolTip(m_imageSha256, {}, QStringLiteral("仅模块导出或 RVA 可填写64位小写十六进制 SHA256；留空不设约束。原生所有者核验实际调试装载文件后才武装断点，不自动采集。"));
        m_definitionId = new QLineEdit(body); // 高级关联草稿不替代明确模块和RVA，启动前统一核对。
        m_definitionId->setObjectName(QStringLiteral("execution_group_definition_id"));
        m_definitionId->setMaxLength(128); // 超长ID保留为非法输入，不截成有效UUID。
        addRow(QStringLiteral("冻结断点定义 ID（可选）"), m_definitionId);
        language.bindToolTip(m_definitionId, {}, QStringLiteral("仅模块 RVA 可关联项目断点定义。启动前核对本轮采样冻结的启用定义、模块名、RVA 与映像散列；任一不符时不附加任何成员。"));
        m_condition = new QLineEdit(body);
        m_condition->setMaxLength(8192);
        addRow(QStringLiteral("命中条件"), m_condition);
        language.bindToolTip(m_condition, {}, QStringLiteral("条件仅作用于本成员，加入草稿时编译；留空沿用原生执行停点。stack.Count / stack.Depth 使用同停点实际调用栈；Regex.IsMatch、Regex.AnyMatch 与 Frames.Any 的有限帧 lambda 可用于条件。缺名称或栈不完整且未命中时为 Unknown；模式最多 256 ASCII 字节，不支持任意 C#。"));
        root->addWidget(body);
        m_writeHint = new QLabel(this); // 说明留在唯一参数滚动区，不占用固定动作栏或结果高度。
        m_writeHint->setWordWrap(true);
        language.bindText(m_writeHint, {}, QStringLiteral("仅支持4KiB对齐的 MEM_IMAGE 初始 RW/RWX，暂不协调 COW 或外部改保护。不占用DR0。已支持的单内存目标标量指令包括1/2/4/8字节MOV、整数读改写、交换及1字节SETcc，可继续或步入/步过受控推进；未知指令保持写前停止。真实TF完成并重新设防后形成新Held，再继续才运行；写前不可步出，不保证跨核无窗口期。"));
        root->addWidget(m_writeHint);
        connect(browse, &QPushButton::clicked, this, [this]
        {
            const auto path = QFileDialog::getOpenFileName(this, ks::i18n::sourceText(QStringLiteral("选择模块")), m_module->text());
            if (!path.isEmpty())
            {
                m_module->setText(QDir::toNativeSeparators(path)); // 取消选择保留原草稿。
            }
        });
        connect(m_kind, &QComboBox::currentIndexChanged, this, [this] { UpdateMode(); });
        UpdateMode();
    }

    // 输入当前机制索引，只调整对应表单行；隐藏行原值留作下次编辑。
    void ExecutionGroupSiteEditor::UpdateMode()
    {
        const bool image = m_kind->currentIndex() < 2; // 模块两种定位均不读取私有地址。
        const bool imageWrite = m_kind->currentIndex() == 4; // 映像页写沿原地址和正整数页数，不能变成私有NX。
        m_identity->SetPageExecutionMode(m_kind->currentIndex() == 3 || imageWrite, image, imageWrite);
        m_form->setRowVisible(m_moduleRow, image);
        m_form->setRowVisible(m_location, image);
        m_form->setRowVisible(m_imageSha256, image); // 不清除隐藏草稿；Prepare只在模块分支发送。
        m_form->setRowVisible(m_definitionId, m_kind->currentIndex() == 1); // 不把定义ID发送给导出或私有地址站点。
        m_form->setRowVisible(m_condition, !imageWrite); // 原owner尚不支持映像页写条件；隐藏原文留作执行草稿。
        m_writeHint->setVisible(imageWrite);
    }

    // 输入保存的单成员草稿，回填全部参数；实际绑定的测量散列不能覆盖期望值。
    void ExecutionGroupSiteEditor::LoadDraft(const execution_group_native::ExecutionGroupSite& site)
    {
        const int kind = site.imageWritePages ? 4 : site.address ? (site.rangeBytes ? 3 : 2) : (site.rva ? 1 : 0); // 显式写标志优先于通用地址范围。
        m_identity->LoadDraft({site.pid, site.creationFileTime, site.address, site.rangeBytes});
        m_module->setText(QString::fromStdWString(site.modulePath));
        m_location->setText(site.rva ? QStringLiteral("0x%1").arg(*site.rva, 0, 16) : QString::fromStdString(site.exactExport));
        if (!site.address)
        {
            m_imageSha256->setText(site.imageSha256 ? QString::fromStdString(*site.imageSha256) : QString());
        }
        if (site.rva)
        {
            m_definitionId->setText(QString::fromStdString(site.definitionId)); // 显式载入完整保存项，隐藏模式保留之前草稿。
        }
        if (!site.imageWritePages)
        {
            m_condition->setText(QString::fromStdWString(site.conditionSource)); // 写模式不覆盖隐藏的执行条件草稿。
        }
        m_kind->setCurrentIndex(kind);
        UpdateMode(); // 同模式重载也同步行可见性，私有站点保留现有隐藏散列草稿。
    }

    // 输入表单，输出冻结站点或明确错误；条件在任何附加前编译成功。
    bool ExecutionGroupSiteEditor::Prepare(execution_group_native::ExecutionGroupSite& site, QString& error) const
    {
        using ks::i18n::sourceText;
        execution_group_native::ExecutionGroupSite parsed; // 所有校验完成后才替换调用方值。
        PrivateAddressWatchTarget target; // 原身份输入解析保留完整64位FILETIME。
        const bool image = m_kind->currentIndex() < 2;
        const bool imageWrite = m_kind->currentIndex() == 4; // 模式在加入／替换草稿时冻结，不由地址内容猜测。
        if (!m_identity->Prepare(target, m_kind->currentIndex() == 3 || imageWrite, !image))
        {
            error = sourceText(QStringLiteral("请填写非零 PID、创建 FILETIME 和有效地址；页范围须为非零、4KiB 对齐且不溢出的范围。"));
            return false;
        }
        parsed.pid = target.pid;
        parsed.creationFileTime = target.creation;
        parsed.address = target.address;
        parsed.rangeBytes = target.rangeBytes;
        parsed.imageWritePages = imageWrite; // 传给同一ExecutionGroupSite及原owner，不创建旁路会话。
        if (image)
        {
            const auto module = QDir::toNativeSeparators(m_module->text().trimmed()); // 与backend一致，只接绝对盘符路径。
            const bool drive = module.size() > 3 && ((module[0] >= QLatin1Char('A') && module[0] <= QLatin1Char('Z')) ||
                (module[0] >= QLatin1Char('a') && module[0] <= QLatin1Char('z')));
            if (!drive || module[1] != QLatin1Char(':') || module[2] != QLatin1Char('\\') ||
                module.contains(QLatin1Char('"')) || module.contains(QLatin1Char('\r')) || module.contains(QLatin1Char('\n')) ||
                module.contains(QChar(0)))
            {
                error = sourceText(QStringLiteral("模块必须是完整的盘符绝对路径。"));
                return false;
            }
            parsed.modulePath = module.toStdWString();
            const auto imageSha256 = m_imageSha256->text().toUtf8().toStdString(); // 原文严格校验，不自动转小写或修剪。
            if (!imageSha256.empty())
            {
                if (!execution_group_native::ValidNativeImageSha256(imageSha256))
                {
                    error = sourceText(QStringLiteral("映像 SHA256 须为空或64位小写十六进制。"));
                    return false;
                }
                parsed.imageSha256 = imageSha256; // 后端从实际装载事件文件核验；此处不访问模块文件。
            }
            if (m_kind->currentIndex() == 1)
            {
                parsed.rva = ParseImageExecutionRva(m_location->text()); // 拒绝零、负数及32位溢出。
                if (!parsed.rva)
                {
                    error = sourceText(QStringLiteral("请输入非零的 32 位模块 RVA。"));
                    return false;
                }
                parsed.definitionId = m_definitionId->text().toUtf8().toStdString(); // 不修剪或重写定义身份。
                if (!parsed.definitionId.empty() && !Ksword::BehaviorAnalysis::ProjectStorage::IsUuid(parsed.definitionId))
                {
                    error = sourceText(QStringLiteral("冻结断点定义 ID 须为空或规范 UUID。"));
                    return false;
                }
            }
            else
            {
                parsed.exactExport = m_location->text().trimmed().toUtf8().toStdString(); // 保留导出大小写。
                if (parsed.exactExport.empty() || parsed.exactExport.size() > 4096 || parsed.exactExport.find('\0') != std::string::npos)
                {
                    error = sourceText(QStringLiteral("请输入完整且区分大小写的导出名。"));
                    return false;
                }
            }
        }
        if (parsed.rangeBytes && parsed.address > (std::numeric_limits<std::uint64_t>::max)() - parsed.rangeBytes)
        {
            error = sourceText(QStringLiteral("执行范围超出地址边界。"));
            return false;
        }
        parsed.conditionSource = imageWrite ? std::wstring() : m_condition->text().toStdWString(); // 映像页写不发送隐藏条件。
        auto condition = execution_group_native::PrepareDataWatchCondition(parsed.conditionSource);
        if (condition.diagnostic)
        {
            error = sourceText(QStringLiteral("成员条件无效：%1")).arg(QString::fromLatin1(condition.diagnostic));
            if (condition.location)
            {
                const auto& location = *condition.location; // 共享准备器给出的UTF-8行列，失败不发布成员或改写草稿。
                error += QLatin1Char(' ') + sourceText(QStringLiteral("位置：第%1行，UTF-8字节列%2，偏移%3"))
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
