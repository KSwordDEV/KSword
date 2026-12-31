#include "../Framework.h"
#include "PrivateAddressWatchFields.h"
#include "BehaviorInputFormat.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ProcessSelector.h"

#include <QComboBox>
#include <QFormLayout>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <limits>

namespace ks::behavior_analysis
{
    using ks::i18n::sourceText;

    // 三个NX参数入口共用完整十进制解析，不经32位SpinBox或浮点转换。
    bool ParsePrivateExecutionPageBytes(const QString& text, std::uint64_t& bytes)
    {
        if (text.isEmpty())
        {
            return false;
        }
        std::uint64_t pages = 0; // 完整页数；逐位检查乘加，非法文本不会被截短后接受。
        for (const auto character : text)
        {
            const auto code = character.unicode(); // 只允许ASCII数字，不接受符号或空白。
            if (code < '0' || code > '9' || pages > ((std::numeric_limits<std::uint64_t>::max)() - (code - '0')) / 10)
            {
                return false;
            }
            pages = pages * 10 + (code - '0');
        }
        if (!pages || pages > (std::numeric_limits<std::uint64_t>::max)() / 4096)
        {
            return false;
        }
        bytes = pages * 4096; // 乘法已验证，地址半开区间由各调用入口另行检查。
        return true;
    }

    // 输入父参数区，返回自然高度表单；窗口生命周期由父对象管理。
    PrivateAddressWatchFields::PrivateAddressWatchFields(QWidget* parent) : QWidget(parent)
    {
        auto& language = ks::i18n::LanguageManager::instance(); // 文案随应用语言绑定更新。
        auto* form = new QFormLayout(this); // 标签可下折，参数正文沿用宿主独立滚动。
        form->setContentsMargins(0, 0, 0, 0); // 留白只由外层参数分区负责。
        form->setRowWrapPolicy(QFormLayout::WrapLongRows);
        form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
        form->setLabelAlignment(Qt::AlignVCenter | Qt::AlignLeft);

        // 目标进程：共享选择器给出候选，PID 与启动时间在选中时自动带出。
        m_process = new ks::ui::ProcessSelector(this);
        m_process->setObjectName(QStringLiteral("behavior_analysis_watch_process"));
        if (auto* combo = m_process->comboBox())
        {
            combo->setObjectName(QStringLiteral("behavior_analysis_watch_pid"));
            combo->setToolTip(sourceText(QStringLiteral("选择要监控的进程；也可以直接输入 PID 或进程名。")));
            connect(combo, &QComboBox::editTextChanged, this, [this] { resolveIdentity(); });
            connect(combo, &QComboBox::currentIndexChanged, this, [this] { resolveIdentity(); });
        }
        auto* processLabel = new QLabel(this); // buddy 保留键盘定位与无障碍关系。
        processLabel->setText(sourceText(QStringLiteral("目标进程")));
        processLabel->setBuddy(m_process->comboBox());
        form->addRow(processLabel, m_process);

        // 身份行只显示结论：已锁定的进程，或无法锁定的原因；FILETIME 原值不在这里出现。
        m_identity = new QLabel(this);
        m_identity->setObjectName(QStringLiteral("behavior_analysis_watch_creation"));
        m_identity->setTextFormat(Qt::PlainText);
        m_identity->setWordWrap(true);
        m_identity->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Preferred);
        form->addRow(m_identity);

        // 地址行：输入框 + 解析回显，回显说明输入被理解成哪个十六进制数。
        m_addressRow = new QWidget(this);
        auto* addressLayout = new QHBoxLayout(m_addressRow); // 输入占满宽度，回显紧随其后。
        addressLayout->setContentsMargins(0, 0, 0, 0);
        addressLayout->setSpacing(8);
        m_address = new QLineEdit(m_addressRow);
        m_address->setObjectName(QStringLiteral("behavior_analysis_watch_private_address"));
        m_address->setMaxLength(20);
        m_address->setPlaceholderText(QStringLiteral("0x..."));
        m_addressEcho = new QLabel(m_addressRow);
        m_addressEcho->setTextFormat(Qt::PlainText);
        m_addressEcho->setTextInteractionFlags(Qt::TextSelectableByMouse);
        addressLayout->addWidget(m_address, 1);
        addressLayout->addWidget(m_addressEcho);
        auto* addressLabel = new QLabel(this); // 标签文字随模式在 SetPageExecutionMode 中切换。
        addressLabel->setText(sourceText(QStringLiteral("内存地址")));
        addressLabel->setBuddy(m_address);
        form->addRow(addressLabel, m_addressRow);
        connect(m_address, &QLineEdit::textChanged, this, [this](const QString& text) {
            m_addressEcho->setText(HexAddressEchoText(text));
            notifyChanged();
        });

        // 页数是显式草稿，不查询或枚举目标的实际区域。
        m_pageCount = new QLineEdit(this);
        m_pageCount->setObjectName(QStringLiteral("behavior_analysis_watch_execution_pages"));
        m_pageCount->setText(QStringLiteral("1"));
        auto* pageLabel = new QLabel(this);
        pageLabel->setBuddy(m_pageCount);
        pageLabel->setText(sourceText(QStringLiteral("监视页数")));
        language.bindToolTip(m_pageCount, {}, QStringLiteral("每页 4 KB，填写正整数；整段范围需属于同一块内存。"));
        form->addRow(pageLabel, m_pageCount);
        form->setRowVisible(m_pageCount, false);
        connect(m_pageCount, &QLineEdit::textChanged, this, [this] { notifyChanged(); });
        resolveIdentity();
    }

    // 转发草稿变化；程序回填期间仍通知宿主，以便一次性刷新启动资格。
    void PrivateAddressWatchFields::notifyChanged()
    {
        if (changed)
        {
            changed();
        }
    }

    // 解析输入：历史草稿的 PID 未被改动时沿用其创建时间，其余情况交给进程选择器解析。
    void PrivateAddressWatchFields::resolveIdentity()
    {
        const auto pid = m_process->resolvedSinglePid(); // 输入解释出的单个 PID。
        if (!m_loading && pid != m_draftPid)
        {
            m_draftPid = 0; // 用户换了进程，历史实例不再适用。
            m_draftCreation = 0;
        }
        const bool fromDraft = pid != 0 && pid == m_draftPid && m_draftCreation != 0; // 是否使用历史实例。
        m_resolvedPid = pid;
        m_resolvedCreation = fromDraft ? m_draftCreation : (pid ? m_process->resolvedSingleCreationTime() : 0);

        // 身份行：结论在前，读不到时写原因和下一步。
        QString identity; // 本次显示的身份或原因。
        if (m_process->inputText().isEmpty())
        {
            identity = sourceText(QStringLiteral("从列表选择进程，或输入 PID。"));
        }
        else if (pid == 0)
        {
            identity = sourceText(QStringLiteral("无法确定是哪个进程：请从列表选择一项，或输入准确的 PID。"));
        }
        else if (m_resolvedCreation == 0)
        {
            identity = sourceText(QStringLiteral("读不到 PID %1 的启动时间：进程可能已退出，或需要管理员权限。")).arg(pid);
        }
        else
        {
            identity = sourceText(QStringLiteral("已锁定：%1")).arg(FormatProcessInstance(pid, m_resolvedCreation, ProcessName()));
            if (fromDraft)
            {
                std::uint64_t live = 0; // 该 PID 当前实例的创建时间，用于提醒历史实例已不在。
                if (!ks::process::QueryProcessCreationTimeByPid(pid, &live) || live != m_draftCreation)
                {
                    identity += QLatin1Char('\n') + sourceText(QStringLiteral("该进程已退出或 PID 已被复用，开始时会被拒绝。"));
                }
            }
        }
        m_identity->setText(identity);
        // 技术信息放在悬停提示里，复制时仍可取得原值。
        m_identity->setToolTip(m_resolvedCreation
            ? sourceText(QStringLiteral("创建时间 FILETIME：%1")).arg(m_resolvedCreation) : QString());
        notifyChanged();
    }

    // 输入当前草稿，输出完整目标；失败时不留下部分解析身份。
    bool PrivateAddressWatchFields::Prepare(PrivateAddressWatchTarget& target, bool pageExecution, bool requireAddress) const
    {
        target = {};
        if (!MissingReason(pageExecution, requireAddress).isEmpty())
        {
            return false;
        }
        PrivateAddressWatchTarget selected; // 仅全部成功后向调用方提交。
        selected.pid = m_resolvedPid;
        selected.creation = m_resolvedCreation;
        if (requireAddress)
        {
            selected.address = ParseHexAddressText(m_address->text()).value_or(0);
        }
        if (pageExecution)
        {
            // 页数已在 MissingReason 中校验；后端负责真实分配类型、提交状态及原保护核验。
            ParsePrivateExecutionPageBytes(m_pageCount->text(), selected.rangeBytes);
        }
        target = selected;
        return true;
    }

    // 逐项检查草稿，返回第一条缺失原因；与 Prepare 使用同一套规则。
    QString PrivateAddressWatchFields::MissingReason(bool pageExecution, bool requireAddress) const
    {
        if (m_resolvedPid == 0)
        {
            return sourceText(QStringLiteral("请先选择目标进程。"));
        }
        if (m_resolvedCreation == 0)
        {
            return sourceText(QStringLiteral("读不到所选进程的启动时间，请重新选择进程。"));
        }
        if (!requireAddress)
        {
            return QString();
        }
        const auto address = ParseHexAddressText(m_address->text()); // 默认十六进制解析的地址。
        if (!address || *address == 0)
        {
            return sourceText(QStringLiteral("请填写非零的十六进制地址。"));
        }
        if (pageExecution)
        {
            constexpr std::uint64_t pageBytes = 4096; // AMD64 页大小。
            std::uint64_t bytes = 0; // 页数换算出的字节数。
            if (*address % pageBytes != 0)
            {
                return sourceText(QStringLiteral("地址需要按 4 KB 对齐（以 000 结尾）。"));
            }
            if (!ParsePrivateExecutionPageBytes(m_pageCount->text(), bytes) ||
                *address > (std::numeric_limits<std::uint64_t>::max)() - bytes)
            {
                return sourceText(QStringLiteral("页数需要是正整数，且范围不能超出地址空间。"));
            }
        }
        return QString();
    }

    // 输入当前选择的执行机制；提示跟随模式变化，避免整页模式沿用“不改保护”的说明。
    void PrivateAddressWatchFields::SetPageExecutionMode(bool pageExecution, bool imageExecution, bool imageWritePages)
    {
        auto* form = static_cast<QFormLayout*>(layout()); // 模块模式仍显示进程，地址由模块内位置选择。
        form->setRowVisible(m_addressRow, !imageExecution);
        form->setRowVisible(m_pageCount, pageExecution);
        if (auto* label = qobject_cast<QLabel*>(form->labelForField(m_addressRow)))
        {
            label->setText(sourceText(imageWritePages ? QStringLiteral("映像页起始地址")
                : pageExecution ? QStringLiteral("内存页起始地址") : QStringLiteral("内存地址")));
        }
        if (auto* label = qobject_cast<QLabel*>(form->labelForField(m_pageCount)))
        {
            label->setText(sourceText(QStringLiteral("监视页数")));
        }
        m_pageCount->setToolTip(sourceText(imageWritePages
            ? QStringLiteral("每页 4 KB，填写正整数；只支持可写的程序映像页。")
            : QStringLiteral("每页 4 KB，填写正整数；整段范围需属于同一块内存。")));
        m_address->setToolTip(sourceText(imageWritePages
            ? QStringLiteral("十六进制，可带 0x；填写按 4 KB 对齐的程序映像页地址，写入前会停下。")
            : pageExecution
            ? QStringLiteral("十六进制，可带 0x；监视期间会临时撤销这些页的执行权限，结束时恢复。")
            : QStringLiteral("十六进制，可带 0x；执行监视要求可执行的私有内存，写入监视要求可写的私有内存。")));
    }

    // 输入完整RVA文本，输出非零32位值；默认十六进制，不接受符号、尾随字符或溢出。
    std::optional<std::uint32_t> ParseImageExecutionRva(const QString& text)
    {
        const auto value = ParseHexAddressText(text); // 与地址输入共用十六进制解析。
        if (!value || *value == 0 || *value > (std::numeric_limits<std::uint32_t>::max)())
        {
            return std::nullopt;
        }
        return static_cast<std::uint32_t>(*value);
    }

    // 输入完整已保存目标，回填进程、地址与页数；仅由显式载入动作调用，无控制副作用。
    void PrivateAddressWatchFields::LoadDraft(const PrivateAddressWatchTarget& target)
    {
        m_loading = true;
        m_draftPid = target.pid; // 先记下历史实例，回填触发的解析会沿用它。
        m_draftCreation = target.creation;
        m_process->setPidText(target.pid);
        m_address->setText(target.address ? QStringLiteral("0x%1").arg(QString::number(target.address, 16)) : QString());
        m_pageCount->setText(QString::number(target.rangeBytes ? target.rangeBytes / 4096 : 1));
        m_loading = false;
        resolveIdentity();
    }

    // 快捷填入只改地址草稿；用户仍需点击开始或读取。
    void PrivateAddressWatchFields::SetAddressText(std::uint64_t address)
    {
        m_address->setText(QStringLiteral("0x%1").arg(QString::number(address, 16)));
    }

    // 候选行名称优先；手输 PID 时按同一实例现场查询一次名称。
    QString PrivateAddressWatchFields::ProcessName() const
    {
        const auto chosen = m_process->chosenCandidateName(); // 候选行里的进程名。
        if (!chosen.isEmpty())
        {
            return chosen;
        }
        return SameInstanceProcessName(m_resolvedPid, m_resolvedCreation);
    }

    // 只有选中候选行时才有映像路径；手输 PID 时现场读取同实例路径。
    QString PrivateAddressWatchFields::ProcessImagePath() const
    {
        const auto chosen = m_process->chosenCandidateImagePath(); // 候选行里的映像路径。
        if (!chosen.isEmpty() || m_resolvedPid == 0 || SameInstanceProcessName(m_resolvedPid, m_resolvedCreation).isEmpty())
        {
            return chosen;
        }
        return QString::fromStdString(ks::process::QueryProcessPathByPid(m_resolvedPid));
    }

    // 不清空输入或修改结果，仅阻止活会话期间改写本轮目标草稿。
    void PrivateAddressWatchFields::SetActive(bool active)
    {
        m_process->setEnabled(!active);
        m_address->setReadOnly(active);
        m_pageCount->setEnabled(!active); // 活会话中的范围来自冻结请求，不能由草稿改变。
    }
}
