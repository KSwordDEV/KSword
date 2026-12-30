#include "DmaProcessOpPage.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h" // ks::ui::ParameterForm：标签 + 字段 + 说明行的参数分区表单。

#include <QCheckBox>
#include <QGroupBox>
#include <QLabel>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

// ============================================================
// DmaProcessOpPage.UiBuild.cpp
// 作用：仅承载 DmaProcessOpPage::buildUi 的界面搭建，与事务/账本逻辑分文件。
// - 参数区使用共享 ParameterWorkspace（参数滚动、执行固定、日志在结果区）；
// - 参数分区使用共享 ParameterForm（标签 + 字段 + 一行说明）。
// ============================================================

namespace ksword::memory_dock
{
    // buildUi：搭建 DDMA 进程写入页的全部控件。
    // 调用方：构造函数。输入：无（使用成员指针）；输出：无（填充成员控件与布局）。
    void DmaProcessOpPage::buildUi()
    {
        // 1) 页根布局与参数工作区：参数独立滚动，执行/还原固定，校验日志留在结果区。
        QVBoxLayout* root = new QVBoxLayout(this);
        ks::ui::StyleSecondaryContentLayout(root);
        auto* workspace = new ks::ui::ParameterWorkspace(this, 480);
        root->addWidget(workspace);

        // 2) 顶部说明：讲清这条通道改的是真页、没有触发点、还原要自己负责。
        QLabel* intro = new QLabel(this);
        intro->setWordWrap(true);
        intro->setTextInteractionFlags(Qt::TextSelectableByMouse);
        intro->setText(QStringLiteral("通过 DDMA 直接往目标进程的物理页里写字节。与“R-1 注入”不是同一件事：R-1 把载荷放在影子页里、真页从头到尾没被改过，还有一个武装好的触发点；DMA 一样都没有。这里改的是真页，任何读取路径都看得见（包括 KSword 自己的 R3/R0/HVM）；而且没有触发，载荷写完就躺在那里等目标自己执行到，写进一个永远不会被执行的位置等于什么都没做。每一次写入都强制先备份、写完立刻读回校验——DDMA 写入没有任何自证，驱动报成功只说明命令被接受，不说明物理页真的变了。"));
        workspace->parameters()->addWidget(intro);

        // 3) 当前附加的目标进程，setAttachedProcess 会更新此标签。
        m_targetLabel = new QLabel(QStringLiteral("未附加进程。"), this);
        m_targetLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        m_targetLabel->setWordWrap(true);
        workspace->parameters()->addWidget(m_targetLabel);

        // 4) 操作参数分区：要写入的地址和内容。
        auto* inputSection = new QGroupBox(QStringLiteral("操作参数"), this);
        auto* inputLayout = new QVBoxLayout(inputSection);
        inputLayout->setContentsMargins(0, 0, 0, 0);
        inputLayout->setSpacing(8);
        auto* inputForm = new ks::ui::ParameterForm(inputSection);
        inputLayout->addWidget(inputForm);
        ks::ui::StyleParameterSection(inputSection);
        ks::ui::SetParameterSectionDescription(inputSection,
            QStringLiteral("填写要写入的地址和内容"));

        // 目标虚拟地址：注入时用于定位所在页，写 UD2 时就写这个地址本身。
        m_addressEdit = new QLineEdit(this);
        m_addressEdit->setPlaceholderText(QStringLiteral("目标进程里的地址，默认十六进制"));
        m_addressEdit->setClearButtonEnabled(true);
        m_addressEdit->setToolTip(QStringLiteral("注入时这个地址只用来定位所在的页，载荷会被排进页内的空隙里；写 UD2 时写的就是这个地址本身。"));
        inputForm->addField(QStringLiteral("目标虚拟地址"), m_addressEdit,
            QStringLiteral("目标进程里的地址，无前缀按十六进制"));

        // 载荷：位置无关的机器码，只接受成对十六进制。
        m_payloadEdit = new QLineEdit(this);
        m_payloadEdit->setPlaceholderText(QStringLiteral("例如 90 48 31 C0 C3"));
        m_payloadEdit->setClearButtonEnabled(true);
        m_payloadEdit->setToolTip(QStringLiteral("位置无关的机器码。只接受成对的十六进制数位，分隔符随意；位数为奇数会被拒绝而不是补零——补零会静默改变最后一个字节，也就是改变最后一条指令。"));
        inputForm->addField(QStringLiteral("载荷（十六进制）"), m_payloadEdit,
            QStringLiteral("成对的十六进制机器码，分隔符随意，只注入时使用"));
        workspace->parameters()->addWidget(inputSection);

        // 5) 确认分区：写入真实内存页前逐项确认，两项风险用危险语气标出。
        auto* confirmSection = new QGroupBox(QStringLiteral("确认与风险"), this);
        auto* confirmLayout = new QVBoxLayout(confirmSection);
        confirmLayout->setContentsMargins(0, 0, 0, 0);
        confirmLayout->setSpacing(8);
        auto* confirmForm = new ks::ui::ParameterForm(confirmSection);
        confirmLayout->addWidget(confirmForm);
        ks::ui::StyleParameterSection(confirmSection);
        ks::ui::SetParameterSectionDescription(confirmSection,
            QStringLiteral("写入真实内存页前必须逐项确认"));

        // FORCE 标志：驱动对 DDMA 写入的硬性要求。
        m_forceCheck = new QCheckBox(QStringLiteral("附加 FORCE 标志（DDMA 写入要求）"), this);
        m_forceCheck->setToolTip(QStringLiteral("驱动对 DDMA 写入要求显式的强制标志，缺了会被拒绝。"));
        // 两个风险确认：修改真页、以及在共享性未知时仍写入。
        m_acknowledgeCheck = new QCheckBox(
            QStringLiteral("我确认这会修改目标进程的真实内存页，并且由我负责还原"), this);
        m_unknownSharingCheck = new QCheckBox(
            QStringLiteral("目标页的共享性无法确认时仍然写入（后果可能波及其它进程）"), this);
        m_unknownSharingCheck->setToolTip(QStringLiteral("只在“无法确认”时起作用。已经确认被其它进程共享的页没有任何开关能解锁——往一张共享的映像页写字节会打到每一个映射它的进程。"));
        confirmForm->addWideField(m_forceCheck,
            QStringLiteral("DDMA 写入必须勾选，否则被拒绝"));
        // 风险行用危险语气，写明后果。
        auto* acknowledgeRow = confirmForm->addWideField(m_acknowledgeCheck,
            QStringLiteral("改的是真实内存页，还原要手动点下方按钮"));
        acknowledgeRow->setRisky(true);
        auto* unknownSharingRow = confirmForm->addWideField(m_unknownSharingCheck,
            QStringLiteral("只在共享性无法确认时起作用；已确认共享的页无法解锁"));
        unknownSharingRow->setRisky(true);
        workspace->parameters()->addWidget(confirmSection);

        // 6) 三个长动作纵向排列，避免在窄参数栏中挤掉“还原”入口。
        auto* actions = new QVBoxLayout();
        actions->setContentsMargins(0, 0, 0, 0);
        actions->setSpacing(8);
        m_injectButton = new QPushButton(QStringLiteral("注入载荷到页内空隙"), this);
        m_injectButton->setToolTip(QStringLiteral("在目标地址所在页里找一段至少 64 字节的填充（只认 0x00 与 0xCC），把载荷排进去。找不到足够长的空隙会拒绝，而不是凑合写在一段短的上——那与直接覆盖真代码没有区别。"));
        m_ud2Button = new QPushButton(QStringLiteral("写 UD2（让目标崩掉）"), this);
        m_ud2Button->setToolTip(QStringLiteral("往目标地址写两字节 0F 0B。它不是一个可靠的结束：目标可能带异常处理器把 #UD 吞掉，生效与否还取决于那段代码会不会被执行到，而且会留下崩溃转储。"));
        m_restoreButton = new QPushButton(QStringLiteral("还原上一次写入"), this);
        actions->addWidget(m_injectButton);
        actions->addWidget(m_ud2Button);
        actions->addWidget(m_restoreButton);
        workspace->actions()->addLayout(actions, 1);
        ks::ui::NormalizeToolbarControl(m_injectButton);
        ks::ui::NormalizeToolbarControl(m_ud2Button);
        ks::ui::NormalizeToolbarControl(m_restoreButton);

        // 7) 通道可用性提示跟随参数区。
        m_channelHintLabel = new QLabel(this);
        m_channelHintLabel->setWordWrap(true);
        workspace->parameters()->addWidget(m_channelHintLabel);

        // 8) 结果区：状态结论在上，完整的计划/备份/读回日志在下。
        m_statusLabel = new QLabel(QStringLiteral("尚未执行。"), this);
        m_statusLabel->setWordWrap(true);
        m_statusLabel->setTextInteractionFlags(Qt::TextSelectableByMouse);
        workspace->results()->addWidget(m_statusLabel);

        m_logText = new CodeTextEdit(this);
        static_cast<CodeTextEdit*>(m_logText)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        m_logText->setReadOnly(true);
        m_logText->setPlaceholderText(QStringLiteral("每一次写入的计划、备份与读回校验结果都会记在这里。备份是还原的唯一依据，别清空它。"));
        workspace->results()->addWidget(m_logText, 1);
        workspace->finish();
    }
}
