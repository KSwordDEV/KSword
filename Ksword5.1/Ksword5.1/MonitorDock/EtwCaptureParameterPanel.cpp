#include "EtwCaptureParameterPanel.h"

// ============================================================
// EtwCaptureParameterPanel.cpp
// 作用：实现 ETW 捕获参数表单。
// 约定：
// - 字段标签、字段说明、命名取值与位标志名称都传中文源文，由共享控件按当前语言显示；
// - 默认值、取值范围与改版前的表单完全一致，启动会话读到的数值不变；
// - 关键字位数值与 Windows SDK winmeta.h 的 WINEVENT_KEYWORD_* 一致，只做展示与快捷勾选。
// ============================================================

#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"

#include <QLabel>
#include <QLineEdit>
#include <QList>
#include <QSpinBox>
#include <QVBoxLayout>

namespace
{
    // kDefaultTraceLevel：默认级别 Information（TRACE_LEVEL_INFORMATION = 4），与改版前默认选项一致。
    constexpr qint64 kDefaultTraceLevel = 4;

    // kAllKeywordBits：全部 64 位关键字，等同不按关键字过滤，是改版前的默认掩码。
    constexpr quint64 kAllKeywordBits = 0xFFFFFFFFFFFFFFFFull;

    // kProviderKeywordBits：位 0~47，含义由各 Provider 清单自行定义。
    constexpr quint64 kProviderKeywordBits = 0x0000FFFFFFFFFFFFull;

    // kChannelKeywordBits：位 56~63（WINEVENT_KEYWORD_RESERVED_56~63），清单 Provider 的日志通道使用。
    constexpr quint64 kChannelKeywordBits = 0xFF00000000000000ull;
}

namespace ks::monitor
{
    EtwCaptureParameterPanel::EtwCaptureParameterPanel(QWidget* const parent)
        : QWidget(parent)
    {
        // 1) 外层纵向布局：四边留白沿用改版前折叠页的 4px，说明行在表单上方。
        auto* const rootLayout = new QVBoxLayout(this);
        rootLayout->setContentsMargins(4, 4, 4, 4);
        rootLayout->setSpacing(8);
        m_descriptionLabel = new QLabel(QStringLiteral("启动监听时按这些参数创建 ETW 会话"), this);
        m_descriptionLabel->setWordWrap(true);
        ks::ui::StyleParameterSecondaryText(m_descriptionLabel);
        rootLayout->addWidget(m_descriptionLabel);

        // 2) 字段表单：宽栏标签在左，窄栏自动改为标签在上。
        m_form = new ks::ui::ParameterForm(this);
        rootLayout->addWidget(m_form);

        // 3) 手动 Provider：与上方勾选的 Provider 一起启用。
        m_manualProviderEdit = new QLineEdit(this);
        m_manualProviderEdit->setPlaceholderText(QStringLiteral("可选：手动输入Provider"));
        ks::ui::StyleStandaloneInput(m_manualProviderEdit);
        ks::ui::NormalizeToolbarControl(m_manualProviderEdit);
        m_form->addField(
            QStringLiteral("手动Provider"),
            m_manualProviderEdit,
            QStringLiteral("Provider 名称或 GUID，与勾选项一起启用"));

        // 4) 级别、关键字掩码与缓冲区参数。
        buildLevelCombo();
        buildKeywordMaskEditor();
        buildBufferSpins();
    }

    void EtwCaptureParameterPanel::buildLevelCombo()
    {
        // 1) 命名级别 1~5，括号内显示十进制数值；仍可直接输入 1~255 的原始级别。
        m_levelCombo = new ks::ui::EnumValueCombo(this);
        m_levelCombo->setValueDisplayRadix(10);
        m_levelCombo->setRawRange(1, 255);
        m_levelCombo->addOption(1, QStringLiteral("严重"), QStringLiteral("只采集严重级别的事件"));
        m_levelCombo->addOption(2, QStringLiteral("错误"), QStringLiteral("采集错误及更严重的事件"));
        m_levelCombo->addOption(3, QStringLiteral("警告"), QStringLiteral("采集警告及更严重的事件"));
        m_levelCombo->addOption(4, QStringLiteral("信息"), QStringLiteral("采集信息及更严重的事件"));
        m_levelCombo->addOption(5, QStringLiteral("详细"), QStringLiteral("采集全部级别，事件量最大"));

        // 记住最近一次合法级别：之后输入不合法时启动会话沿用它，而不是悄悄回到 Information。
        connect(m_levelCombo, &ks::ui::EnumValueCombo::valueChanged, this, [this](const qint64 levelValue)
        {
            if (levelValue >= 1 && levelValue <= 255)
            {
                m_lastValidTraceLevel = static_cast<quint8>(levelValue);
            }
        });
        m_levelCombo->setValue(kDefaultTraceLevel);
        ks::ui::StylePrimaryCombo(m_levelCombo);

        // 2) 说明行跟随当前级别的说明。
        m_form->addField(QStringLiteral("级别"), m_levelCombo);
    }

    void EtwCaptureParameterPanel::buildKeywordMaskEditor()
    {
        // 1) 64 位原始框，补零到 16 位十六进制。
        m_keywordMaskEditor = new ks::ui::FlagMaskEditor(this);
        m_keywordMaskEditor->setMaximum(kAllKeywordBits, 16);

        // 2) 已知关键字位：两组整段位 + winmeta.h 统一定义的系统位。
        //    组合项在全部位都置上时才显示为勾选，取消时清除整组位。
        const QList<ks::ui::FlagMaskOption> keywordOptions{
            { kAllKeywordBits, QStringLiteral("全部关键字"),
              QStringLiteral("全部 64 位，等同不按关键字过滤") },
            { kProviderKeywordBits, QStringLiteral("Provider 自定义位"),
              QStringLiteral("位 0–47，含义由各 Provider 清单定义") },
            { 0x0001000000000000ull, QStringLiteral("响应时间"),
              QStringLiteral("WINEVENT_KEYWORD_RESPONSE_TIME") },
            { 0x0002000000000000ull, QStringLiteral("保留位 49"),
              QStringLiteral("WINEVENT_KEYWORD_RESERVED_49") },
            { 0x0004000000000000ull, QStringLiteral("WDI 诊断"),
              QStringLiteral("WINEVENT_KEYWORD_WDI_DIAG") },
            { 0x0008000000000000ull, QStringLiteral("SQM"),
              QStringLiteral("WINEVENT_KEYWORD_SQM") },
            { 0x0010000000000000ull, QStringLiteral("审核失败"),
              QStringLiteral("WINEVENT_KEYWORD_AUDIT_FAILURE") },
            { 0x0020000000000000ull, QStringLiteral("审核成功"),
              QStringLiteral("WINEVENT_KEYWORD_AUDIT_SUCCESS") },
            { 0x0040000000000000ull, QStringLiteral("关联提示"),
              QStringLiteral("WINEVENT_KEYWORD_CORRELATION_HINT") },
            { 0x0080000000000000ull, QStringLiteral("经典事件日志"),
              QStringLiteral("WINEVENT_KEYWORD_EVENTLOG_CLASSIC") },
            { kChannelKeywordBits, QStringLiteral("事件通道位"),
              QStringLiteral("位 56–63，清单 Provider 的日志通道使用") }
        };
        m_keywordMaskEditor->setFlags(keywordOptions);

        // 3) 默认全部位，与改版前的 0xFFFFFFFFFFFFFFFF 一致。
        m_keywordMaskEditor->setValue(kAllKeywordBits);
        m_form->addField(
            QStringLiteral("关键字掩码"),
            m_keywordMaskEditor,
            QStringLiteral("事件关键字与掩码有任一位相同即采集"));
    }

    void EtwCaptureParameterPanel::buildBufferSpins()
    {
        // 1) 每个缓冲区大小：64~4096 KB，默认 256 KB。
        m_bufferSizeSpin = new QSpinBox(this);
        m_bufferSizeSpin->setRange(64, 4096);
        m_bufferSizeSpin->setValue(256);
        m_bufferSizeSpin->setSuffix(QStringLiteral(" KB"));
        ks::ui::StyleStandaloneInput(m_bufferSizeSpin);
        ks::ui::NormalizeToolbarControl(m_bufferSizeSpin);
        m_form->addField(
            QStringLiteral("缓冲区大小"),
            m_bufferSizeSpin,
            QStringLiteral("每个缓冲区的大小，单位 KB"));

        // 2) 最小缓冲区个数：2~128，默认 16。
        m_minBufferSpin = new QSpinBox(this);
        m_minBufferSpin->setRange(2, 128);
        m_minBufferSpin->setValue(16);
        ks::ui::StyleStandaloneInput(m_minBufferSpin);
        ks::ui::NormalizeToolbarControl(m_minBufferSpin);
        m_form->addField(
            QStringLiteral("最小缓冲区"),
            m_minBufferSpin,
            QStringLiteral("会话启动时预先分配的缓冲区个数"));

        // 3) 最大缓冲区个数：4~256，默认 64。
        m_maxBufferSpin = new QSpinBox(this);
        m_maxBufferSpin->setRange(4, 256);
        m_maxBufferSpin->setValue(64);
        ks::ui::StyleStandaloneInput(m_maxBufferSpin);
        ks::ui::NormalizeToolbarControl(m_maxBufferSpin);
        m_form->addField(
            QStringLiteral("最大缓冲区"),
            m_maxBufferSpin,
            QStringLiteral("事件高峰时最多使用的个数，越大越不易丢事件"));
    }

    QLineEdit* EtwCaptureParameterPanel::manualProviderEdit() const
    {
        return m_manualProviderEdit;
    }

    ks::ui::EnumValueCombo* EtwCaptureParameterPanel::levelCombo() const
    {
        return m_levelCombo;
    }

    ks::ui::FlagMaskEditor* EtwCaptureParameterPanel::keywordMaskEditor() const
    {
        return m_keywordMaskEditor;
    }

    QSpinBox* EtwCaptureParameterPanel::bufferSizeSpin() const
    {
        return m_bufferSizeSpin;
    }

    QSpinBox* EtwCaptureParameterPanel::minBufferSpin() const
    {
        return m_minBufferSpin;
    }

    QSpinBox* EtwCaptureParameterPanel::maxBufferSpin() const
    {
        return m_maxBufferSpin;
    }

    quint8 EtwCaptureParameterPanel::traceLevel() const
    {
        // 未创建级别框时按改版前默认 Information；输入不合法时沿用最近一次合法级别。
        if (m_levelCombo == nullptr)
        {
            return static_cast<quint8>(kDefaultTraceLevel);
        }
        bool valid = false;
        const qint64 levelValue = m_levelCombo->value(&valid);
        if (!valid || levelValue < 1 || levelValue > 255)
        {
            return m_lastValidTraceLevel;
        }
        return static_cast<quint8>(levelValue);
    }

    quint64 EtwCaptureParameterPanel::keywordMask() const
    {
        // 位编辑器始终保存最近一次合法值；未创建时按改版前默认返回全部位。
        return m_keywordMaskEditor != nullptr ? m_keywordMaskEditor->value() : kAllKeywordBits;
    }
}
