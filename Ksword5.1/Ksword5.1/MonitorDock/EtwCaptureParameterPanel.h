#pragma once

// ============================================================
// EtwCaptureParameterPanel.h
// 作用：
// 1) “监控 > ETW监控 > ETW捕获”折叠段的正文：手动 Provider、级别、关键字掩码与三个缓冲区参数；
// 2) 字段用共享 ParameterForm 排成“标签 + 字段 + 说明”，顶部一行写明本段用途；
// 3) 关键字掩码改为 64 位 FlagMaskEditor：登记 Windows 统一定义的系统关键字位
//    （winmeta.h 的 WINEVENT_KEYWORD_*）与“Provider 自定义位 / 事件通道位”两组，原始十六进制仍可直接编辑；
// 4) 级别改为 EnumValueCombo，仍接受 1~255 的原始级别数字。
//
// 分工：本面板只负责参数的展示与读取；启动 ETW 会话仍由 MonitorDock::startEtwCapture 完成。
//
// 调用方式：
//   auto* panel = new ks::monitor::EtwCaptureParameterPanel(collapseHost);
//   m_etwLevelCombo = panel->levelCombo();
//   ……启动监听时……
//   const UCHAR level = static_cast<UCHAR>(panel->traceLevel());
//   const ULONGLONG keywords = static_cast<ULONGLONG>(panel->keywordMask());
// ============================================================

#include <QWidget>
#include <QtGlobal>

class QLabel;
class QLineEdit;
class QSpinBox;

namespace ks::ui
{
    class EnumValueCombo;
    class FlagMaskEditor;
    class ParameterForm;
}

namespace ks::monitor
{
    class EtwCaptureParameterPanel final : public QWidget
    {
    public:
        // 构造函数：创建说明行与参数表单，默认值与改版前一致
        //（级别 Information、关键字全 1、缓冲区 256KB、最小 16、最大 64）。
        // 传入：parent 为折叠段宿主控件。
        explicit EtwCaptureParameterPanel(QWidget* parent = nullptr);

        // manualProviderEdit：返回“手动 Provider”输入框（名称或 GUID，可留空）。
        QLineEdit* manualProviderEdit() const;
        // levelCombo：返回级别下拉框（命名取值 1~5，亦接受 1~255 的原始数字）。
        ks::ui::EnumValueCombo* levelCombo() const;
        // keywordMaskEditor：返回关键字掩码位编辑器（64 位）。
        ks::ui::FlagMaskEditor* keywordMaskEditor() const;
        // bufferSizeSpin：返回每个缓冲区大小（KB）输入框。
        QSpinBox* bufferSizeSpin() const;
        // minBufferSpin：返回最小缓冲区个数输入框。
        QSpinBox* minBufferSpin() const;
        // maxBufferSpin：返回最大缓冲区个数输入框。
        QSpinBox* maxBufferSpin() const;

        // traceLevel：返回当前 ETW 级别（TRACE_LEVEL_* 数值）。
        // 输出：合法选择或原始数字时返回其值；输入不合法时返回最近一次合法级别（初始为 4，即 Information），
        //       与关键字掩码“不合法输入保留上一次合法值”的规则一致。
        quint8 traceLevel() const;
        // keywordMask：返回当前关键字掩码（MatchAnyKeyword）；原始框输入不合法时返回最近一次合法值。
        quint64 keywordMask() const;

    private:
        // buildLevelCombo：创建级别下拉框并写入五个命名级别。
        void buildLevelCombo();
        // buildKeywordMaskEditor：创建关键字掩码位编辑器并登记已知关键字位。
        void buildKeywordMaskEditor();
        // buildBufferSpins：创建缓冲区大小与个数三个输入框。
        void buildBufferSpins();

        QLabel* m_descriptionLabel = nullptr;               // m_descriptionLabel：本段用途说明。
        ks::ui::ParameterForm* m_form = nullptr;            // m_form：参数字段表单。
        QLineEdit* m_manualProviderEdit = nullptr;          // m_manualProviderEdit：手动 Provider 名称或 GUID。
        ks::ui::EnumValueCombo* m_levelCombo = nullptr;     // m_levelCombo：ETW 级别。
        quint8 m_lastValidTraceLevel = 4;                   // m_lastValidTraceLevel：最近一次合法的级别，级别框输入不合法时沿用。
        ks::ui::FlagMaskEditor* m_keywordMaskEditor = nullptr; // m_keywordMaskEditor：关键字掩码位。
        QSpinBox* m_bufferSizeSpin = nullptr;               // m_bufferSizeSpin：每个缓冲区大小（KB）。
        QSpinBox* m_minBufferSpin = nullptr;                // m_minBufferSpin：最小缓冲区个数。
        QSpinBox* m_maxBufferSpin = nullptr;                // m_maxBufferSpin：最大缓冲区个数。
    };
}
