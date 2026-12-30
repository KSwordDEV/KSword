// ============================================================
// ParameterWorkspace.Results.cpp
// 作用：ParameterWorkspace 结果区“首次执行前”的空态说明。
// 页面第一次拿到结果前，结果区只显示一段居中的次级说明（写明下一步），
// 不再出现大片空白表格；页面报告结果后切回原结果内容。
// 结果正文（results() 布局所在的控件）在 ParameterWorkspace.cpp 的构造函数中创建。
// ============================================================

#include "./ParameterWorkspace.h"

#include <QLabel>
#include <QVBoxLayout>

namespace ks::ui
{
    void ParameterWorkspace::setResultsPlaceholder(const QString& text)
    {
        // 1) 页面没有给文字时使用通用说明；页面最好写出具体按钮名。
        const QString source = text.trimmed().isEmpty()
            ? QStringLiteral("设置参数后执行，结果会显示在这里") : text;

        // 2) 首次调用：创建居中说明并进入“等待结果”状态；之后再调用只更新文字。
        if (m_resultPlaceholder == nullptr)
        {
            m_resultPlaceholder = new QLabel(m_resultPanel);
            m_resultPlaceholder->setProperty("ksword_parameter_results_placeholder", true);
            m_resultPlaceholder->setAlignment(Qt::AlignCenter);
            m_resultPlaceholder->setTextFormat(Qt::PlainText);
            m_resultPlaceholder->setWordWrap(true);
            m_resultPlaceholder->setMinimumWidth(0);
            // 横向忽略文字自然宽度以便窄窗口换行；纵向占满结果区，使说明居中。
            m_resultPlaceholder->setSizePolicy(QSizePolicy::Ignored, QSizePolicy::Expanding);
            StyleParameterSecondaryText(m_resultPlaceholder);
            auto* frame = static_cast<QVBoxLayout*>(m_resultPanel->layout());
            frame->insertWidget(0, m_resultPlaceholder, 1);
            m_resultsReady = false;
        }
        m_resultPlaceholder->setText(source);
        applyResultsState();
    }

    void ParameterWorkspace::setResultsReady(const bool ready)
    {
        // 需要回到空态但页面从未设置过说明时，先用通用说明创建空态。
        if (!ready && m_resultPlaceholder == nullptr)
        {
            setResultsPlaceholder(QString());
            return;
        }
        if (m_resultsReady == ready)
        {
            return;
        }
        m_resultsReady = ready;
        applyResultsState();
    }

    bool ParameterWorkspace::resultsReady() const
    {
        return m_resultsReady;
    }

    void ParameterWorkspace::applyResultsState()
    {
        if (m_resultPlaceholder == nullptr)
        {
            return;
        }
        // 结果正文与空态说明二选一：隐藏的正文不参与键盘 Tab 顺序，也不显示空白表格。
        const bool waiting = !m_resultsReady;
        m_resultBody->setVisible(!waiting);
        m_resultPlaceholder->setVisible(waiting);
    }
}
