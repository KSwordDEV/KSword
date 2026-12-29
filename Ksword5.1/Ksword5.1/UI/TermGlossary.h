#pragma once

// ============================================================
// TermGlossary.h
// 作用：KSword 界面里常见专业术语的统一释义（R0、R-1、HVM、DSE、交叉视图等）。
// 出现位置：功能目录弹层底部的“术语”区、全局搜索结果、标题栏状态按钮的悬停提示。
// 约束：释义一句话、不超过 40 字；只说是什么和影响什么，不写实现细节。
//      文案以中文源文登记，显示时按当前语言翻译（source_translations）。
// ============================================================

#include <QString>
#include <QVector>

namespace ks::ui
{
    // TermGlossaryEntry：一条术语。
    struct TermGlossaryEntry
    {
        const char* id;         // id：稳定标识，供代码按 id 取释义（如 "r0"）。
        const char* term;       // term：术语原文（多为英文缩写，不翻译）。
        const char* definition; // definition：中文源释义，显示时翻译。
        const char* dockKey;    // dockKey：相关页面所在 Dock，空串表示没有相关页面。
        const char* pageId;     // pageId：相关页面目录 id，可为空（只激活 Dock）。
    };

    // TermGlossaryEntries 作用：返回全部术语（顺序即目录中的显示顺序）。
    const QVector<TermGlossaryEntry>& TermGlossaryEntries();

    // TermDefinition 作用：按 id 返回当前语言的释义；找不到时返回空串。
    QString TermDefinition(const QString& id);

    // TermDefinitionText 作用：返回某条术语当前语言的释义。
    QString TermDefinitionText(const TermGlossaryEntry& entry);
}
