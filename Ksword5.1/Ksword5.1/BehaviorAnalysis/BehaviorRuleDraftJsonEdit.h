#pragma once

// ============================================================
// BehaviorRuleDraftJsonEdit.h
// 作用：“规则试验”页表单与 JSON 草稿之间的定点改写。
// - 只定位顶层对象的成员（mode、window100ns、threshold 等），算出一处文本替换；
// - 调用方用 QTextCursor 在编辑器里执行这处替换，保留用户原有排版和撤销历史；
// - 不解释规则内容，规则是否有效仍由 CheckBehaviorRuleDraft 判断。
// 调用方式：先确认草稿能被 JSON 解析，再调用 SetStringMember / RemoveMember 得到 TextEdit。
// ============================================================

#include <QString>

namespace ks::behavior_analysis::draft_json
{
    // TextEdit：一处文本替换；valid 为 false 表示无法定位，调用方不要修改编辑器。
    struct TextEdit
    {
        bool valid = false; // 是否得到可执行的替换。
        qsizetype begin = 0; // 替换起点（QString 下标，与 QTextCursor 位置一致）。
        qsizetype length = 0; // 被替换的长度，0 表示纯插入。
        QString replacement; // 新文本。
    };

    // SetStringMember：
    // - 作用：把顶层成员 key 的值设为 JSON 字符串 value；成员不存在时插入到 afterKey 之后（找不到则放在末尾）；
    // - 入参 text：编辑器全文（段落分隔已换成 \n）；key/value：成员名与新值；afterKey：插入位置参考成员，可空；
    // - 返回：一处替换；值已相同时返回 valid=true 且 length=0、replacement 为空，调用方可直接跳过。
    TextEdit SetStringMember(const QString& text, const QString& key, const QString& value, const QString& afterKey = QString());

    // RemoveMember：
    // - 作用：删除顶层成员 key（连同相邻逗号）；
    // - 入参 text：编辑器全文；key：成员名；
    // - 返回：一处替换；成员不存在时返回 valid=true 且无改动。
    TextEdit RemoveMember(const QString& text, const QString& key);
}
