#pragma once

// 详情文字 → 字段分组的整理工具。
// 行为分析等页面的详情由多段“名称：值”逐行文字拼成（部分文字来自共享的说明函数）。
// 本工具把这种文字整理成 FieldListView 使用的“名称 / 值”分组，供字段视图显示、搜索、复制和导出。

#include "FieldListView.h"

#include <string>
#include <vector>

namespace Ksword::Ui {

// DetailFieldTextOptions 是整理一段详情文字时的选项。
struct DetailFieldTextOptions {
    std::wstring title;            // 这段文字所属分组的标题，例如“事件”“技术信息”。
    std::wstring freeTextName;     // 没有“名称：”前缀的说明行使用的字段名，例如“说明”“内容”。
    bool technical = false;        // 为 true 时分组默认折叠（与“技术信息”分组相同）。
};

// ParseDetailFieldText 把多行详情文字整理成字段分组。
// 调用方式：
//   auto groups = ParseDetailFieldText(L"进程：notepad.exe (1234)\r\n结果：成功", {L"事件", L"说明", false});
// 整理规则：
//   - “名称：值”一行为一个字段；同一行里用四个空格隔开的多个“名称：值”拆成多个字段；
//   - “名称：”后面没有值时，下面连续的行（例如 JSON 原文）合起来作为这个字段的值，遇到空行或下一个“名称：值”结束；
//   - 单独一行“技术信息”开始默认折叠的技术信息分组；
//   - 空行后的一行短标题，如果下一行是“名称：值”，就作为新分组的标题；如果下一行是普通文字，就作为多行字段的名称；
//   - 其余普通文字行合并为 freeTextName 指定名称的字段。
// 入参：text 详情文字（\r\n 或 \n 换行）；options 分组标题、说明行字段名与是否折叠。
// 返回：按出现顺序排列的分组（没有字段的分组不返回）。
std::vector<FieldGroup> ParseDetailFieldText(const std::wstring& text, const DetailFieldTextOptions& options);

// MergeFieldGroupsByTitle 把标题相同的分组合并到第一次出现的位置，并把默认折叠的分组（技术信息）移到最后。
// 调用方式：MergeFieldGroupsByTitle(groups)；入参出参：groups 为待整理的分组，原地修改。
void MergeFieldGroupsByTitle(std::vector<FieldGroup>& groups);

} // namespace Ksword::Ui
