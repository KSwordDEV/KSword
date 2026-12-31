#include "EtwEventModel.h"

#include <algorithm>
#include <cstdio>
#include <iterator>

namespace ks::r3::monitor {
namespace {

bool SamePropertyName(std::wstring_view left, std::wstring_view right) {
    return std::ranges::equal(left, right, [](wchar_t a, wchar_t b) {
        const auto lower = [](wchar_t c) { return c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c; };
        return lower(a) == lower(b);
    });
}

const std::wstring* ScalarProperty(const EtwEvent& event, std::wstring_view key) {
    for (const auto& [name, value] : event.dataFields) {
        if (SamePropertyName(name, key)) return &value;
    }
    return nullptr;
}

std::wstring SanitizeTsvCell(std::wstring value) {
    for (wchar_t& character : value) {
        if (character == L'\t' || character == L'\r' || character == L'\n') {
            character = L' ';
        }
    }
    return value;
}

void AppendTsvCell(std::wstring& output, const std::wstring& value, const bool firstCell) {
    if (!firstCell) {
        output.push_back(L'\t');
    }
    output += SanitizeTsvCell(value);
}

void AppendTsvEventRow(std::wstring& output, const EtwEvent& eventRow) {
    AppendTsvCell(output, std::to_wstring(eventRow.processId), true);
    AppendTsvCell(output, eventRow.timeText, false);
    AppendTsvCell(output, eventRow.providerText, false);
    AppendTsvCell(output, std::to_wstring(eventRow.threadId), false);
    AppendTsvCell(output, std::to_wstring(eventRow.eventId), false);
    AppendTsvCell(output, std::to_wstring(static_cast<unsigned int>(eventRow.level)), false);
    AppendTsvCell(output, eventRow.summary, false);
    output += L"\r\n";
}

} // namespace

bool IsEtwImageEvent(const EtwEvent& event) {
    const auto resource = event.filterFields.find("resource_type");
    return (resource != event.filterFields.end() && resource->second == L"映像") ||
        ((event.eventId == 5 || event.eventId == 6) &&
            SamePropertyName(event.providerText, L"{22fb2cd6-0e7b-422b-a0c7-2fad1fd0e716}"));
}

std::optional<std::wstring_view> EtwImageProcessName(const EtwEvent& event) {
    if (!IsEtwImageEvent(event)) return std::nullopt;
    if (const auto* name = ScalarProperty(event, L"processname")) return *name;
    const auto& fields = event.filterFields;
    const auto name = fields.find("header_process_name");
    const auto creation = fields.find("header_process_creation");
    const auto target = fields.find("target_pid");
    if (!event.processId || name == fields.end() || creation == fields.end() ||
        creation->second.empty() || creation->second == L"0" ||
        (target != fields.end() && target->second != std::to_wstring(event.processId))) return std::nullopt;
    return name->second;
}

void NormalizeEtwImageAliases(EtwEvent& event) {
    if (!IsEtwImageEvent(event)) return;
    const auto name = EtwImageProcessName(event); // 只借原属性或独立报头键，清理普通别名不会使视图失效。
    event.filterFields.erase("process_name");
    if (name) event.filterFields.insert_or_assign("process_name", std::wstring(*name));
    for (const auto key : {L"filename", L"imageloaded", L"imagename", L"imagefilename", L"path"}) {
        if (const auto* path = ScalarProperty(event, key)) {
            event.filterFields.insert_or_assign("image_path", *path);
            break;
        }
    }
}

EtwEventModel::EtwEventModel(const std::size_t maxRows)
    : maxRows_(maxRows == 0 ? 1 : maxRows) {}

void EtwEventModel::append(const EtwEvent& eventRow) {
    std::lock_guard<std::mutex> lock(mutex_);
    rows_.push_back(eventRow);
    if (rows_.size() > maxRows_) {
        const std::size_t extraCount = rows_.size() - maxRows_;
        rows_.erase(rows_.begin(), rows_.begin() + static_cast<std::ptrdiff_t>(extraCount));
    }
}

void EtwEventModel::clear() {
    std::lock_guard<std::mutex> lock(mutex_);
    rows_.clear();
}

std::vector<EtwEvent> EtwEventModel::snapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return rows_;
}

std::size_t EtwEventModel::rowCount() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return rows_.size();
}

std::wstring GuidToString(const GUID& value) {
    wchar_t buffer[64] = {};
    const int written = std::swprintf(
        buffer,
        std::size(buffer),
        L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
        static_cast<unsigned long>(value.Data1),
        value.Data2,
        value.Data3,
        value.Data4[0],
        value.Data4[1],
        value.Data4[2],
        value.Data4[3],
        value.Data4[4],
        value.Data4[5],
        value.Data4[6],
        value.Data4[7]);
    return written > 0 ? std::wstring(buffer, static_cast<std::size_t>(written)) : L"{}";
}

std::wstring FileTimeToLocalText(const LARGE_INTEGER& timestamp) {
    FILETIME utcTime{};
    utcTime.dwLowDateTime = timestamp.LowPart;
    utcTime.dwHighDateTime = static_cast<DWORD>(timestamp.HighPart);

    FILETIME localTime{};
    SYSTEMTIME systemTime{};
    if (::FileTimeToLocalFileTime(&utcTime, &localTime) == FALSE ||
        ::FileTimeToSystemTime(&localTime, &systemTime) == FALSE) {
        return L"-";
    }

    wchar_t buffer[64] = {};
    const int written = std::swprintf(
        buffer,
        std::size(buffer),
        L"%04u-%02u-%02u %02u:%02u:%02u.%03u",
        systemTime.wYear,
        systemTime.wMonth,
        systemTime.wDay,
        systemTime.wHour,
        systemTime.wMinute,
        systemTime.wSecond,
        systemTime.wMilliseconds);
    return written > 0 ? std::wstring(buffer, static_cast<std::size_t>(written)) : L"-";
}

std::wstring BuildVisibleEtwEventsTsv(
    const std::vector<EtwEvent>& rows,
    const std::vector<std::size_t>& visibleIndexes) {
    std::wstring output;
    bool wroteRow = false;
    for (const std::size_t sourceIndex : visibleIndexes) {
        if (sourceIndex >= rows.size()) {
            continue;
        }
        if (!wroteRow) {
            output = L"PID\t时间\tProvider\tTID\tEventId\tLevel\t摘要\r\n";
            wroteRow = true;
        }
        AppendTsvEventRow(output, rows[sourceIndex]);
    }
    return output;
}

} // namespace ks::r3::monitor
