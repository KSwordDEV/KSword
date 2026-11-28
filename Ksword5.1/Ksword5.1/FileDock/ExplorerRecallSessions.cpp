#include "ExplorerRecallProbe.h"

#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <algorithm>
#include <memory>
#include <Windows.h>
#include <shlobj.h>
#include <winsqlite/winsqlite3.h>

#pragma comment(lib, "winsqlite3.lib")
#pragma comment(lib, "delayimp.lib")

namespace ks::recall
{
namespace
{
// Keep the database read-only even when ExplorerRecall is using the same profile.
void readDatabase(Report& report)
{
    HMODULE library = LoadLibraryExW(L"winsqlite3.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (!library) { report.error = QStringLiteral("winsqlite3.dll (%1)").arg(GetLastError()); return; }
    struct Release { HMODULE module; ~Release() { FreeLibrary(module); } } release{library};
    sqlite3* raw = nullptr;
    const int opened = sqlite3_open_v2(report.source.toUtf8().constData(), &raw, SQLITE_OPEN_READONLY, nullptr);
    std::unique_ptr<sqlite3, decltype(&sqlite3_close)> db(raw, sqlite3_close);
    if (opened != SQLITE_OK) { report.error = QStringLiteral("sqlite3_open_v2 (%1)").arg(opened); return; }
    sqlite3_busy_timeout(raw, 1500);
    const char query[] = "SELECT snap.id,title,t,manual,partial,p FROM snap "
        "LEFT JOIN folder ON folder.s=snap.id ORDER BY t DESC,snap.id DESC,p";
    sqlite3_stmt* stmt = nullptr;
    const int prepared = sqlite3_prepare_v2(raw, query, -1, &stmt, nullptr);
    std::unique_ptr<sqlite3_stmt, decltype(&sqlite3_finalize)> statement(stmt, sqlite3_finalize);
    if (prepared != SQLITE_OK) { report.error = QString::fromUtf8(sqlite3_errmsg(raw)); return; }
    int rc;
    while ((rc = sqlite3_step(stmt)) == SQLITE_ROW) {
        auto field = [&](int i) {
            return QString::fromUtf8(reinterpret_cast<const char*>(sqlite3_column_text(stmt, i)), sqlite3_column_bytes(stmt, i));
        };
        report.rows.append(QJsonArray{field(0), field(1), localFileTime(sqlite3_column_int64(stmt, 2)),
            bool(sqlite3_column_int(stmt, 3)), bool(sqlite3_column_int(stmt, 4)), field(5)});
    }
    if (rc != SQLITE_DONE) {
        const QString error = QString::fromUtf8(sqlite3_errmsg(raw));
        if (report.rows.isEmpty()) report.error = error;
        else report.warn(error);
    }
}

bool readLegacy(Report& report)
{
    QFile file(report.source);
    if (!file.open(QIODevice::ReadOnly)) { report.error = file.errorString(); return false; }
    if (file.size() > 64 * 1024 * 1024) { report.error = QStringLiteral("JSON > 64 MiB"); return false; }
    QJsonParseError parse{};
    const auto root = QJsonDocument::fromJson(file.readAll(), &parse).object();
    if (root.value("Version").toInt() != 1 || !root.value("Items").isArray()) {
        report.error = parse.error == QJsonParseError::NoError ? QStringLiteral("JSON / Version / Items") : parse.errorString();
        return false;
    }
    const auto items = root.value("Items").toArray();
    for (qsizetype index = 0; index < items.size(); ++index) {
        const auto item = items.at(index).toObject();
        if (!item.value("Paths").isArray()) { report.warn(QStringLiteral("JSON / Paths")); continue; }
        const qint64 ticks = item.value("UtcTicks").toInteger();
        const QString when = ticks > 504911232000000000LL ? localFileTime(ticks - 504911232000000000LL) : QString();
        QJsonArray row{QString::number(index + 1), item.value("Name").toString(), when,
            item.value("Manual").toBool(), item.value("Partial").toBool(), QString()};
        const auto paths = item.value("Paths").toArray();
        if (paths.isEmpty()) report.rows.append(row);
        for (const auto& path : paths) {
            if (!path.isString()) { report.warn(QStringLiteral("JSON / Paths")); continue; }
            row[5] = path;
            report.rows.append(row);
        }
    }
    return true;
}
}

void collectSessions(Report& report)
{
    QString profile = qEnvironmentVariable("EXPLORER_SESSIONS_PROFILE");
    if (profile.isEmpty() || !QDir::isAbsolutePath(profile)) {
        PWSTR raw = nullptr;
        if (FAILED(SHGetKnownFolderPath(FOLDERID_LocalAppData, KF_FLAG_DONT_VERIFY, nullptr, &raw))) {
            report.error = QStringLiteral("FOLDERID_LocalAppData"); return;
        }
        profile = QString::fromWCharArray(raw) + QStringLiteral("/ExplorerFolderSessions");
        CoTaskMemFree(raw);
    }
    QString firstError;
    for (const QString name : {"sessions.sqlite3", "sessions.json", "sessions.json.bak"}) {
        const auto path = QDir::toNativeSeparators(QDir(profile).filePath(name));
        if (GetFileAttributesW(path.toStdWString().c_str()) == INVALID_FILE_ATTRIBUTES) {
            const auto err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) continue;
            report.source = path;
            report.error = QStringLiteral("GetFileAttributesW (%1)").arg(err); return;
        }
        report.source = path;
        if (name.endsWith(".sqlite3")) { readDatabase(report); return; }
        report.error.clear();
        if (readLegacy(report)) {
            if (!firstError.isEmpty()) report.warn(firstError);
            return;
        }
        if (firstError.isEmpty()) firstError = name + QStringLiteral(" · ") + report.error;
    }
    if (report.source.isEmpty()) {
        report.source = QDir::toNativeSeparators(profile);
        report.error = QStringLiteral("sessions.sqlite3 / sessions.json (Win32 2)");
    }
}
}
