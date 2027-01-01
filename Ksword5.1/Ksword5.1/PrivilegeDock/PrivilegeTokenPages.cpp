#include "PrivilegeTokenPages.h"
#include "../UI/PageControlStyle.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/ParameterForm.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/ImmutableValueTable.h"
#include "../UI/ThemeStatusRole.h"
#include "../UI/InlineProgressStrip.h"
#include "../UI/InlineProgressRun.h"
#include "../ksword/process/process_run_as.h"

#include <TlHelp32.h>
#include <NTSecAPI.h>
#include <sddl.h>
#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDateTime>
#include <QFileDialog>
#include <QFileInfo>
#include <QFutureWatcher>
#include <QGroupBox>
#include <QPromise>
#include <QRunnable>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QLabel>
#include <QLineEdit>
#include <QMap>
#include <QMessageBox>
#include <QPushButton>
#include <QPointer>
#include <QSet>
#include <QShowEvent>
#include <QSplitter>
#include <QStandardItemModel>
#include <QTimer>
#include <QThreadPool>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <cstddef>
#include <cstring>
#include <memory>
#include <vector>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "Secur32.lib")

namespace
{
    QString text(const char* key, const QString& source)
    {
        return ks::i18n::contextText(QString::fromLatin1(key), source);
    }

    thread_local const ks::i18n::SourceTextSnapshot* tokenTranslation = nullptr;
    struct TokenTranslationScope
    {
        const ks::i18n::SourceTextSnapshot* previous;
        explicit TokenTranslationScope(const ks::i18n::SourceTextSnapshot& value)
            : previous(std::exchange(tokenTranslation, &value)) {}
        ~TokenTranslationScope() { tokenTranslation = previous; }
    };
    QString workerText(const char* key, const QString& source)
    { return tokenTranslation ? tokenTranslation->contextText(QString::fromLatin1(key), source) : source; }
    QString valueSourceText(const QString& source)
    { return tokenTranslation ? tokenTranslation->sourceText(source) : source; }

    template<typename Value> void retireTokenValue(Value value) noexcept
    {
        try
        {
            auto task = std::unique_ptr<QRunnable>(QRunnable::create([value = std::move(value)] {}));
            QThreadPool::globalInstance()->start(task.get()); task.release();
        }
        catch (...) {}
    }

    struct Handle final
    {
        HANDLE value = nullptr;
        ~Handle() { if (value && value != INVALID_HANDLE_VALUE) ::CloseHandle(value); }
        Handle() = default;
        Handle(const Handle&) = delete;
        Handle& operator=(const Handle&) = delete;
    };

    quint64 creationTime(HANDLE process)
    {
        FILETIME created{}, exited{}, kernel{}, user{};
        if (!::GetProcessTimes(process, &created, &exited, &kernel, &user)) return 0;
        return (static_cast<quint64>(created.dwHighDateTime) << 32) | created.dwLowDateTime;
    }

    struct ProcessLife
    {
        DWORD wait = WAIT_FAILED;
        DWORD error = ERROR_SUCCESS;
        bool known() const { return wait == WAIT_TIMEOUT || wait == WAIT_OBJECT_0; }
        bool alive() const { return wait == WAIT_TIMEOUT; }
    };

    ProcessLife processLife(HANDLE process)
    {
        ProcessLife result;
        result.wait = ::WaitForSingleObject(process, 0);
        result.error = result.wait == WAIT_FAILED ? ::GetLastError()
            : result.known() ? ERROR_SUCCESS : ERROR_INVALID_DATA;
        return result;
    }

    QString imagePath(HANDLE process)
    {
        std::vector<wchar_t> buffer(32768);
        DWORD length = static_cast<DWORD>(buffer.size());
        return ::QueryFullProcessImageNameW(process, 0, buffer.data(), &length)
            ? QString::fromWCharArray(buffer.data(), static_cast<int>(length)) : QString();
    }

    QString winError(DWORD code)
    {
        wchar_t* buffer = nullptr;
        ::FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM
            | FORMAT_MESSAGE_IGNORE_INSERTS, nullptr, code, 0,
            reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
        const QString message = buffer ? QString::fromWCharArray(buffer).trimmed() : QString();
        if (buffer) ::LocalFree(buffer);
        return QStringLiteral("Win32 %1: %2").arg(code).arg(message);
    }

    QString luidText(const LUID& luid)
    {
        return QStringLiteral("%1:%2").arg(static_cast<quint32>(luid.HighPart), 8, 16, QChar('0'))
            .arg(luid.LowPart, 8, 16, QChar('0'));
    }

    QString sidText(PSID sid)
    {
        if (!sid || !::IsValidSid(sid)) return {};
        wchar_t* result = nullptr;
        if (!::ConvertSidToStringSidW(sid, &result)) return {};
        const QString value = QString::fromWCharArray(result);
        ::LocalFree(result);
        return value;
    }

    QString sidAccount(PSID sid)
    {
        if (!sid || !::IsValidSid(sid)) return {};
        DWORD nameLength = 0, domainLength = 0;
        SID_NAME_USE use{};
        ::LookupAccountSidW(nullptr, sid, nullptr, &nameLength, nullptr, &domainLength, &use);
        if (!nameLength || nameLength > 32768 || domainLength > 32768) return {};
        std::vector<wchar_t> name(nameLength), domain(std::max<DWORD>(1, domainLength));
        if (!::LookupAccountSidW(nullptr, sid, name.data(), &nameLength, domain.data(), &domainLength, &use)) return {};
        const QString domainText = QString::fromWCharArray(domain.data());
        return (domainText.isEmpty() ? QString() : domainText + QChar('\\'))
            + QString::fromWCharArray(name.data());
    }

    QString hex(DWORD value) { return QStringLiteral("0x%1").arg(value, 8, 16, QChar('0')); }

    struct TokenCollector final
    {
        QJsonArray entries;
        QJsonArray errors;
        QJsonObject categories;
        HANDLE token = nullptr;

        void add(const QString& key, const QString& value, const QString& state = QStringLiteral("read"),
            const QString& sid = {})
        {
            QJsonObject entry{ { QStringLiteral("key"), key }, { QStringLiteral("value"), value },
                { QStringLiteral("state"), state } };
            if (!sid.isEmpty()) entry.insert(QStringLiteral("sid"), sid);
            entries.append(entry);
        }

        void failure(const QString& key, DWORD error)
        {
            const QString detail = winError(error);
            add(key, detail, QStringLiteral("unreadable"));
            errors.append(key + QStringLiteral(": ") + detail);
            categories.insert(key, QStringLiteral("unreadable"));
        }

        bool query(TOKEN_INFORMATION_CLASS information, const QString& key, std::vector<BYTE>& buffer)
        {
            DWORD length = 0;
            ::GetTokenInformation(token, information, nullptr, 0, &length);
            DWORD error = ::GetLastError();
            if (!length || length > 16 * 1024 * 1024)
            {
                failure(key, length ? ERROR_INVALID_DATA : error);
                return false;
            }
            for (int attempt = 0; attempt < 3; ++attempt)
            {
                buffer.resize(length);
                DWORD actual = 0;
                if (::GetTokenInformation(token, information, buffer.data(), length, &actual))
                {
                    if (!actual || actual > length) { failure(key, ERROR_INVALID_DATA); return false; }
                    buffer.resize(actual);
                    categories.insert(key, QStringLiteral("read"));
                    return true;
                }
                error = ::GetLastError();
                if (error != ERROR_INSUFFICIENT_BUFFER || actual <= length || actual > 16 * 1024 * 1024) break;
                length = actual;
            }
            failure(key, error);
            return false;
        }

        template<typename T> bool fixed(TOKEN_INFORMATION_CLASS information, const QString& key, T& value)
        {
            DWORD actual = 0;
            if (::GetTokenInformation(token, information, &value, sizeof(value), &actual) && actual == sizeof(value))
            {
                categories.insert(key, QStringLiteral("read"));
                return true;
            }
            failure(key, actual > sizeof(value) ? ERROR_INVALID_DATA : ::GetLastError());
            return false;
        }

        void sid(TOKEN_INFORMATION_CLASS information, const QString& key)
        {
            std::vector<BYTE> buffer;
            if (!query(information, key, buffer)) return;
            if (buffer.size() < sizeof(PSID)) { failure(key, ERROR_INVALID_DATA); return; }
            PSID value = *reinterpret_cast<PSID*>(buffer.data());
            if (!value) { add(key, {}, QStringLiteral("absent")); return; }
            const QString raw = sidText(value);
            if (raw.isEmpty()) { failure(key, ERROR_INVALID_SID); return; }
            add(key, raw, QStringLiteral("read"), raw);
            add(key + QStringLiteral("/account"), sidAccount(value));
        }

        void groups(TOKEN_INFORMATION_CLASS information, const QString& key)
        {
            std::vector<BYTE> buffer;
            if (!query(information, key, buffer)) return;
            if (buffer.size() < offsetof(TOKEN_GROUPS, Groups)) { failure(key, ERROR_INVALID_DATA); return; }
            const auto* groups = reinterpret_cast<const TOKEN_GROUPS*>(buffer.data());
            const size_t maximum = (buffer.size() - offsetof(TOKEN_GROUPS, Groups)) / sizeof(SID_AND_ATTRIBUTES);
            if (groups->GroupCount > maximum) { failure(key, ERROR_INVALID_DATA); return; }
            add(key + QStringLiteral("/count"), QString::number(groups->GroupCount));
            for (DWORD index = 0; index < groups->GroupCount; ++index)
            {
                const auto& group = groups->Groups[index];
                const QString raw = sidText(group.Sid);
                if (raw.isEmpty()) { failure(key + QChar('/') + QString::number(index), ERROR_INVALID_SID); continue; }
                const QString groupKey = key + QChar('/') + raw;
                // Attribute bits are compared independently; display names never establish identity.
                add(groupKey + QStringLiteral("/attributes"), hex(group.Attributes), QStringLiteral("read"), raw);
                add(groupKey + QStringLiteral("/enabled"), QString::number((group.Attributes & SE_GROUP_ENABLED) != 0), QStringLiteral("read"), raw);
                add(groupKey + QStringLiteral("/deny_only"), QString::number((group.Attributes & SE_GROUP_USE_FOR_DENY_ONLY) != 0), QStringLiteral("read"), raw);
                add(groupKey + QStringLiteral("/account"), sidAccount(group.Sid), QStringLiteral("read"), raw);
            }
        }

        void privileges(const QString& key)
        {
            std::vector<BYTE> buffer;
            if (!query(TokenPrivileges, key, buffer)) return;
            if (buffer.size() < offsetof(TOKEN_PRIVILEGES, Privileges)) { failure(key, ERROR_INVALID_DATA); return; }
            const auto* privileges = reinterpret_cast<const TOKEN_PRIVILEGES*>(buffer.data());
            const size_t maximum = (buffer.size() - offsetof(TOKEN_PRIVILEGES, Privileges)) / sizeof(LUID_AND_ATTRIBUTES);
            if (privileges->PrivilegeCount > maximum) { failure(key, ERROR_INVALID_DATA); return; }
            add(key + QStringLiteral("/count"), QString::number(privileges->PrivilegeCount));
            for (DWORD index = 0; index < privileges->PrivilegeCount; ++index)
            {
                const auto& privilege = privileges->Privileges[index];
                wchar_t name[256]{};
                DWORD nameLength = 256;
                const QString identity = ::LookupPrivilegeNameW(nullptr, const_cast<LUID*>(&privilege.Luid), name, &nameLength)
                    ? QString::fromWCharArray(name, static_cast<int>(nameLength)) : luidText(privilege.Luid);
                const QString prefix = key + QChar('/') + identity;
                add(prefix + QStringLiteral("/attributes"), hex(privilege.Attributes));
                add(prefix + QStringLiteral("/enabled"), QString::number((privilege.Attributes & SE_PRIVILEGE_ENABLED) != 0));
                add(prefix + QStringLiteral("/default_enabled"), QString::number((privilege.Attributes & SE_PRIVILEGE_ENABLED_BY_DEFAULT) != 0));
                add(prefix + QStringLiteral("/removed"), QString::number((privilege.Attributes & SE_PRIVILEGE_REMOVED) != 0));
            }
        }

        void scalar(TOKEN_INFORMATION_CLASS information, const QString& key)
        {
            DWORD value = 0;
            if (fixed(information, key, value)) add(key, QString::number(value));
        }

        void collect(const QString& prefix = {})
        {
            sid(TokenUser, prefix + QStringLiteral("user"));
            sid(TokenOwner, prefix + QStringLiteral("owner"));
            sid(TokenPrimaryGroup, prefix + QStringLiteral("primary_group"));
            groups(TokenGroups, prefix + QStringLiteral("groups"));
            groups(TokenRestrictedSids, prefix + QStringLiteral("restricted_sids"));
            groups(TokenCapabilities, prefix + QStringLiteral("capabilities"));
            groups(TokenLogonSid, prefix + QStringLiteral("logon_sids"));
            privileges(prefix + QStringLiteral("privileges"));
            scalar(TokenElevation, prefix + QStringLiteral("elevated"));
            scalar(TokenElevationType, prefix + QStringLiteral("elevation_type"));
            scalar(TokenUIAccess, prefix + QStringLiteral("ui_access"));
            scalar(TokenIsAppContainer, prefix + QStringLiteral("app_container"));
            scalar(TokenHasRestrictions, prefix + QStringLiteral("has_restrictions"));
            scalar(TokenVirtualizationAllowed, prefix + QStringLiteral("virtualization_allowed"));
            scalar(TokenVirtualizationEnabled, prefix + QStringLiteral("virtualization_enabled"));
            scalar(TokenSessionId, prefix + QStringLiteral("wts_session_id"));
            scalar(TokenType, prefix + QStringLiteral("token_type"));
            sid(TokenAppContainerSid, prefix + QStringLiteral("app_container_sid"));
            std::vector<BYTE> label;
            const QString integrityKey = prefix + QStringLiteral("integrity");
            if (query(TokenIntegrityLevel, integrityKey, label))
            {
                if (label.size() < sizeof(TOKEN_MANDATORY_LABEL)) failure(integrityKey, ERROR_INVALID_DATA);
                else
                {
                    const auto* integrity = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label.data());
                    const QString raw = sidText(integrity->Label.Sid);
                    if (raw.isEmpty()) failure(integrityKey, ERROR_INVALID_SID);
                    else
                    {
                        add(integrityKey + QStringLiteral("/sid"), raw, QStringLiteral("read"), raw);
                        add(integrityKey + QStringLiteral("/attributes"), hex(integrity->Label.Attributes));
                        const BYTE count = *::GetSidSubAuthorityCount(integrity->Label.Sid);
                        if (count) add(integrityKey + QStringLiteral("/rid"), QString::number(*::GetSidSubAuthority(integrity->Label.Sid, count - 1)));
                    }
                }
            }
            TOKEN_STATISTICS statistics{};
            if (fixed(TokenStatistics, prefix + QStringLiteral("statistics"), statistics))
            {
                add(prefix + QStringLiteral("authentication_id"), luidText(statistics.AuthenticationId));
                add(prefix + QStringLiteral("token_id"), luidText(statistics.TokenId));
                add(prefix + QStringLiteral("modified_id"), luidText(statistics.ModifiedId));
            }
            TOKEN_MANDATORY_POLICY policy{};
            if (fixed(TokenMandatoryPolicy, prefix + QStringLiteral("mandatory_policy"), policy))
                add(prefix + QStringLiteral("mandatory_policy"), hex(policy.Policy));
        }
    };

    QJsonObject tokenOnProcess(HANDLE process, DWORD pid)
    {
        const quint64 created = creationTime(process);
        const auto initialLife = processLife(process);
        QJsonObject metadata{ { QStringLiteral("pid"), static_cast<double>(pid) },
            { QStringLiteral("creationTime100ns"), QString::number(created) },
            { QStringLiteral("imagePath"), imagePath(process) },
            { QStringLiteral("capturedAtUtc"), QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs) } };
        if (initialLife.known()) metadata.insert(QStringLiteral("aliveAfterCapture"), initialLife.alive());
        else return { { QStringLiteral("entries"), QJsonArray{} },
            { QStringLiteral("errors"), QJsonArray{winError(initialLife.error)} },
            { QStringLiteral("metadata"), metadata }, { QStringLiteral("readable"), false } };
        Handle token;
        if (!created || !::OpenProcessToken(process, TOKEN_QUERY, &token.value))
        {
            const QString error = winError(::GetLastError());
            return { { QStringLiteral("entries"), QJsonArray{} }, { QStringLiteral("errors"), QJsonArray{error} },
                { QStringLiteral("metadata"), metadata }, { QStringLiteral("readable"), false } };
        }
        TokenCollector collector;
        collector.token = token.value;
        collector.collect();
        TOKEN_ELEVATION_TYPE elevation{};
        DWORD length = 0;
        if (::GetTokenInformation(token.value, TokenElevationType, &elevation, sizeof(elevation), &length)
            && elevation == TokenElevationTypeDefault)
        {
            collector.add(QStringLiteral("linked"), {}, QStringLiteral("absent"));
            collector.categories.insert(QStringLiteral("linked"), QStringLiteral("absent"));
        }
        else
        {
            TOKEN_LINKED_TOKEN linked{};
            if (collector.fixed(TokenLinkedToken, QStringLiteral("linked"), linked))
            {
                Handle linkedHandle;
                linkedHandle.value = linked.LinkedToken;
                collector.add(QStringLiteral("linked"), QStringLiteral("1"));
                collector.token = linkedHandle.value;
                collector.collect(QStringLiteral("linked/"));
            }
        }
        const auto finalLife = processLife(process);
        if (!finalLife.known())
        {
            collector.errors.append(winError(finalLife.error));
            metadata.remove(QStringLiteral("aliveAfterCapture"));
        }
        else
        {
            if (!finalLife.alive()) collector.errors.append(QStringLiteral("Process exited during token capture"));
            metadata.insert(QStringLiteral("aliveAfterCapture"), finalLife.alive());
        }
        return { { QStringLiteral("entries"), collector.entries }, { QStringLiteral("errors"), collector.errors },
            { QStringLiteral("categories"), collector.categories }, { QStringLiteral("metadata"), metadata },
            { QStringLiteral("readable"), true } };
    }

    QJsonObject processList(bool authentication)
    {
        QJsonArray processes, errors;
        Handle snapshot;
        snapshot.value = ::CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        PROCESSENTRY32W item{};
        item.dwSize = sizeof(item);
        if (snapshot.value == INVALID_HANDLE_VALUE || !::Process32FirstW(snapshot.value, &item))
            return { { QStringLiteral("processes"), processes }, { QStringLiteral("errors"), QJsonArray{winError(::GetLastError())} } };
        do
        {
            QJsonObject record{ { QStringLiteral("pid"), static_cast<double>(item.th32ProcessID) },
                { QStringLiteral("name"), QString::fromWCharArray(item.szExeFile) } };
            Handle process;
            process.value = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, item.th32ProcessID);
            if (process.value)
            {
                record.insert(QStringLiteral("creationTime100ns"), QString::number(creationTime(process.value)));
                record.insert(QStringLiteral("imagePath"), imagePath(process.value));
                if (authentication)
                {
                    Handle token;
                    TOKEN_STATISTICS statistics{};
                    DWORD length = 0;
                    if (::OpenProcessToken(process.value, TOKEN_QUERY, &token.value)
                        && ::GetTokenInformation(token.value, TokenStatistics, &statistics, sizeof(statistics), &length))
                        record.insert(QStringLiteral("authentication_id"), luidText(statistics.AuthenticationId));
                    else record.insert(QStringLiteral("error"), winError(::GetLastError()));
                }
                const auto life = processLife(process.value);
                if (!life.known() || !life.alive())
                {
                    record.remove(QStringLiteral("authentication_id"));
                    record.insert(QStringLiteral("error"), life.known()
                        ? QStringLiteral("Process exited during token capture") : winError(life.error));
                }
            }
            else record.insert(QStringLiteral("error"), winError(::GetLastError()));
            processes.append(record);
        } while (::Process32NextW(snapshot.value, &item));
        const DWORD finalError = ::GetLastError();
        if (finalError != ERROR_NO_MORE_FILES) errors.append(winError(finalError));
        return { { QStringLiteral("processes"), processes }, { QStringLiteral("errors"), errors } };
    }

    QString lsaString(const LSA_UNICODE_STRING& value)
    {
        return value.Buffer && value.Length && value.Length % sizeof(wchar_t) == 0
            ? QString::fromWCharArray(value.Buffer, value.Length / sizeof(wchar_t)) : QString();
    }

    QJsonObject sessionsSnapshot()
    {
        QJsonArray sessions, errors;
        ULONG count = 0;
        PLUID identifiers = nullptr;
        const NTSTATUS status = ::LsaEnumerateLogonSessions(&count, &identifiers);
        if (status != 0)
            errors.append(winError(::LsaNtStatusToWinError(status)));
        else
        {
            struct LsaBuffer { void* value; ~LsaBuffer() { if (value) ::LsaFreeReturnBuffer(value); } } guard{identifiers};
            for (ULONG index = 0; index < count; ++index)
            {
                QJsonObject row{ { QStringLiteral("luid"), luidText(identifiers[index]) } };
                PSECURITY_LOGON_SESSION_DATA data = nullptr;
                const NTSTATUS itemStatus = ::LsaGetLogonSessionData(&identifiers[index], &data);
                LsaBuffer itemGuard{data};
                if (itemStatus != 0 || !data || data->Size < offsetof(SECURITY_LOGON_SESSION_DATA, LogonTime) + sizeof(LARGE_INTEGER))
                    row.insert(QStringLiteral("error"), winError(itemStatus ? ::LsaNtStatusToWinError(itemStatus) : ERROR_INVALID_DATA));
                else
                {
                    const QString domain = lsaString(data->LogonDomain);
                    row.insert(QStringLiteral("account"), (domain.isEmpty() ? QString() : domain + QChar('\\')) + lsaString(data->UserName));
                    row.insert(QStringLiteral("sid"), sidText(data->Sid));
                    row.insert(QStringLiteral("type"), static_cast<double>(data->LogonType));
                    row.insert(QStringLiteral("wts_session_id"), static_cast<double>(data->Session));
                    row.insert(QStringLiteral("package"), lsaString(data->AuthenticationPackage));
                    row.insert(QStringLiteral("logonTime100ns"), QString::number(data->LogonTime.QuadPart));
                }
                sessions.append(row);
            }
        }
        QJsonObject processes = processList(true);
        for (const QJsonValue& error : processes.value(QStringLiteral("errors")).toArray()) errors.append(error);
        return { { QStringLiteral("sessions"), sessions },
            { QStringLiteral("processes"), processes.value(QStringLiteral("processes")) },
            { QStringLiteral("errors"), errors } };
    }

    template<typename Work, typename Done> void async(QWidget* owner, Work work, Done done)
    {
        using Result = decltype(work());
        using SharedResult = std::shared_ptr<const Result>;
        const auto translator = ks::i18n::LanguageManager::instance().sourceTextSnapshot();
        auto* watcher = new QFutureWatcher<SharedResult>(owner);
        QObject::connect(watcher, &QFutureWatcher<SharedResult>::finished, owner, [watcher, done, alive = QPointer<QWidget>(owner)]()
        {
            QObject::disconnect(watcher, nullptr, alive.data(), nullptr);
            auto result = watcher->result();
            const QPointer<QObject> watcherAlive(watcher);
            watcher->setFuture({});
            if (watcherAlive) watcher->deleteLater();
            if (alive) done(*result);
            retireTokenValue(std::move(result));
        });
        // A destroyed page disconnects delivery; worker captures contain values and never a UI pointer.
        auto promise = std::make_shared<QPromise<SharedResult>>();
        promise->start();
        watcher->setFuture(promise->future());
        QThreadPool::globalInstance()->start(QRunnable::create([promise, work = std::move(work), translator]()
        {
            const TokenTranslationScope scope(translator);
            promise->addResult(std::make_shared<const Result>(work()));
            promise->finish();
        }));
    }

    QString errorText(const QJsonObject& snapshot)
    {
        QStringList errors;
        for (const QJsonValue& value : snapshot.value(QStringLiteral("errors")).toArray()) errors.append(tokenTranslation ? valueSourceText(value.toString()) : ks::i18n::sourceText(value.toString()));
        return errors.join(QChar('\n'));
    }

    bool sameIdentity(const QJsonObject& snapshot, DWORD pid, quint64 expected)
    {
        const auto metadata = snapshot.value(QStringLiteral("metadata")).toObject();
        return metadata.value(QStringLiteral("pid")).toDouble() == pid
            && expected != 0 && metadata.value(QStringLiteral("creationTime100ns")).toString().toULongLong() == expected;
    }

    QString unavailableText()
    {
        return tokenTranslation ? workerText("privilege.workbench.tokens.unreadable", QStringLiteral("不可读（不能推断为不存在）")) : text("privilege.workbench.tokens.unreadable", QStringLiteral("不可读（不能推断为不存在）"));
    }

    QString absentText()
    {
        return tokenTranslation ? workerText("privilege.workbench.tokens.absent", QStringLiteral("不存在")) : text("privilege.workbench.tokens.absent", QStringLiteral("不存在"));
    }

    QString identityChangedText()
    {
        return text("privilege.workbench.tokens.identity_changed", QStringLiteral("进程已退出或 PID 已复用，请重新选择进程。"));
    }

    QString missingValue(const QJsonObject& snapshot, const QString& key)
    {
        if (!snapshot.value(QStringLiteral("readable")).toBool()) return unavailableText();
        const auto categories = snapshot.value(QStringLiteral("categories")).toObject();
        QString category = key;
        while (!category.isEmpty())
        {
            const QString state = categories.value(category).toString();
            if (state == QStringLiteral("unreadable")) return unavailableText();
            if (state == QStringLiteral("absent") || state == QStringLiteral("read")) return absentText();
            const int slash = category.lastIndexOf(QChar('/'));
            if (slash < 0) break;
            category = category.left(slash);
        }
        return unavailableText();
    }

    QString displayValue(const QJsonObject& entry)
    {
        const QString state = entry.value(QStringLiteral("state")).toString();
        if (state == QStringLiteral("unreadable")) return unavailableText() + QStringLiteral(": ") + entry.value(QStringLiteral("value")).toString();
        if (state == QStringLiteral("absent")) return absentText();
        return entry.value(QStringLiteral("value")).toString();
    }

    ks::ui::ImmutableTableSource comparisonSource(const QJsonObject& left, const QJsonObject& right, bool differences,
        const ks::i18n::SourceTextSnapshot& translator)
    {
        const TokenTranslationScope scope(translator);
        QMap<QString, QJsonObject> a, b;
        for (const auto& value : left.value(QStringLiteral("entries")).toArray())
            a.insert(value.toObject().value(QStringLiteral("key")).toString(), value.toObject());
        for (const auto& value : right.value(QStringLiteral("entries")).toArray())
            b.insert(value.toObject().value(QStringLiteral("key")).toString(), value.toObject());
        QSet<QString> keySet;
        for (auto it = a.cbegin(); it != a.cend(); ++it) keySet.insert(it.key());
        for (auto it = b.cbegin(); it != b.cend(); ++it) keySet.insert(it.key());
        QStringList keys = keySet.values();
        std::sort(keys.begin(), keys.end());
        QVector<ks::ui::ImmutableTableRow> rows;
        for (const auto& key : keys)
        {
            const QString av = a.contains(key) ? displayValue(a.value(key)) : missingValue(left, key);
            const QString bv = b.contains(key) ? displayValue(b.value(key)) : missingValue(right, key);
            const bool known = a.value(key).value(QStringLiteral("state")).toString() != QStringLiteral("unreadable")
                && b.value(key).value(QStringLiteral("state")).toString() != QStringLiteral("unreadable")
                && !av.startsWith(unavailableText()) && !bv.startsWith(unavailableText());
            const bool equal = known && av == bv;
            if (differences && equal) continue;
            const QString sid = a.value(key).value(QStringLiteral("sid")).toString().isEmpty()
                ? b.value(key).value(QStringLiteral("sid")).toString() : a.value(key).value(QStringLiteral("sid")).toString();
            const QString state = !known ? workerText("privilege.workbench.tokens.unknown", QStringLiteral("无法确定"))
                : equal ? workerText("privilege.workbench.tokens.equal", QStringLiteral("相同"))
                : workerText("privilege.workbench.tokens.different", QStringLiteral("不同"));
            const QStringList row{key, av, bv, state};
            ks::ui::ImmutableTableRow value;
            value.key = key;
            value.cells = row;
            value.searchText = row.join(QChar(' '));
            value.roles.insert(Qt::UserRole, sid);
            value.rolesInAllColumns = true;
            rows.push_back(std::move(value));
        }
        return ks::ui::MakeImmutableTableSource(std::move(rows));
    }

    using ValueTable = ks::ui::ImmutableValueTable;
    using TableHeader = ks::ui::ImmutableTableHeader;
    ValueTable* valueTable(QWidget* owner, QVector<TableHeader> headers)
    {
        auto* result = new ValueTable(owner, std::move(headers));
        ks::ui::SetTableActionBarMode(result, ks::ui::TableActionBarMode::Compact);
        return result;
    }
    void copySid(ValueTable* source, int column)
    {
        const QString sid = source->currentCell(column, Qt::UserRole).toString();
        if (sid.startsWith(QStringLiteral("S-"))) QApplication::clipboard()->setText(sid);
    }

    void openProcessDetail(QWidget* owner, const QJsonObject& record, QLabel* status,
        const std::function<void(DWORD, quint64)>& openProcess)
    {
        const DWORD pid = static_cast<DWORD>(record.value(QStringLiteral("pid")).toDouble());
        const quint64 expected = record.value(QStringLiteral("creationTime100ns")).toString().toULongLong();
        if (!pid || !expected) { status->setText(identityChangedText()); return; }
        async(owner, [pid]()
        {
            Handle process;
            process.value = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
            const DWORD openError = process.value ? ERROR_SUCCESS : ::GetLastError();
            const auto life = process.value ? processLife(process.value) : ProcessLife{};
            const DWORD error = openError ? openError : life.error;
            QJsonObject metadata{
                { QStringLiteral("pid"), static_cast<double>(pid) },
                { QStringLiteral("creationTime100ns"), QString::number(process.value ? creationTime(process.value) : 0) } };
            if (process.value && life.known()) metadata.insert(QStringLiteral("aliveAfterCapture"), life.alive());
            return QJsonObject{ { QStringLiteral("errors"), error ? QJsonArray{winError(error)} : QJsonArray{} },
                { QStringLiteral("metadata"), metadata } };
        },
            [status, pid, expected, openProcess](const QJsonObject& snapshot)
            {
                if (!snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("creationTime100ns")).toString().toULongLong()
                    || !snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("aliveAfterCapture")).isBool())
                { status->setText(errorText(snapshot).isEmpty() ? unavailableText() : errorText(snapshot)); return; }
                if (!sameIdentity(snapshot, pid, expected)
                    || !snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("aliveAfterCapture")).toBool())
                { status->setText(identityChangedText()); return; }
                if (openProcess) openProcess(pid, expected);
                else status->setText(text("privilege.workbench.sessions.no_navigation", QStringLiteral("进程详情导航尚未连接。")));
            });
    }

    class TokenComparePage final : public QWidget
    {
    public:
        explicit TokenComparePage(QWidget* parent) : QWidget(parent)
        {
            auto* layout = new QVBoxLayout(this);
            // targetSection：“对比对象”分区，A、B 两侧各一张单字段表单并排，比较后在字段下方显示已锁定的进程身份。
            auto* targetSection = new QGroupBox(ks::i18n::sourceText(QStringLiteral("对比对象")), this);
            auto* targetLayout = new QVBoxLayout(targetSection);
            ks::ui::StyleParameterSection(targetSection);
            ks::ui::SetParameterSectionDescription(targetSection,
                QStringLiteral("选择两个进程，按 PID 与创建时间锁定后逐项对比"));
            // selectors：两侧表单的横向容器，宽度平分；sideForms：A、B 两侧的字段表单。
            auto* selectors = new QHBoxLayout;
            selectors->setContentsMargins(0, 0, 0, 0);
            selectors->setSpacing(24);
            ks::ui::ParameterForm* sideForms[2]{};
            for (int side = 0; side < 2; ++side)
            {
                sideForms[side] = new ks::ui::ParameterForm(targetSection);
                m_process[side] = new QComboBox(sideForms[side]);
                // 两侧进程选择器使用同一底面和箭头状态，保持比较列对齐。
                ks::ui::StylePrimaryCombo(m_process[side]);
                m_process[side]->setObjectName(side == 0 ? QStringLiteral("privilege_token_pid_a") : QStringLiteral("privilege_token_pid_b"));
                m_process[side]->setEditable(true);
                m_process[side]->setInsertPolicy(QComboBox::NoInsert);
                m_process[side]->setMinimumContentsLength(12);
                m_process[side]->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
                ks::ui::NormalizeToolbarControl(m_process[side]);
                m_process[side]->lineEdit()->setPlaceholderText(text("privilege.workbench.tokens.pid_hint", QStringLiteral("选择进程或输入 PID")));
                sideForms[side]->addField(side == 0 ? text("privilege.workbench.tokens.process_a", QStringLiteral("进程 A"))
                    : text("privilege.workbench.tokens.process_b", QStringLiteral("进程 B")), m_process[side],
                    QStringLiteral("令牌来源进程，可从列表选择或直接输入 PID"));
                // 身份行：整行次级说明，比较完成前没有内容，整行隐藏。
                m_identityRow[side] = sideForms[side]->addNote(QString());
                m_identity[side] = qobject_cast<QLabel*>(m_identityRow[side]->field());
                m_identityRow[side]->setVisible(false);
                selectors->addWidget(sideForms[side], 1);
                connect(m_process[side], &QComboBox::currentIndexChanged, this, [this, side](int)
                {
                    m_anchor[side] = 0;
                    m_snapshots[side] = {};
                });
                connect(m_process[side]->lineEdit(), &QLineEdit::textEdited, this, [this, side](const QString&)
                {
                    m_anchor[side] = 0;
                    m_snapshots[side] = {};
                });
            }
            targetLayout->addLayout(selectors);
            // 两侧标签列等宽，A、B 字段起点对齐。
            ks::ui::ParameterForm::alignLabelColumns({ sideForms[0], sideForms[1] });
            layout->addWidget(targetSection);
            auto* bar = new QHBoxLayout;
            m_refresh = new QPushButton(text("privilege.workbench.tokens.compare", QStringLiteral("刷新并对比")), this);
            m_refresh->setObjectName(QStringLiteral("privilege_token_compare"));
            m_processRefresh = new QPushButton(text("privilege.workbench.tokens.process_refresh", QStringLiteral("更新进程选择")), this);
            m_differences = new QCheckBox(text("privilege.workbench.tokens.differences", QStringLiteral("只显示差异")), this);
            m_differences->setObjectName(QStringLiteral("privilege_token_differences"));
            m_search = new QLineEdit(this);
            m_search->setObjectName(QStringLiteral("privilege_token_search"));
            ks::ui::StyleSearchField(m_search);
            m_search->setPlaceholderText(text("privilege.workbench.tokens.search", QStringLiteral("搜索字段、SID 或权限")));
            auto* copy = new QPushButton(text("privilege.workbench.tokens.copy_sid", QStringLiteral("复制选中 SID")), this);
            copy->setObjectName(QStringLiteral("privilege_token_copy_sid"));
            bar->addWidget(m_refresh); bar->addWidget(m_processRefresh); bar->addWidget(m_differences);
            bar->addWidget(m_search, 1); bar->addWidget(copy);
            ks::ui::NormalizeToolbarRow(bar);
            layout->addLayout(bar);
            // 进度行：读取进程列表或两个令牌超过约 400ms 时显示阶段与用时；
            // 令牌读取是单次系统调用序列，无法中途停止，不提供取消；默认隐藏不占位。
            m_progress = new ks::ui::InlineProgressStrip(this);
            layout->addWidget(m_progress);
            auto* legend = new QLabel(text("privilege.workbench.tokens.legend", QStringLiteral("SID 和权限属性按原始值对比；布尔值 1=是、0=否。完整性 RID：4096=低、8192=中、12288=高、16384=SYSTEM。不可读字段保留为未知。")), this);
            legend->setWordWrap(true); layout->addWidget(legend);
            m_table = valueTable(this, { TableHeader(QStringLiteral("privilege.workbench.tokens.field"), QStringLiteral("字段")),
                TableHeader(QStringLiteral("privilege.workbench.tokens.value_a"), QStringLiteral("A 值")), TableHeader(QStringLiteral("privilege.workbench.tokens.value_b"), QStringLiteral("B 值")),
                TableHeader(QStringLiteral("privilege.workbench.tokens.result"), QStringLiteral("结果")) });
            m_table->setObjectName(QStringLiteral("privilege_token_comparison_table"));
            // 页面已经有令牌 A/B 比较，通用快照栏不应再重复一套比较动作。
            ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Compact);
            layout->addWidget(m_table, 1);
            m_status = new QLabel(text("privilege.workbench.tokens.idle", QStringLiteral("选择两个进程后刷新；查询不调整目标令牌。")), this);
            m_status->setWordWrap(true); m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
            layout->addWidget(m_status);
            connect(m_refresh, &QPushButton::clicked, this, [this]() { compare(); });
            connect(m_processRefresh, &QPushButton::clicked, this, [this]() { refreshProcesses(); });
            connect(m_differences, &QCheckBox::toggled, this, [this]() { render(); });
            connect(m_search, &QLineEdit::textChanged, this, [this]() { m_table->setQuery(m_search->text().trimmed()); });
            connect(copy, &QPushButton::clicked, this, [this]() { copySid(m_table, 0); });
        }

    protected:
        void showEvent(QShowEvent* event) override
        {
            QWidget::showEvent(event);
            if (!m_loaded) { m_loaded = true; QTimer::singleShot(0, this, [this]() { refreshProcesses(); }); }
        }

    private:
        DWORD selectedPid(int side) const
        {
            const QJsonObject selected = m_process[side]->currentData().toJsonObject();
            const QString selectedLabel = m_process[side]->itemText(m_process[side]->currentIndex());
            if (m_process[side]->currentText() == selectedLabel && !selected.isEmpty())
                return static_cast<DWORD>(selected.value(QStringLiteral("pid")).toDouble());
            bool okay = false;
            const quint64 value = m_process[side]->currentText().trimmed().toULongLong(&okay);
            return okay && value > 0 && value <= MAXDWORD ? static_cast<DWORD>(value) : 0;
        }

        void refreshProcesses()
        {
            if (m_busy || m_listBusy) return;
            m_listBusy = true;
            m_processRefresh->setEnabled(false);
            m_refresh->setEnabled(false);
            for (auto* process : m_process) process->setEnabled(false);
            const DWORD left = selectedPid(0), right = selectedPid(1);
            // listRun：读取进程列表的进度轮次（首次进入与手动更新都会显示）。
            const quint64 listRun = ks::ui::BeginInlineProgressRun(
                m_progress,
                QStringLiteral("token_processes"),
                QStringLiteral("正在读取进程列表"),
                0);
            async(this, []() { return processList(false); }, [this, left, right, listRun](const QJsonObject& result)
            {
                // 列表已返回：先结束本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progress, listRun);
                for (int side = 0; side < 2; ++side)
                {
                    const DWORD wanted = side == 0 ? left : right;
                    bool found = false;
                    m_process[side]->clear();
                    for (const auto& value : result.value(QStringLiteral("processes")).toArray())
                    {
                        const auto record = value.toObject();
                        const DWORD pid = static_cast<DWORD>(record.value(QStringLiteral("pid")).toDouble());
                        m_process[side]->addItem(QStringLiteral("%1 | PID %2").arg(record.value(QStringLiteral("name")).toString()).arg(pid), record);
                        if (pid == wanted || (!wanted && pid == ::GetCurrentProcessId()))
                        { m_process[side]->setCurrentIndex(m_process[side]->count() - 1); found = true; }
                    }
                    if (wanted && !found) m_process[side]->setEditText(QString::number(wanted));
                    m_process[side]->setEnabled(true);
                }
                m_listBusy = false;
                m_processRefresh->setEnabled(true);
                m_refresh->setEnabled(true);
                if (!errorText(result).isEmpty()) m_status->setText(errorText(result));
            });
        }

        void compare()
        {
            if (m_busy || m_listBusy) return;
            const DWORD a = selectedPid(0), b = selectedPid(1);
            if (!a || !b) { m_status->setText(text("privilege.workbench.tokens.invalid_pid", QStringLiteral("请输入有效的非零 PID。"))); return; }
            quint64 expected[2]{};
            for (int side = 0; side < 2; ++side)
            {
                expected[side] = m_anchor[side];
                if (!expected[side])
                {
                    const auto record = m_process[side]->currentData().toJsonObject();
                    if (m_process[side]->currentText() == m_process[side]->itemText(m_process[side]->currentIndex()))
                        expected[side] = record.value(QStringLiteral("creationTime100ns")).toString().toULongLong();
                }
                m_process[side]->setEnabled(false);
            }
            m_busy = true; m_refresh->setEnabled(false); m_processRefresh->setEnabled(false);
            m_status->setText(text("privilege.workbench.tokens.loading", QStringLiteral("正在查询两个进程的令牌...")));
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Info);
            // compareRun：本次对比的进度轮次；分两个阶段（令牌 A、令牌 B）显示。
            const quint64 compareRun = ks::ui::BeginInlineProgressRun(
                m_progress,
                QStringLiteral("token_compare"),
                QStringLiteral("正在读取令牌 A"),
                0);
            ks::ui::AsyncProgress firstStage; // firstStage：第 1 阶段（共 2 阶段）的进度描述。
            firstStage.stageSource = QStringLiteral("正在读取令牌 A");
            firstStage.stageIndex = 0;
            firstStage.stageCount = 2;
            m_progress->setProgress(firstStage);
            // strip：后台只携带弱引用与轮次号，阶段更新回到 UI 线程后再核对。
            const QPointer<ks::ui::InlineProgressStrip> strip(m_progress);
            async(this, [a, b, strip, compareRun]()
            {
                const QJsonObject snapshotA = ks::privilege::captureTokenSnapshot(a); // snapshotA：进程 A 的令牌快照。
                // 令牌 A 读完：投递第 2 阶段；页面已关闭或轮次已变时 UI 线程丢弃该更新。
                QMetaObject::invokeMethod(qApp, [strip, compareRun]()
                {
                    if (strip.isNull() || !ks::ui::IsInlineProgressRunCurrent(strip.data(), compareRun))
                    {
                        return;
                    }
                    ks::ui::AsyncProgress secondStage; // secondStage：第 2 阶段（共 2 阶段）的进度描述。
                    secondStage.stageSource = QStringLiteral("正在读取令牌 B");
                    secondStage.stageIndex = 1;
                    secondStage.stageCount = 2;
                    strip->setProgress(secondStage);
                }, Qt::QueuedConnection);
                const QJsonObject snapshotB = ks::privilege::captureTokenSnapshot(b); // snapshotB：进程 B 的令牌快照。
                return QJsonObject{ { QStringLiteral("a"), snapshotA },
                    { QStringLiteral("b"), snapshotB } };
            }, [this, a, b, ea = expected[0], eb = expected[1], compareRun](const QJsonObject& result)
            {
                // 两个令牌都已返回：先结束本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progress, compareRun);
                const DWORD pids[2]{a, b};
                const quint64 expectedValues[2]{ea, eb};
                QStringList errors;
                for (int side = 0; side < 2; ++side)
                {
                    auto snapshot = result.value(side == 0 ? QStringLiteral("a") : QStringLiteral("b")).toObject();
                    const auto metadata = snapshot.value(QStringLiteral("metadata")).toObject();
                    const quint64 actual = metadata.value(QStringLiteral("creationTime100ns")).toString().toULongLong();
                    if (expectedValues[side] && actual && !sameIdentity(snapshot, pids[side], expectedValues[side]))
                    {
                        snapshot.insert(QStringLiteral("entries"), QJsonArray{});
                        snapshot.insert(QStringLiteral("readable"), false);
                        snapshot.insert(QStringLiteral("errors"), QJsonArray{identityChangedText()});
                    }
                    else if (actual) m_anchor[side] = actual;
                    m_snapshots[side] = snapshot;
                    if (m_identity[side] != nullptr)
                    {
                        m_identity[side]->setText(QStringLiteral("PID %1 | %2\n%3").arg(pids[side]).arg(actual)
                            .arg(metadata.value(QStringLiteral("imagePath")).toString()));
                    }
                    // 比较后显示身份行，说明本次结果锁定的是哪个进程实例。
                    m_identityRow[side]->setVisible(true);
                    const QString detail = errorText(snapshot);
                    if (!detail.isEmpty()) errors.append(QStringLiteral("%1: %2").arg(side == 0 ? QStringLiteral("A") : QStringLiteral("B")).arg(detail));
                    m_process[side]->setEnabled(true);
                }
                m_busy = false; m_refresh->setEnabled(true); m_processRefresh->setEnabled(!m_listBusy);
                m_status->setText(errors.isEmpty() ? text("privilege.workbench.tokens.loaded", QStringLiteral("令牌已刷新；进程身份以 PID 和创建时间锁定。")) : errors.join(QChar('\n')));
                ks::ui::ApplyStatusRole(m_status, errors.isEmpty() ? ks::ui::StatusRole::Success : ks::ui::StatusRole::Warning);
                render();
            });
        }

        void render()
        {
            const auto left = m_snapshots[0], right = m_snapshots[1];
            const bool differences = m_differences->isChecked();
            const QPointer<QWidget> alive(this);
            m_table->setSourceFactory([left, right, differences](const auto& translator) {
                return comparisonSource(left, right, differences, translator);
            });
            if (!alive) return;
            m_table->setQuery(m_search->text().trimmed());
        }
        QComboBox* m_process[2]{};
        QLabel* m_identity[2]{}; // m_identity：A、B 两侧身份行的文字标签（整行说明的字段本身）。
        ks::ui::ParameterFieldRow* m_identityRow[2]{}; // m_identityRow：A、B 两侧身份行句柄，比较前隐藏。
        quint64 m_anchor[2]{};
        QJsonObject m_snapshots[2];
        QPushButton *m_refresh = nullptr, *m_processRefresh = nullptr;
        QCheckBox* m_differences = nullptr;
        QLineEdit* m_search = nullptr;
        ValueTable* m_table = nullptr;
        QLabel* m_status = nullptr;
        ks::ui::InlineProgressStrip* m_progress = nullptr; // m_progress：进程列表读取与令牌对比共用的进度行。
        bool m_loaded = false, m_busy = false, m_listBusy = false;
    };

    QString logonType(DWORD type)
    {
        switch (type)
        {
        case 2: return workerText("privilege.workbench.sessions.type_interactive", QStringLiteral("交互式"));
        case 3: return workerText("privilege.workbench.sessions.type_network", QStringLiteral("网络"));
        case 4: return workerText("privilege.workbench.sessions.type_batch", QStringLiteral("批处理"));
        case 5: return workerText("privilege.workbench.sessions.type_service", QStringLiteral("服务"));
        case 7: return workerText("privilege.workbench.sessions.type_unlock", QStringLiteral("解锁"));
        case 8: return workerText("privilege.workbench.sessions.type_network_cleartext", QStringLiteral("网络明文"));
        case 9: return workerText("privilege.workbench.sessions.type_new_credentials", QStringLiteral("新凭据"));
        case 10: return workerText("privilege.workbench.sessions.type_remote", QStringLiteral("远程交互（RDP）"));
        case 11: return workerText("privilege.workbench.sessions.type_cached", QStringLiteral("缓存交互"));
        case 12: return workerText("privilege.workbench.sessions.type_cached_remote", QStringLiteral("缓存远程交互"));
        case 13: return workerText("privilege.workbench.sessions.type_cached_unlock", QStringLiteral("缓存解锁"));
        default: return QString::number(type);
        }
    }

    QString fileTimeText(const QString& raw)
    {
        bool okay = false;
        const qint64 value = raw.toLongLong(&okay);
        constexpr qint64 unixEpoch100ns = 116444736000000000LL;
        return okay && value >= unixEpoch100ns
            ? QDateTime::fromMSecsSinceEpoch((value - unixEpoch100ns) / 10000).toLocalTime().toString(Qt::ISODate)
            : QString();
    }

    struct SessionData
    {
        QJsonObject snapshot;
        QMap<QString, QJsonObject> sessions;
        QMap<QString, int> counts;
        QString summary;
        int unreadable = 0, unmatched = 0;
        bool warning = false;
    };
    using SessionsValue = std::shared_ptr<const SessionData>;
    struct SessionSummary { QString text; bool warning = false; };
    SessionSummary prepareSessionSummary(const SessionData& data)
    {
        SessionSummary result;
        result.text = workerText("privilege.workbench.sessions.summary", QStringLiteral("登录会话 %1；进程 %2；令牌不可读 %3；LSA 未枚举的登录 LUID %4。"))
            .arg(data.sessions.size()).arg(data.snapshot.value(QStringLiteral("processes")).toArray().size()).arg(data.unreadable).arg(data.unmatched);
        const QString errors = errorText(data.snapshot);
        if (!errors.isEmpty()) result.text += QChar('\n') + errors;
        result.warning = !errors.isEmpty() || data.unreadable != 0 || data.unmatched != 0;
        return result;
    }
    SessionsValue prepareSessions(QJsonObject snapshot)
    {
        auto data = std::make_shared<SessionData>();
        data->snapshot = std::move(snapshot);
        for (const auto& value : data->snapshot.value(QStringLiteral("sessions")).toArray())
        {
            const auto record = value.toObject();
            data->sessions.insert(record.value(QStringLiteral("luid")).toString(), record);
        }
        int& unreadable = data->unreadable; int& unmatched = data->unmatched;
        for (const auto& value : data->snapshot.value(QStringLiteral("processes")).toArray())
        {
            const auto record = value.toObject();
            const auto authentication = record.value(QStringLiteral("authentication_id")).toString();
            if (!record.value(QStringLiteral("error")).toString().isEmpty()) ++unreadable;
            else if (!data->sessions.contains(authentication)) ++unmatched;
            if (!authentication.isEmpty()) ++data->counts[authentication];
        }
        const auto summary = prepareSessionSummary(*data);
        data->summary = summary.text; data->warning = summary.warning;
        return data;
    }
    ks::ui::ImmutableTableSource sessionSource(const SessionsValue& data, const QString& account,
        const ks::i18n::SourceTextSnapshot& translator)
    {
        const TokenTranslationScope scope(translator);
        QVector<ks::ui::ImmutableTableRow> rows;
        for (const auto& value : data->snapshot.value(QStringLiteral("sessions")).toArray())
        {
            const auto record = value.toObject();
            if (!account.isEmpty() && record.value(QStringLiteral("sid")).toString().compare(account, Qt::CaseInsensitive) != 0
                && record.value(QStringLiteral("account")).toString().compare(account, Qt::CaseInsensitive) != 0) continue;
            const QString error = valueSourceText(record.value(QStringLiteral("error")).toString());
            const QString luid = record.value(QStringLiteral("luid")).toString();
            ks::ui::ImmutableTableRow row;
            row.key = luid;
            row.cells = {record.value(QStringLiteral("account")).toString(), luid,
                error.isEmpty() ? logonType(static_cast<DWORD>(record.value(QStringLiteral("type")).toDouble())) : unavailableText(),
                error.isEmpty() ? QString::number(record.value(QStringLiteral("wts_session_id")).toInt()) : unavailableText(),
                fileTimeText(record.value(QStringLiteral("logonTime100ns")).toString()),
                record.value(QStringLiteral("package")).toString(), record.value(QStringLiteral("sid")).toString(),
                QString::number(data->counts.value(luid)),
                error.isEmpty() ? workerText("privilege.workbench.sessions.read", QStringLiteral("已读取")) : error};
            row.searchText = row.cells.join(QChar(' '));
            row.roles.insert(Qt::UserRole, record); row.rolesInAllColumns = true;
            rows.push_back(std::move(row));
        }
        return ks::ui::MakeImmutableTableSource(std::move(rows));
    }
    ks::ui::ImmutableTableSource processSource(const SessionsValue& data, const QString& selected,
        const ks::i18n::SourceTextSnapshot& translator)
    {
        const TokenTranslationScope scope(translator);
        QVector<ks::ui::ImmutableTableRow> rows;
        for (const auto& value : data->snapshot.value(QStringLiteral("processes")).toArray())
        {
            const auto record = value.toObject();
            const auto auth = record.value(QStringLiteral("authentication_id")).toString();
            if (!selected.isEmpty() && auth != selected) continue;
            const auto error = valueSourceText(record.value(QStringLiteral("error")).toString());
            const auto state = !error.isEmpty() ? error : data->sessions.contains(auth)
                ? workerText("privilege.workbench.sessions.linked", QStringLiteral("已按登录 LUID 关联"))
                : workerText("privilege.workbench.sessions.unmatched", QStringLiteral("LSA 未枚举此登录 LUID"));
            ks::ui::ImmutableTableRow row;
            row.key = record.value(QStringLiteral("pid")).toVariant().toString() + QChar('@')
                + record.value(QStringLiteral("creationTime100ns")).toString();
            row.cells = {QString::number(record.value(QStringLiteral("pid")).toInt()),
                record.value(QStringLiteral("name")).toString(), data->sessions.value(auth).value(QStringLiteral("account")).toString(),
                auth.isEmpty() ? unavailableText() : auth,
                fileTimeText(record.value(QStringLiteral("creationTime100ns")).toString()),
                record.value(QStringLiteral("imagePath")).toString(), state};
            row.searchText = row.cells.join(QChar(' '));
            row.roles.insert(Qt::UserRole, record); row.rolesInAllColumns = true;
            rows.push_back(std::move(row));
        }
        return ks::ui::MakeImmutableTableSource(std::move(rows));
    }

    class SessionsPage final : public QWidget
    {
    public:
        SessionsPage(QWidget* parent, std::function<void(DWORD, quint64)> openProcess)
            : QWidget(parent), m_openProcess(std::move(openProcess))
        {
            auto* layout = new QVBoxLayout(this);
            auto* bar = new QHBoxLayout;
            m_refresh = new QPushButton(text("privilege.workbench.sessions.refresh", QStringLiteral("刷新登录会话")), this);
            // 逐页引导目标：刷新登录会话按钮
            m_refresh->setProperty("ks_tour_target", QStringLiteral("ks_privilege_sessions_refresh"));
            m_search = new QLineEdit(this);
            m_search->setPlaceholderText(text("privilege.workbench.sessions.search", QStringLiteral("搜索账号、SID 或登录 LUID")));
            m_search->setObjectName(QStringLiteral("privilege_logon_account_search"));
            ks::ui::StyleSearchField(m_search);
            auto* all = new QPushButton(text("privilege.workbench.sessions.show_all", QStringLiteral("显示所有关联进程")), this);
            auto* sidCopy = new QPushButton(text("privilege.workbench.sessions.copy_sid", QStringLiteral("复制会话 SID")), this);
            bar->addWidget(m_refresh); bar->addWidget(m_search, 1); bar->addWidget(all); bar->addWidget(sidCopy);
            ks::ui::NormalizeToolbarRow(bar);
            layout->addLayout(bar);
            // 进度行：查询登录会话并逐个读取进程令牌超过约 400ms 时显示；查询无法中途停止，不提供取消。
            m_progress = new ks::ui::InlineProgressStrip(this);
            layout->addWidget(m_progress);
            auto* note = new QLabel(text("privilege.workbench.sessions.note", QStringLiteral("进程按令牌 AuthenticationId 关联登录 LUID。终端会话编号仅用于显示；无法读取令牌的进程单独标明。选中登录会话筛选进程，双击进程打开详情。")), this);
            note->setWordWrap(true); layout->addWidget(note);
            auto* split = new QSplitter(Qt::Vertical, this);
            m_sessions = valueTable(split, { TableHeader(QStringLiteral("privilege.workbench.sessions.account"), QStringLiteral("账号")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.luid"), QStringLiteral("登录 LUID")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.type"), QStringLiteral("登录类型")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.terminal_id"), QStringLiteral("终端会话编号")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.time"), QStringLiteral("登录时间")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.package"), QStringLiteral("认证包")),
                QStringLiteral("SID"), TableHeader(QStringLiteral("privilege.workbench.sessions.process_count"), QStringLiteral("关联进程数")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.state"), QStringLiteral("查询状态")) });
            m_sessions->setObjectName(QStringLiteral("privilege_logon_sessions_table"));
            ks::ui::SetTableActionBarMode(m_sessions, ks::ui::TableActionBarMode::Full);
            auto* processPanel = new QWidget(split);
            auto* processLayout = new QVBoxLayout(processPanel);
            processLayout->setContentsMargins(0, 0, 0, 0);
            auto* processBar = new QHBoxLayout;
            m_selectedLabel = new QLabel(this);
            m_processSearch = new QLineEdit(this);
            m_processSearch->setPlaceholderText(text("privilege.workbench.sessions.process_search", QStringLiteral("搜索进程名、PID 或查询错误")));
            ks::ui::StyleSearchField(m_processSearch);
            m_open = new QPushButton(text("privilege.workbench.sessions.open_process", QStringLiteral("打开进程详情")), this);
            m_open->setObjectName(QStringLiteral("privilege_logon_open_process"));
            m_open->setEnabled(static_cast<bool>(m_openProcess));
            processBar->addWidget(m_selectedLabel); processBar->addWidget(m_processSearch, 1); processBar->addWidget(m_open);
            ks::ui::NormalizeToolbarRow(processBar);
            processLayout->addLayout(processBar);
            m_processes = valueTable(processPanel, { QStringLiteral("PID"), TableHeader(QStringLiteral("privilege.workbench.sessions.process"), QStringLiteral("进程")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.account"), QStringLiteral("账号")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.auth_id"), QStringLiteral("令牌 AuthenticationId")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.creation"), QStringLiteral("进程创建时间")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.path"), QStringLiteral("映像路径")),
                TableHeader(QStringLiteral("privilege.workbench.sessions.state"), QStringLiteral("查询状态")) });
            m_processes->setObjectName(QStringLiteral("privilege_logon_processes_table"));
            // 会话关联进程是嵌入式结果，与上方会话主表区分。
            ks::ui::SetTableActionBarMode(m_processes, ks::ui::TableActionBarMode::Compact);
            processLayout->addWidget(m_processes, 1);
            split->addWidget(m_sessions); split->addWidget(processPanel);
            split->setStretchFactor(0, 1); split->setStretchFactor(1, 1);
            layout->addWidget(split, 1);
            m_status = new QLabel(text("privilege.workbench.sessions.idle", QStringLiteral("尚未加载登录会话。")), this);
            m_status->setWordWrap(true); m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
            layout->addWidget(m_status);
            connect(m_refresh, &QPushButton::clicked, this, [this]() { refresh(); });
            connect(m_search, &QLineEdit::textChanged, this, [this]() { renderSessions(); });
            connect(m_processSearch, &QLineEdit::textChanged, this, [this]() { m_processes->setQuery(m_processSearch->text().trimmed()); });
            connect(all, &QPushButton::clicked, this, [this]() {
                const QPointer<QWidget> alive(this);
                m_selected.clear(); m_sessions->selectKey({});
                if (alive) renderProcesses();
            });
            connect(sidCopy, &QPushButton::clicked, this, [this]()
            {
                const QString sid = m_sessions->currentCell(0, Qt::UserRole).toJsonObject().value(QStringLiteral("sid")).toString();
                if (!sid.isEmpty()) QApplication::clipboard()->setText(sid);
            });
            m_sessions->currentRowChanged = [this]()
            {
                if (m_sessions->currentRow() < 0) return;
                const QString selected = m_sessions->currentCell(0, Qt::UserRole).toJsonObject().value(QStringLiteral("luid")).toString();
                if (m_selected == selected) return;
                m_selected = selected;
                renderProcesses();
            };
            m_sessions->sourceReady = [this]()
            {
                const QString requested = m_pendingAccount;
                if (requested.isEmpty()) return;
                if (m_sessions->rowCount() > 0) m_sessions->selectRow(0);
                else if (m_hasSnapshot)
                {
                    const QPointer<QWidget> alive(this);
                    m_selected = QStringLiteral("account_filter_no_match"); renderProcesses();
                    if (!alive) return;
                    m_status->setText(text("privilege.workbench.sessions.no_account_match", QStringLiteral("没有可读取且与此账号 SID 完全匹配的登录会话：%1")).arg(requested));
                    if (!alive) return;
                    ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Warning);
                }
            };
            connect(m_open, &QPushButton::clicked, this, [this]() { openSelected(); });
            m_processes->rowDoubleClicked = [this](int) { openSelected(); };
        }

        void focusAccount(const QString& accountOrSid)
        {
            const QPointer<QWidget> alive(this);
            m_pendingAccount = accountOrSid.trimmed();
            m_selected = m_pendingAccount.isEmpty() ? QString() : QStringLiteral("account_filter_no_match");
            m_search->setText(m_pendingAccount);
            if (!alive) return;
            renderSessions(true); if (!alive) return;
            renderProcesses(); if (!alive) return;
            m_search->setFocus();
        }

    protected:
        void changeEvent(QEvent* event) override
        {
            const QPointer<QWidget> alive(this);
            QWidget::changeEvent(event);
            if (alive && event->type() == QEvent::LanguageChange) refreshSummary();
        }
        void showEvent(QShowEvent* event) override
        {
            QWidget::showEvent(event);
            if (!m_loaded) { m_loaded = true; QTimer::singleShot(0, this, [this]() { refresh(); }); }
        }

    private:
        void refresh()
        {
            if (m_busy) return;
            const QPointer<QWidget> requestOwner(this);
            m_busy = true; m_refresh->setEnabled(false);
            if (!requestOwner) return;
            m_status->setText(text("privilege.workbench.sessions.loading", QStringLiteral("正在查询 LSA 登录会话和进程令牌...")));
            if (!requestOwner) return;
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Info);
            if (!requestOwner) return;
            // sessionsRun：本次会话查询的进度轮次（首次进入与手动刷新都会显示）。
            const quint64 sessionsRun = ks::ui::BeginInlineProgressRun(
                m_progress,
                QStringLiteral("sessions_refresh"),
                QStringLiteral("正在读取登录会话与进程令牌"),
                0);
            async(this, []() { return prepareSessions(sessionsSnapshot()); }, [this, sessionsRun](const SessionsValue& result)
            {
                // 查询已返回：先结束本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progress, sessionsRun);
                const QPointer<QWidget> alive(this);
                retireTokenValue(std::move(m_data)); m_data = result;
                ++m_dataRevision;
                m_hasSnapshot = true;
                if (!m_selected.isEmpty() && !m_data->sessions.contains(m_selected))
                    m_selected = m_pendingAccount.isEmpty() ? QString() : QStringLiteral("account_filter_no_match");
                renderSessions(true); if (!alive) return;
                renderProcesses(); if (!alive) return;
                m_busy = false; m_refresh->setEnabled(true);
                if (!alive) return;
                m_status->setText(m_data->summary);
                if (!alive) return;
                ks::ui::ApplyStatusRole(m_status, m_data->warning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Success);
                if (alive) refreshSummary();
            });
        }

        void refreshSummary()
        {
            if (!m_hasSnapshot) return;
            const auto previous = m_data;
            const quint64 dataRevision = m_dataRevision;
            const quint64 revision = ++m_summaryRevision;
            async(this, [previous] { return prepareSessionSummary(*previous); },
                [this, dataRevision, revision](const SessionSummary& translated) {
                    if (revision != m_summaryRevision || dataRevision != m_dataRevision || m_busy
                        || m_selected == QStringLiteral("account_filter_no_match")) return;
                    const QPointer<QWidget> alive(this);
                    m_status->setText(translated.text);
                    if (!alive) return;
                    ks::ui::ApplyStatusRole(m_status, translated.warning ? ks::ui::StatusRole::Warning : ks::ui::StatusRole::Success);
                });
        }

        void renderSessions(bool rebuild = false)
        {
            const QPointer<QWidget> alive(this);
            if (!m_pendingAccount.isEmpty() && m_search->text().trimmed() != m_pendingAccount)
            {
                m_pendingAccount.clear(); rebuild = true;
                if (m_selected == QStringLiteral("account_filter_no_match")) { m_selected.clear(); renderProcesses(); if (!alive) return; }
            }
            if (rebuild)
            {
                const auto data = m_data; const auto account = m_pendingAccount;
                m_sessions->setSourceFactory([data, account](const auto& translator) { return sessionSource(data, account, translator); });
                if (!alive) return;
            }
            m_sessions->setQuery(m_search->text().trimmed());
        }

        void renderProcesses()
        {
            const QPointer<QWidget> alive(this);
            const auto data = m_data; const auto selected = m_selected;
            m_processes->setSourceFactory([data, selected](const auto& translator) { return processSource(data, selected, translator); });
            if (!alive) return;
            m_processes->setQuery(m_processSearch->text().trimmed());
            if (!alive) return;
            m_selectedLabel->setText(m_selected == QStringLiteral("account_filter_no_match")
                ? text("privilege.workbench.sessions.account_filter", QStringLiteral("账号筛选：%1")).arg(m_pendingAccount)
                : m_selected.isEmpty() ? text("privilege.workbench.sessions.all", QStringLiteral("所有进程（含不可读项）"))
                : text("privilege.workbench.sessions.selected", QStringLiteral("登录 LUID：%1")).arg(m_selected));
        }

        void openSelected()
        {
            if (m_processes->currentRow() >= 0)
                openProcessDetail(this, m_processes->currentCell(0, Qt::UserRole).toJsonObject(), m_status, m_openProcess);
        }

        QPushButton *m_refresh = nullptr, *m_open = nullptr;
        QLineEdit *m_search = nullptr, *m_processSearch = nullptr;
        ValueTable *m_sessions = nullptr, *m_processes = nullptr;
        QLabel *m_status = nullptr, *m_selectedLabel = nullptr;
        ks::ui::InlineProgressStrip* m_progress = nullptr; // m_progress：刷新登录会话期间的进度行，位于工具行下方。
        SessionsValue m_data = std::make_shared<const SessionData>();
        quint64 m_summaryRevision = 0, m_dataRevision = 0;
        QString m_selected, m_pendingAccount;
        std::function<void(DWORD, quint64)> m_openProcess;
        bool m_loaded = false, m_busy = false, m_hasSnapshot = false;
    };

    QJsonObject launchAndCapture(const QString& image, const QString& arguments, ks::process::RunAsIdentity identity)
    {
        const auto launched = ks::process::RunExecutableAs(image.toStdWString(), identity, arguments.toStdWString());
        QJsonObject result{ { QStringLiteral("success"), launched.success },
            { QStringLiteral("error"), static_cast<double>(launched.error) },
            { QStringLiteral("pid"), static_cast<double>(launched.processId) },
            { QStringLiteral("detail"), QString::fromStdWString(launched.detail) },
            { QStringLiteral("creationTime100ns"), QString::number(launched.creationTime100ns) } };
        if (!launched.success) return result;
        if (!launched.processId || !launched.creationTime100ns)
        {
            result.insert(QStringLiteral("capture_error"), QStringLiteral("Child process identity was not returned"));
            return result;
        }
        QJsonObject snapshot = ks::privilege::captureTokenSnapshot(launched.processId);
        const quint64 capturedCreation = snapshot.value(QStringLiteral("metadata")).toObject()
            .value(QStringLiteral("creationTime100ns")).toString().toULongLong();
        if (!capturedCreation || !snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("aliveAfterCapture")).isBool())
        {
            auto errors = snapshot.value(QStringLiteral("errors")).toArray();
            errors.append(QStringLiteral("Child process identity could not be verified"));
            snapshot.insert(QStringLiteral("errors"), errors);
        }
        else if (!sameIdentity(snapshot, launched.processId, launched.creationTime100ns)
            || !snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("aliveAfterCapture")).toBool())
        {
            snapshot.insert(QStringLiteral("entries"), QJsonArray{});
            snapshot.insert(QStringLiteral("readable"), false);
            snapshot.insert(QStringLiteral("errors"), QJsonArray{QStringLiteral("Child exited or PID was reused before token capture")});
        }
        result.insert(QStringLiteral("snapshot"), snapshot);
        return result;
    }

    // createLaunchSection：创建身份启动页的一个参数分区（标题 + 一行用途说明 + 字段表单）。
    // 调用方式：每个分区调用一次，随后向 formOut 返回的表单 addField，再把分区加入参数栏。
    // 输入：owner 父控件；title 分区标题中文源文；description 分区说明中文源文；formOut 接收字段表单。
    // 输出：分区 QGroupBox，布局为 QVBoxLayout，表单已加入；尚未加入任何外部布局。
    QGroupBox* createLaunchSection(QWidget* owner, const QString& title, const QString& description,
        ks::ui::ParameterForm** formOut)
    {
        // 1) 分区外框与纵向布局：留白由共享分区样式拥有，表单自身四边为 0。
        auto* group = new QGroupBox(title, owner);
        auto* groupLayout = new QVBoxLayout(group);
        ks::ui::StyleParameterSection(group);

        // 2) 分区说明插在标题下方，写明这个分区决定什么。
        ks::ui::SetParameterSectionDescription(group, description);

        // 3) 字段表单：宽栏标签在左，窄栏自动改为标签在上。
        auto* form = new ks::ui::ParameterForm(group);
        groupLayout->addWidget(form);
        if (formOut != nullptr)
        {
            *formOut = form;
        }
        return group;
    }

    // launchIdentityHelp：返回“请求身份”下拉当前选项的一行释义（中文源文）。
    // 调用方式：选项变化时传入 m_mode->itemData(index)；没有选中项时 itemData 返回空 QVariant。
    // 输入：identityData 选项携带的 RunAsIdentity 数值，为空表示当前没有可用身份。
    // 输出：释义源文，由字段行按当前语言显示；内容与 RunExecutableAs 各身份的实际做法一致。
    QString launchIdentityHelp(const QVariant& identityData)
    {
        if (!identityData.isValid())
        {
            return QStringLiteral("没有可用的身份，可点下方按钮重新检查");
        }
        switch (static_cast<ks::process::RunAsIdentity>(identityData.toInt()))
        {
        case ks::process::RunAsIdentity::StandardUser:
            // 令牌来源随 KSword 自身身份变化（自身令牌、关联令牌或桌面外壳令牌），只承诺“未提升”。
            return QStringLiteral("以未提升的普通权限启动，不弹出 UAC");
        case ks::process::RunAsIdentity::Administrator:
            // 标准用户经 UAC 输入其他管理员凭据时，进程属于该管理员，释义不写“当前登录用户”。
            return QStringLiteral("以管理员身份启动，KSword 未提升时会弹出 UAC");
        case ks::process::RunAsIdentity::System:
            return QStringLiteral("使用本会话 SYSTEM 进程的令牌，需要 KSword 已提升");
        case ks::process::RunAsIdentity::TrustedInstaller:
            return QStringLiteral("使用 TrustedInstaller 服务令牌，可能先启动该服务；需要 KSword 已提升");
        }
        return QString();
    }

    // kLaunchIdentityCount 用途：“请求身份”下拉的选项个数，
    // 顺序固定为 普通用户、管理员、SYSTEM、TrustedInstaller，与可用性检查结果数组一一对应。
    constexpr int kLaunchIdentityCount = 4;

    // launchIdentityShortName：返回身份在状态行里使用的短名（已按当前语言翻译）。
    // 调用方式：生成可用性状态行时按下拉顺序传入 0~3。
    // 输入：identityIndex 下拉选项序号。
    // 输出：身份短名；序号越界时返回空串。
    QString launchIdentityShortName(const int identityIndex)
    {
        switch (identityIndex)
        {
        case 0:
            return ks::i18n::sourceText(QStringLiteral("普通用户"));
        case 1:
            return ks::i18n::sourceText(QStringLiteral("管理员"));
        case 2:
            return QStringLiteral("SYSTEM");
        case 3:
            return QStringLiteral("TrustedInstaller");
        default:
            return QString();
        }
    }

    // launchIdentityUnavailableReason：返回某个身份不可用的原因和恢复办法（中文源文，显示前再翻译）。
    // 调用方式：可用性检查返回后，对每个不可用的身份调用一次；同一原因的身份在状态行里合并成一句。
    // 输入：identityIndex 下拉选项序号；systemAvailable 本轮 SYSTEM 是否可用，用来区分 TrustedInstaller 的两种原因。
    // 输出：原因源文；内容与 QueryRunAsAvailability 的判断条件一致。
    QString launchIdentityUnavailableReason(const int identityIndex, const bool systemAvailable)
    {
        switch (identityIndex)
        {
        case 0:
            // 自身令牌、关联令牌和桌面外壳令牌都不是未提升令牌。
            return QStringLiteral("找不到未提升的用户令牌，常见于 UAC 已关闭或资源管理器没有运行");
        case 1:
            // 只有 KSword 以 SYSTEM 运行且桌面没有资源管理器时，管理员身份才不可用。
            return QStringLiteral("KSword 以 SYSTEM 身份运行，且当前桌面没有资源管理器");
        case 2:
            // SYSTEM 令牌要求 KSword 已提升。
            return QStringLiteral("需要以管理员身份运行 KSword");
        case 3:
            // TrustedInstaller 先要求 SYSTEM 可用，再要求能打开 TrustedInstaller 服务。
            return systemAvailable
                ? QStringLiteral("无法访问 TrustedInstaller 服务")
                : QStringLiteral("需要以管理员身份运行 KSword");
        default:
            return QString();
        }
    }

    // launchAvailabilitySummary：把一次身份可用性检查写成用户看得懂的状态行。
    // 调用方式：可用性检查返回后调用一次，结果直接写进状态标签。
    // 输入：states 按下拉顺序排列的可用标记（普通用户、管理员、SYSTEM、TrustedInstaller）。
    // 输出：第一行写可用的身份，之后每行写一组不可用身份及原因（已按当前语言翻译）。
    QString launchAvailabilitySummary(const std::array<bool, kLaunchIdentityCount>& states)
    {
        // listSeparator：身份名之间的分隔符，随语言切换（中文为顿号）。
        const QString listSeparator = ks::i18n::sourceText(QStringLiteral("、"));
        // availableNames：本轮可用的身份短名。
        QStringList availableNames;
        // reasonOrder / reasonNames：不可用原因按首次出现的顺序排列，同一原因下的身份名合并。
        QStringList reasonOrder;
        QMap<QString, QStringList> reasonNames;

        // 逐个身份归类：可用的进可用列表，不可用的按原因分组。
        for (int identityIndex = 0; identityIndex < kLaunchIdentityCount; ++identityIndex)
        {
            const QString shortName = launchIdentityShortName(identityIndex);
            if (states[static_cast<std::size_t>(identityIndex)])
            {
                availableNames.append(shortName);
                continue;
            }
            const QString reasonSource = launchIdentityUnavailableReason(identityIndex, states[2]);
            if (!reasonOrder.contains(reasonSource))
            {
                reasonOrder.append(reasonSource);
            }
            reasonNames[reasonSource].append(shortName);
        }

        // 第一行：可用身份的结论。
        QStringList lines;
        if (availableNames.isEmpty())
        {
            lines.append(ks::i18n::sourceText(QStringLiteral("没有可用的身份。")));
        }
        else if (availableNames.size() == kLaunchIdentityCount)
        {
            lines.append(ks::i18n::sourceText(QStringLiteral("四种身份都可用。")));
        }
        else
        {
            lines.append(ks::i18n::sourceText(QStringLiteral("可用：%1。")).arg(availableNames.join(listSeparator)));
        }

        // 之后每行：一组不可用身份，以及它们为什么不能用、怎么才能用。
        for (const QString& reasonSource : reasonOrder)
        {
            lines.append(ks::i18n::sourceText(QStringLiteral("%1 不可用：%2。"))
                .arg(reasonNames.value(reasonSource).join(listSeparator), ks::i18n::sourceText(reasonSource)));
        }
        return lines.join(QChar('\n'));
    }

    class IdentityLaunchPage final : public QWidget
    {
    public:
        explicit IdentityLaunchPage(QWidget* parent) : QWidget(parent)
        {
            auto* layout = new QVBoxLayout(this);
            // 启动参数独立滚动，启动动作固定，实际令牌证据在右侧持续可见。
            auto* workspace = new ks::ui::ParameterWorkspace(this, 460);
            layout->addWidget(workspace);

            // 分区一“启动目标”：程序路径、命令行参数和只读的工作目录。
            // targetForm 用途：承载启动目标的字段行，由 createLaunchSection 创建并归分区所有。
            ks::ui::ParameterForm* targetForm = nullptr;
            QGroupBox* targetGroup = createLaunchSection(
                this,
                QStringLiteral("启动目标"),
                QStringLiteral("程序会立即运行，请只启动可信的程序"),
                &targetForm);
            m_image = new QLineEdit(this);
            // 逐页引导目标：要启动的程序路径输入框
            m_image->setProperty("ks_tour_target", QStringLiteral("ks_privilege_launch_image"));
            // 身份启动字段属于普通参数输入，复用共享尺寸和热主题，不接管启动逻辑。
            ks::ui::StyleStandaloneInput(m_image);
            m_image->setPlaceholderText(text("privilege.workbench.launch.image_hint", QStringLiteral("可执行文件的完整路径（.exe）")));
            auto* browse = new QPushButton(text("privilege.workbench.launch.browse", QStringLiteral("浏览")), this);
            // imageField 用途：路径框占满剩余宽度、浏览按钮保持自然宽度的同排组合字段。
            QWidget* imageField = ks::ui::ParameterForm::combineFields({m_image, browse}, 0, targetForm);
            targetForm->addField(
                text("privilege.workbench.launch.image", QStringLiteral("程序")),
                imageField,
                QStringLiteral("要启动的 .exe 完整路径，只支持 32/64 位 Windows 程序"));
            m_arguments = new QLineEdit(this);
            ks::ui::StyleStandaloneInput(m_arguments);
            targetForm->addField(
                text("privilege.workbench.launch.arguments", QStringLiteral("参数")),
                m_arguments,
                QStringLiteral("原样接在程序路径之后，含空格的参数请自行加引号；可留空"));
            m_directory = new QLineEdit(this);
            m_directory->setReadOnly(true);
            ks::ui::StyleStandaloneInput(m_directory);
            targetForm->addField(
                text("privilege.workbench.launch.directory", QStringLiteral("工作目录（程序所在目录）")),
                m_directory,
                QStringLiteral("只读，随程序路径自动填写，启动时固定使用此目录"));
            workspace->parameters()->addWidget(targetGroup);

            // 分区二“运行身份”：请求身份与可用性检查。
            // identityForm 用途：承载运行身份的字段行，由 createLaunchSection 创建并归分区所有。
            ks::ui::ParameterForm* identityForm = nullptr;
            QGroupBox* identityGroup = createLaunchSection(
                this,
                QStringLiteral("运行身份"),
                QStringLiteral("以所选身份的环境在当前桌面启动，实际身份以启动后的令牌为准"),
                &identityForm);
            m_mode = new QComboBox(this);
            // 逐页引导目标：请求身份下拉框
            m_mode->setProperty("ks_tour_target", QStringLiteral("ks_privilege_launch_identity"));
            ks::ui::StylePrimaryCombo(m_mode);
            m_mode->addItem(text("privilege.workbench.launch.standard", QStringLiteral("普通用户（未提升）")), static_cast<int>(ks::process::RunAsIdentity::StandardUser));
            m_mode->addItem(text("privilege.workbench.launch.admin", QStringLiteral("管理员（Windows UAC）")), static_cast<int>(ks::process::RunAsIdentity::Administrator));
            m_mode->addItem(QStringLiteral("SYSTEM"), static_cast<int>(ks::process::RunAsIdentity::System));
            m_mode->addItem(QStringLiteral("TrustedInstaller"), static_cast<int>(ks::process::RunAsIdentity::TrustedInstaller));
            // modeRow 用途：请求身份字段行；释义随当前选项切换，说明该身份的取得方式与前提。
            ks::ui::ParameterFieldRow* modeRow = identityForm->addField(
                text("privilege.workbench.launch.identity", QStringLiteral("请求身份")),
                m_mode,
                launchIdentityHelp(m_mode->itemData(m_mode->currentIndex())));
            // 选项变化（含可用性检查后自动改选）时刷新释义；以字段行为接收者，行销毁后连接自动断开。
            QComboBox* const modeCombo = m_mode;
            connect(m_mode, &QComboBox::currentIndexChanged, modeRow, [modeCombo, modeRow](int index)
            {
                modeRow->setHelpText(launchIdentityHelp(modeCombo->itemData(index)));
            });
            m_availability = new QPushButton(text("privilege.workbench.launch.availability", QStringLiteral("重新检查身份可用性")), this);
            identityForm->addWideField(
                m_availability,
                QStringLiteral("只读查询，不弹出 UAC 也不启动服务；不可用的身份会变灰"));
            workspace->parameters()->addWidget(identityGroup);
            // 两个分区的标签列取同一宽度，宽栏时字段左缘对齐。
            ks::ui::ParameterForm::alignLabelColumns({targetForm, identityForm});

            auto* launchActions = new QVBoxLayout;
            m_launch = new QPushButton(text("privilege.workbench.launch.start", QStringLiteral("以所选身份启动")), this);
            m_launch->setObjectName(QStringLiteral("privilege_identity_launch"));
            m_launch->setEnabled(false);
            m_baseline = new QPushButton(text("privilege.workbench.launch.baseline", QStringLiteral("再启动普通用户实例并对比")), this);
            m_baseline->setEnabled(false);
            m_refresh = new QPushButton(text("privilege.workbench.launch.refresh", QStringLiteral("刷新已启动进程令牌")), this);
            m_refresh->setEnabled(false);
            // 两个会启动进程的动作固定在参数栏；可用性检查和令牌刷新按各自作用放置。
            launchActions->addWidget(m_launch);
            launchActions->addWidget(m_baseline);
            workspace->actions()->addLayout(launchActions, 1);
            workspace->results()->addWidget(m_refresh, 0, Qt::AlignLeft);
            // 进度行：检查身份、启动程序并读取令牌或刷新令牌超过约 400ms 时显示；
            // 进程创建开始后无法撤回，不提供取消；默认隐藏不占位。
            m_progress = new ks::ui::InlineProgressStrip(this);
            workspace->results()->addWidget(m_progress);
            for (QPushButton* action : {m_launch, m_availability, m_baseline, m_refresh})
            {
                ks::ui::NormalizeToolbarControl(action);
            }
            auto* searchBar = new QHBoxLayout;
            m_differences = new QCheckBox(text("privilege.workbench.tokens.differences", QStringLiteral("只显示差异")), this);
            m_search = new QLineEdit(this);
            m_search->setPlaceholderText(text("privilege.workbench.tokens.search", QStringLiteral("搜索字段、SID 或权限")));
            auto* copy = new QPushButton(text("privilege.workbench.tokens.copy_sid", QStringLiteral("复制选中 SID")), this);
            searchBar->addWidget(m_differences); searchBar->addWidget(m_search, 1); searchBar->addWidget(copy);
            workspace->results()->addLayout(searchBar);
            m_identity = new QLabel(this); m_identity->setWordWrap(true);
            m_identity->setTextInteractionFlags(Qt::TextSelectableByMouse);
            workspace->results()->addWidget(m_identity);
            m_table = valueTable(this, { TableHeader(QStringLiteral("privilege.workbench.tokens.field"), QStringLiteral("字段")),
                TableHeader(QStringLiteral("privilege.workbench.launch.actual"), QStringLiteral("所选身份实例的实际令牌")),
                TableHeader(QStringLiteral("privilege.workbench.launch.ordinary_actual"), QStringLiteral("普通用户实例的实际令牌")),
                TableHeader(QStringLiteral("privilege.workbench.tokens.result"), QStringLiteral("结果")) });
            m_table->setObjectName(QStringLiteral("privilege_launch_token_table"));
            // 启动后的令牌对比已由页面处理，通用操作栏只需紧凑导出。
            ks::ui::StyleSearchField(m_search);
            ks::ui::NormalizeToolbarRow(searchBar);
            ks::ui::SetTableActionBarMode(m_table, ks::ui::TableActionBarMode::Compact);
            workspace->results()->addWidget(m_table, 1);
            m_status = new QLabel(text("privilege.workbench.launch.idle", QStringLiteral("尚未启动程序；身份可用性检查不会请求 UAC 或启动服务。")), this);
            m_status->setWordWrap(true);
            m_status->setTextInteractionFlags(Qt::TextSelectableByMouse);
            workspace->results()->addWidget(m_status);
            workspace->finish();
            connect(browse, &QPushButton::clicked, this, [this]()
            {
                const QPointer<QWidget> pageGuard(this);
                const QString path = QFileDialog::getOpenFileName(this, text("privilege.workbench.launch.choose", QStringLiteral("选择可执行程序")),
                    m_image->text(), text("privilege.workbench.launch.filter", QStringLiteral("可执行程序 (*.exe)")));
                if (pageGuard && !path.isEmpty()) m_image->setText(path);
            });
            connect(m_image, &QLineEdit::textChanged, this, [this](const QString& image)
            {
                m_directory->setText(image.trimmed().isEmpty() ? QString() : QFileInfo(image.trimmed()).absolutePath());
            });
            connect(m_launch, &QPushButton::clicked, this, [this]() { launch(false); });
            connect(m_baseline, &QPushButton::clicked, this, [this]() { launch(true); });
            connect(m_availability, &QPushButton::clicked, this, [this]() { checkAvailability(); });
            connect(m_refresh, &QPushButton::clicked, this, [this]() { refreshTokens(); });
            connect(m_search, &QLineEdit::textChanged, this, [this]() { m_table->setQuery(m_search->text().trimmed()); });
            connect(m_differences, &QCheckBox::toggled, this, [this]() { render(); });
            connect(copy, &QPushButton::clicked, this, [this]() { copySid(m_table, 0); });
        }

    protected:
        void changeEvent(QEvent* event) override
        {
            const QPointer<QWidget> alive(this);
            QWidget::changeEvent(event);
            if (alive && event->type() == QEvent::LanguageChange) updateIdentitySummary();
        }
        void showEvent(QShowEvent* event) override
        {
            QWidget::showEvent(event);
            if (!m_loaded) { m_loaded = true; QTimer::singleShot(0, this, [this]() { checkAvailability(); }); }
        }

    private:
        void busy(bool value)
        {
            m_busy = value;
            m_launch->setEnabled(!value && m_available);
            m_availability->setEnabled(!value);
            m_baseline->setEnabled(!value && m_standardAvailable && m_results[0].value(QStringLiteral("success")).toBool());
            m_refresh->setEnabled(!value && m_results[0].value(QStringLiteral("success")).toBool()
                && m_results[0].value(QStringLiteral("creationTime100ns")).toString().toULongLong() != 0);
            m_mode->setEnabled(!value); m_image->setEnabled(!value); m_arguments->setEnabled(!value);
        }

        void checkAvailability()
        {
            if (m_busy) return;
            busy(true);
            // availabilityRun：身份可用性检查的进度轮次（首次进入与手动检查都会显示）。
            const quint64 availabilityRun = ks::ui::BeginInlineProgressRun(
                m_progress,
                QStringLiteral("launch_availability"),
                QStringLiteral("正在检查身份可用性"),
                0);
            async(this, []()
            {
                const auto available = ks::process::QueryRunAsAvailability();
                return QJsonObject{ { QStringLiteral("standard"), available.standardUser },
                    { QStringLiteral("admin"), available.administrator }, { QStringLiteral("system"), available.system },
                    { QStringLiteral("ti"), available.trustedInstaller } };
            }, [this, availabilityRun](const QJsonObject& available)
            {
                // 检查已返回：先结束本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progress, availabilityRun);
                // states：按下拉顺序排列的可用标记（普通用户、管理员、SYSTEM、TrustedInstaller）。
                const std::array<bool, kLaunchIdentityCount> states{
                    available.value(QStringLiteral("standard")).toBool(),
                    available.value(QStringLiteral("admin")).toBool(),
                    available.value(QStringLiteral("system")).toBool(),
                    available.value(QStringLiteral("ti")).toBool()};
                auto* model = qobject_cast<QStandardItemModel*>(m_mode->model());
                int first = -1;
                for (int index = 0; index < kLaunchIdentityCount; ++index)
                {
                    // identityAvailable：当前选项本轮是否可用。
                    const bool identityAvailable = states[static_cast<std::size_t>(index)];
                    if (model && model->item(index)) model->item(index)->setEnabled(identityAvailable);
                    // 下拉项悬停说明：可用时写该身份的取得方式，灰显时写为什么不能用、怎么才能用。
                    const QString itemToolTip = identityAvailable
                        ? ks::i18n::sourceText(launchIdentityHelp(m_mode->itemData(index)))
                        : ks::i18n::sourceText(QStringLiteral("不可用：%1")).arg(
                            ks::i18n::sourceText(launchIdentityUnavailableReason(index, states[2])));
                    m_mode->setItemData(index, itemToolTip, Qt::ToolTipRole);
                    if (identityAvailable && first < 0) first = index;
                }
                if (m_mode->currentIndex() < 0 || !states[static_cast<std::size_t>(m_mode->currentIndex())]) m_mode->setCurrentIndex(first);
                m_available = first >= 0; m_standardAvailable = states[0];
                busy(false);
                // 状态行：先写可用的身份，再逐组写不可用身份的原因和恢复办法；没有可用身份时用警告色。
                m_status->setText(launchAvailabilitySummary(states));
                ks::ui::ApplyStatusRole(m_status, m_available ? ks::ui::StatusRole::Info : ks::ui::StatusRole::Warning);
            });
        }

        void launch(bool baseline)
        {
            if (m_busy) return;
            const QString image = baseline ? m_lastImage : QFileInfo(m_image->text().trimmed()).absoluteFilePath();
            const QString arguments = baseline ? m_lastArguments : m_arguments->text();
            const auto identity = baseline ? ks::process::RunAsIdentity::StandardUser
                : static_cast<ks::process::RunAsIdentity>(m_mode->currentData().toInt());
            if ((!baseline && m_image->text().trimmed().isEmpty()) || !QFileInfo(image).isFile()
                || QFileInfo(image).suffix().compare(QStringLiteral("exe"), Qt::CaseInsensitive) != 0)
            { m_status->setText(text("privilege.workbench.launch.invalid_image", QStringLiteral("请选择存在的 .exe 可执行程序。"))); return; }
            const bool elevated = identity != ks::process::RunAsIdentity::StandardUser;
            if (baseline || elevated)
            {
                const QString prompt = baseline
                    ? text("privilege.workbench.launch.confirm_baseline", QStringLiteral("将以普通用户再次启动下面的程序，并保留两个实例用于令牌对比。程序及参数：\n%1\n%2")).arg(image, arguments)
                    : text("privilege.workbench.launch.confirm_elevated", QStringLiteral("将以 %1 启动下面的程序。程序会立即运行；TrustedInstaller 模式可能启动服务。\n%2\n%3"))
                        .arg(m_mode->currentText(), image, arguments);
                const QPointer<QWidget> pageGuard(this);
                if (QMessageBox::question(this, text("privilege.workbench.launch.confirm_title", QStringLiteral("确认身份启动")), prompt,
                    QMessageBox::Yes | QMessageBox::No, QMessageBox::No) != QMessageBox::Yes) return;
                if (!pageGuard) return;
            }
            if (!baseline) { m_lastImage = image; m_lastArguments = arguments; m_results[1] = {}; }
            busy(true);
            m_status->setText(text("privilege.workbench.launch.starting", QStringLiteral("正在启动程序并读取实际子进程令牌...")));
            ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Info);
            // launchRun：启动程序并读取子进程令牌的进度轮次；进程创建后不可撤回，不提供取消。
            const quint64 launchRun = ks::ui::BeginInlineProgressRun(
                m_progress,
                QStringLiteral("launch_start"),
                QStringLiteral("正在启动程序并读取令牌"),
                0);
            async(this, [image, arguments, identity]() { return launchAndCapture(image, arguments, identity); },
                [this, baseline, launchRun](const QJsonObject& result)
                {
                    // 启动与令牌读取已返回：先结束本轮进度行。
                    ks::ui::FinishInlineProgressRun(m_progress, launchRun);
                    m_results[baseline ? 1 : 0] = result;
                    busy(false);
                    if (!result.value(QStringLiteral("success")).toBool())
                    {
                        m_status->setText(text("privilege.workbench.launch.failed", QStringLiteral("启动失败：%1；%2"))
                            .arg(result.value(QStringLiteral("detail")).toString(), winError(static_cast<DWORD>(result.value(QStringLiteral("error")).toDouble()))));
                        ks::ui::ApplyStatusRole(m_status, ks::ui::StatusRole::Error);
                    }
                    else
                    {
                        const auto snapshot = result.value(QStringLiteral("snapshot")).toObject();
                        QString detail = errorText(snapshot);
                        if (!result.value(QStringLiteral("capture_error")).toString().isEmpty())
                            detail += ks::i18n::sourceText(result.value(QStringLiteral("capture_error")).toString());
                        m_status->setText(text("privilege.workbench.launch.started", QStringLiteral("已启动 PID %1。%2"))
                            .arg(result.value(QStringLiteral("pid")).toInt()).arg(detail.isEmpty()
                                ? text("privilege.workbench.launch.captured", QStringLiteral("下表显示实际读取的令牌。"))
                                : text("privilege.workbench.launch.capture_failed", QStringLiteral("实际身份未完整验证：%1")).arg(detail)));
                        ks::ui::ApplyStatusRole(m_status, detail.isEmpty() ? ks::ui::StatusRole::Success : ks::ui::StatusRole::Warning);
                    }
                    render();
                });
        }

        void refreshTokens()
        {
            if (m_busy || !m_results[0].value(QStringLiteral("success")).toBool()) return;
            const QJsonObject a = m_results[0], b = m_results[1];
            busy(true);
            // refreshRun：按启动时身份重新读取令牌的进度轮次。
            const quint64 refreshRun = ks::ui::BeginInlineProgressRun(
                m_progress,
                QStringLiteral("launch_refresh"),
                QStringLiteral("正在刷新已启动进程令牌"),
                0);
            async(this, [a, b]()
            {
                QJsonArray updated;
                for (const auto& previous : {a, b})
                {
                    if (!previous.value(QStringLiteral("success")).toBool()) { updated.append(previous); continue; }
                    QJsonObject result = previous;
                    const DWORD pid = static_cast<DWORD>(previous.value(QStringLiteral("pid")).toDouble());
                    const quint64 expected = previous.value(QStringLiteral("creationTime100ns")).toString().toULongLong();
                    if (!expected)
                    {
                        result.insert(QStringLiteral("snapshot"), QJsonObject{ { QStringLiteral("entries"), QJsonArray{} },
                            { QStringLiteral("errors"), QJsonArray{QStringLiteral("Child process identity was not returned")} },
                            { QStringLiteral("readable"), false } });
                        updated.append(result); continue;
                    }
                    auto snapshot = ks::privilege::captureTokenSnapshot(pid);
                    const quint64 capturedCreation = snapshot.value(QStringLiteral("metadata")).toObject()
                        .value(QStringLiteral("creationTime100ns")).toString().toULongLong();
                    if (!capturedCreation || !snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("aliveAfterCapture")).isBool())
                    {
                        auto errors = snapshot.value(QStringLiteral("errors")).toArray();
                        errors.append(QStringLiteral("Child process identity could not be verified"));
                        snapshot.insert(QStringLiteral("errors"), errors);
                    }
                    else if (!sameIdentity(snapshot, pid, expected)
                        || !snapshot.value(QStringLiteral("metadata")).toObject().value(QStringLiteral("aliveAfterCapture")).toBool())
                    {
                        snapshot.insert(QStringLiteral("entries"), QJsonArray{});
                        snapshot.insert(QStringLiteral("readable"), false);
                        snapshot.insert(QStringLiteral("errors"), QJsonArray{QStringLiteral("Child exited or PID was reused before token capture")});
                    }
                    result.insert(QStringLiteral("snapshot"), snapshot); updated.append(result);
                }
                return QJsonObject{ { QStringLiteral("updated"), updated } };
            }, [this, refreshRun](const QJsonObject& result)
            {
                // 令牌已重新读取：先结束本轮进度行。
                ks::ui::FinishInlineProgressRun(m_progress, refreshRun);
                const auto updated = result.value(QStringLiteral("updated")).toArray();
                m_results[0] = updated.at(0).toObject(); m_results[1] = updated.at(1).toObject();
                busy(false); render();
                QStringList errors;
                for (const auto& item : m_results) { const QString error = errorText(item.value(QStringLiteral("snapshot")).toObject()); if (!error.isEmpty()) errors.append(error); }
                m_status->setText(errors.isEmpty() ? text("privilege.workbench.launch.refreshed", QStringLiteral("已按启动时的 PID 和创建时间刷新令牌。")) : errors.join(QChar('\n')));
                ks::ui::ApplyStatusRole(m_status, errors.isEmpty() ? ks::ui::StatusRole::Success : ks::ui::StatusRole::Warning);
            });
        }

        void render()
        {
            const auto left = m_results[0].value(QStringLiteral("snapshot")).toObject();
            const auto right = m_results[1].value(QStringLiteral("snapshot")).toObject();
            const bool differences = m_differences->isChecked();
            const QPointer<QWidget> alive(this);
            m_table->setSourceFactory([left, right, differences](const auto& translator) {
                return comparisonSource(left, right, differences, translator);
            });
            if (!alive) return;
            m_table->setQuery(m_search->text().trimmed());
            if (!alive) return;
            updateIdentitySummary();
        }
        void updateIdentitySummary()
        {
            const quint64 revision = ++m_summaryRevision;
            const QJsonObject results[2]{m_results[0], m_results[1]};
            async(this, [a = results[0], b = results[1]] {
            const QJsonObject m_results[2]{a, b};
            QStringList identities;
            for (int side = 0; side < 2; ++side)
            {
                if (!m_results[side].value(QStringLiteral("success")).toBool()) continue;
                const auto snapshot = m_results[side].value(QStringLiteral("snapshot")).toObject();
                QString sid, account, elevated, integrity;
                for (const auto& value : snapshot.value(QStringLiteral("entries")).toArray())
                {
                    const auto entry = value.toObject(); const QString key = entry.value(QStringLiteral("key")).toString();
                    if (key == QStringLiteral("user")) sid = displayValue(entry);
                    else if (key == QStringLiteral("user/account")) account = displayValue(entry);
                    else if (key == QStringLiteral("elevated")) elevated = displayValue(entry);
                    else if (key == QStringLiteral("integrity/rid")) integrity = displayValue(entry);
                }
                identities.append(workerText("privilege.workbench.launch.actual_identity", QStringLiteral("%1：PID %2；账号 %3；SID %4；提升 %5；完整性 RID %6"))
                    .arg(side == 0 ? workerText("privilege.workbench.launch.selected_instance", QStringLiteral("所选身份实例"))
                        : workerText("privilege.workbench.launch.standard_instance", QStringLiteral("普通用户实例")))
                    .arg(m_results[side].value(QStringLiteral("pid")).toInt())
                    .arg(account.isEmpty() ? unavailableText() : account, sid.isEmpty() ? unavailableText() : sid,
                        elevated.isEmpty() ? unavailableText() : elevated, integrity.isEmpty() ? unavailableText() : integrity));
            }
            return identities.join(QChar('\n'));
            }, [this, revision](const QString& summary) {
                if (revision == m_summaryRevision) m_identity->setText(summary);
            });
        }
        quint64 m_summaryRevision = 0;
        QLineEdit *m_image = nullptr, *m_arguments = nullptr, *m_directory = nullptr, *m_search = nullptr;
        QComboBox* m_mode = nullptr;
        QPushButton *m_launch = nullptr, *m_availability = nullptr, *m_baseline = nullptr, *m_refresh = nullptr;
        QCheckBox* m_differences = nullptr;
        ValueTable* m_table = nullptr;
        QLabel *m_status = nullptr, *m_identity = nullptr;
        ks::ui::InlineProgressStrip* m_progress = nullptr; // m_progress：身份检查、启动与令牌刷新共用的进度行，位于结果区顶部。
        QJsonObject m_results[2];
        QString m_lastImage, m_lastArguments;
        bool m_loaded = false, m_busy = false, m_available = false, m_standardAvailable = false;
    };
}

QJsonObject ks::privilege::captureTokenSnapshot(DWORD pid)
{
    Handle process;
    process.value = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid);
    if (!process.value)
        return { { QStringLiteral("entries"), QJsonArray{} }, { QStringLiteral("errors"), QJsonArray{winError(::GetLastError())} },
            { QStringLiteral("metadata"), QJsonObject{ { QStringLiteral("pid"), static_cast<double>(pid) } } },
            { QStringLiteral("readable"), false } };
    return tokenOnProcess(process.value, pid);
}

QWidget* ks::privilege::createTokenComparePage(QWidget* parent) { return new TokenComparePage(parent); }
QWidget* ks::privilege::createSessionsPage(QWidget* parent, std::function<void(DWORD, quint64)> openProcess)
{ return new SessionsPage(parent, std::move(openProcess)); }
void ks::privilege::focusSessionsAccount(QWidget* page, const QString& accountOrSid)
{
    if (auto* sessions = dynamic_cast<SessionsPage*>(page)) sessions->focusAccount(accountOrSid);
}
QWidget* ks::privilege::createIdentityLaunchPage(QWidget* parent) { return new IdentityLaunchPage(parent); }
