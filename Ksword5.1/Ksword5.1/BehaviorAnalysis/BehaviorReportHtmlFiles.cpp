#include "BehaviorReportFiles.h"
#include "BehaviorReportHtmlParts.h"

#include "../../../shared/evidence/FileType.h"

#include <algorithm>
#include <utility>
#include <vector>

// ============================================================
// BehaviorReportHtmlFiles.cpp
// 作用：HTML 报告的“文件分析”一节，以及 IOC 清单的下载链接：
// - 监控目标：全部哈希、导入表哈希、编译时间、节表、能力与结构异常；
// - 落地文件：每个文件一行，写明哪个进程写的、是什么类型、有没有运行过；
// - 下载链接：内容直接放在链接里，不产生额外文件，也不用脚本。
// ============================================================

namespace ks::behavior_analysis::report::html
{
namespace
{
    using Ksword::BehaviorAnalysis::StaticFileFacts;
    using Ksword::BehaviorAnalysis::StaticPeFacts;

    // kFileRowsShown：落地文件表最多显示的行数，完整清单在 JSON 里。
    constexpr std::size_t kFileRowsShown = 500;

    // kFileTypeTexts：按内容识别的类型（键同 IdentifyFileType）。
    constexpr KeyText kFileTypeTexts[] = {
        {"pe", u"Windows 程序"}, {"elf", u"Linux 程序"}, {"zip", u"ZIP 压缩包或 Office 文档"}, {"rar", u"RAR 压缩包"}, {"7z", u"7z 压缩包"},
        {"gzip", u"GZIP 压缩数据"}, {"cab", u"CAB 压缩包"}, {"pdf", u"PDF 文档"}, {"ole", u"旧版 Office 文档或 MSI"}, {"lnk", u"快捷方式"},
        {"png", u"PNG 图片"}, {"jpeg", u"JPEG 图片"}, {"gif", u"GIF 图片"}, {"sqlite", u"SQLite 数据库"}, {"registry-hive", u"注册表文件"},
        {"evtx", u"事件日志"}, {"script", u"脚本"}, {"text", u"文本"}, {"empty", u"空文件"}, {"unknown", u"未知类型"}};

    // kPeKindTexts：PE 的种类。
    constexpr KeyText kPeKindTexts[] = {{"exe", u"程序"}, {"dll", u"动态库"}, {"driver", u"驱动"}};

    // kCapabilityTexts：导入函数体现的能力。
    constexpr KeyText kCapabilityTexts[] = {
        {"process-injection", u"改写其它进程"}, {"code-in-memory", u"修改内存执行权限"}, {"input-capture", u"读取键盘输入"}, {"screen-capture", u"截取屏幕"},
        {"network", u"访问网络"}, {"download", u"下载文件"}, {"crypto", u"加密解密"}, {"service", u"管理服务"}, {"privilege", u"调整权限"},
        {"anti-debug", u"检测调试器"}, {"registry-write", u"写注册表"}, {"process-enum", u"枚举进程"}, {"credential", u"读取凭据"}};

    // kAnomalyTexts：结构异常。
    constexpr KeyText kAnomalyTexts[] = {
        {"packed-section", u"节内容高度随机，可能加壳或加密"}, {"writable-code", u"代码节可写，可以在运行时改写自己"},
        {"unusual-entry", u"入口点不在代码节里"}, {"empty-code-section", u"代码节在文件里为空，运行时才填入"},
        {"few-imports", u"导入函数极少，可能在运行时自行查找"}, {"future-timestamp", u"编译时间晚于现在"}, {"overlay", u"文件末尾有附加数据"}};

    // kSkippedTexts：没有分析的原因。
    constexpr KeyText kSkippedTexts[] = {
        {"incomplete", u"没有保存到完整内容"}, {"too-large", u"文件太大，没有分析"}, {"read-failed", u"读取归档内容失败"}};

    // Text：UTF-8 文本转 QString。
    QString Text(const std::string& value)
    {
        return QString::fromStdString(value);
    }

    // KeyLabel：查表取文字（已转义）；没有登记时显示原键。
    template<std::size_t N>
    QString KeyLabel(const Writer& writer, const KeyText (&table)[N], const std::string& key)
    {
        const auto source = LookupSource(table, Text(key)); // 中文源文。
        return source.isEmpty() ? writer.value(Text(key), 64) : writer.label(source);
    }

    // Chips：一组键写成标签；warn 为真时用警示色。
    template<std::size_t N>
    QString Chips(const Writer& writer, const KeyText (&table)[N], const std::vector<std::string>& keys, bool warn)
    {
        QString out; // 输出。
        for (const auto& key : keys)
        {
            out += QStringLiteral("<span class=\"chip%1\">").arg(warn ? QStringLiteral(" chip-warn") : QString()) + KeyLabel(writer, table, key) + QStringLiteral("</span>");
        }
        return out;
    }

    // TypeText：类型说明（已转义）：内容类型，PE 再加架构、种类与 .NET。
    QString TypeText(const Writer& writer, const StaticFileFacts& facts)
    {
        if (!facts.pe)
        {
            return KeyLabel(writer, kFileTypeTexts, facts.type);
        }
        const auto& pe = *facts.pe; // PE 信息。
        return KeyLabel(writer, kPeKindTexts, pe.kind) + QStringLiteral(" · ") + writer.text(Text(pe.architecture))
            + (pe.dotnet ? QStringLiteral(" · ") + writer.label(QStringLiteral(".NET 程序")) : QString());
    }

    // BuildTimeText：编译时间（已转义）；可重现构建没有真实时间。
    QString BuildTimeText(const Writer& writer, const StaticPeFacts& pe)
    {
        if (pe.reproducible)
        {
            return writer.label(QStringLiteral("没有记录（可重现构建）"));
        }
        if (pe.timeDateStamp == 0)
        {
            return writer.label(QStringLiteral("没有记录"));
        }
        constexpr quint64 unixEpoch = 116444736000000000ull; // FILETIME 与 1970 年的差。
        return writer.time(unixEpoch + static_cast<quint64>(pe.timeDateStamp) * 10000000ull)
            + QStringLiteral(" <span class=\"small\">") + writer.label(QStringLiteral("（来自文件，可以伪造）")) + QStringLiteral("</span>");
    }

    // HashRows：哈希写进键值表；没有算出的不列。
    void HashRows(Writer& writer, const StaticFileFacts& facts)
    {
        const std::pair<const char*, const std::string&> rows[] = {{"SHA-256", facts.sha256}, {"SHA-1", facts.sha1}, {"MD5", facts.md5}}; // 名称与内容。
        for (const auto& [name, value] : rows)
        {
            if (!value.empty())
            {
                writer.row(writer.text(QString::fromLatin1(name)), writer.value(Text(value), 64), true);
            }
        }
        if (facts.pe && !facts.pe->importHash.empty())
        {
            writer.row(writer.text(QStringLiteral("imphash")), writer.value(Text(facts.pe->importHash), 64), true);
        }
    }

    // SectionTable：节表，熵带比例条；可写又可执行的节用警示色标出。
    void SectionTable(Writer& writer, const StaticPeFacts& pe)
    {
        TableHead(writer, {writer.label(QStringLiteral("节")), writer.label(QStringLiteral("内存大小")), writer.label(QStringLiteral("文件大小")),
            writer.label(QStringLiteral("熵（0–8）")), writer.label(QStringLiteral("权限"))});
        for (const auto& section : pe.sections)
        {
            const auto hundredths = static_cast<quint64>(section.entropy * 100 + 0.5); // 熵的百倍，画比例条用。
            QString rights = writer.label(QStringLiteral("读取")); // 权限。
            rights += section.writable ? QStringLiteral(" · ") + writer.label(QStringLiteral("写入")) : QString();
            rights += section.executable ? QStringLiteral(" · ") + writer.label(QStringLiteral("执行")) : QString();
            writer.raw(QStringLiteral("<tr>") + MonoCell(writer.value(Text(section.name), 32)) + NumCell(section.virtualSize) + NumCell(section.rawSize)
                + QStringLiteral("<td class=\"num\">") + QString::number(section.entropy, 'f', 2) + Writer::inlineBar(hundredths, 800) + QStringLiteral("</td>")
                + Cell(section.writable && section.executable ? QStringLiteral("<span class=\"chip chip-warn\">") + rights + QStringLiteral("</span>") : rights)
                + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
    }

    // AppendTargetFile：监控目标的静态信息。
    void AppendTargetFile(Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("监控目标的文件")) + QStringLiteral("</h3>\n"));
        if (!data.target.file.details)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(data.target.file.computed
                ? QStringLiteral("文件太大，没有做静态分析。") : QStringLiteral("没有读到目标文件，原因见“监控目标”。")) + QStringLiteral("</p>\n"));
            return;
        }
        const auto& facts = *data.target.file.details; // 静态信息。
        writer.raw(QStringLiteral("<table class=\"kv\"><tbody>\n"));
        writer.row(writer.label(QStringLiteral("类型")), TypeText(writer, facts));
        HashRows(writer, facts);
        if (facts.pe)
        {
            const auto& pe = *facts.pe; // PE 信息。
            writer.row(writer.label(QStringLiteral("编译时间")), BuildTimeText(writer, pe));
            writer.row(writer.label(QStringLiteral("导入与导出")), writer.text(writer.tr(QStringLiteral("从 %1 个模块导入 %2 个函数，导出 %3 个函数"))
                .arg(Writer::number(pe.importModules), Writer::number(pe.importFunctions), Writer::number(pe.exportFunctions))));
            writer.row(writer.label(QStringLiteral("能力")), pe.capabilities.empty() ? writer.label(QStringLiteral("没有发现敏感的导入函数"))
                : Chips(writer, kCapabilityTexts, pe.capabilities, false));
            writer.row(writer.label(QStringLiteral("结构异常")), pe.anomalies.empty() ? writer.label(QStringLiteral("没有发现"))
                : Chips(writer, kAnomalyTexts, pe.anomalies, true));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        if (facts.pe)
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("能力由导入函数推断，只说明程序可以做什么；实际做过的见“行为签名”。")) + QStringLiteral("</p>\n"));
            writer.raw(QStringLiteral("<details><summary>") + writer.text(writer.tr(QStringLiteral("节表（%1 个节）")).arg(Writer::number(facts.pe->sections.size()))) + QStringLiteral("</summary>\n"));
            SectionTable(writer, *facts.pe);
            writer.raw(QStringLiteral("</details>\n"));
        }
    }

    // FileCell：落地文件的路径与标签。
    QString FileCell(const Writer& writer, const ReportDroppedFile& file)
    {
        QString cell = file.path.isEmpty() ? writer.label(QStringLiteral("没有采到路径")) : writer.value(file.path, 1024); // 路径。
        if (file.executed)
        {
            cell += QStringLiteral(" <span class=\"chip chip-warn\">") + writer.label(QStringLiteral("运行过")) + QStringLiteral("</span>");
        }
        // 内容是可执行程序而扩展名不是，说明文件在伪装。
        const auto extension = Ksword::Evidence::FileExtension(file.path.toStdString()); // 小写扩展名。
        if (file.facts && file.facts->pe && !file.path.isEmpty() && !Ksword::Evidence::IsExecutableExtension(extension))
        {
            cell += QStringLiteral(" <span class=\"chip chip-warn\">") + writer.label(QStringLiteral("扩展名与内容不符")) + QStringLiteral("</span>");
        }
        if (file.operation == QLatin1String("rename-file"))
        {
            cell += QStringLiteral(" <span class=\"chip\">") + writer.label(QStringLiteral("改名而来")) + QStringLiteral("</span>");
        }
        return cell;
    }

    // HashCell：哈希单元格：SHA-256 在前，其它哈希另起一行。
    QString HashCell(const Writer& writer, const ReportDroppedFile& file)
    {
        if (file.sha256.isEmpty())
        {
            return writer.label(QStringLiteral("没有完整内容"));
        }
        QString cell = writer.value(file.sha256, 64); // SHA-256。
        if (file.facts)
        {
            cell += QStringLiteral("<span class=\"alias\">SHA-1 ") + writer.value(Text(file.facts->sha1), 64) + QStringLiteral("</span><span class=\"alias\">MD5 ")
                + writer.value(Text(file.facts->md5), 64) + QStringLiteral("</span>");
        }
        return cell;
    }

    // AppendDroppedFiles：落地文件表；运行过的与可执行的排在前面。
    void AppendDroppedFiles(Writer& writer, const ReportData& data)
    {
        writer.raw(QStringLiteral("<h3>") + writer.label(QStringLiteral("落地文件")) + QStringLiteral("</h3>\n"));
        if (data.droppedFiles.empty())
        {
            writer.raw(QStringLiteral("<p class=\"small\">") + writer.label(QStringLiteral("没有保存到落地文件。")) + QStringLiteral("</p>\n"));
            return;
        }
        std::vector<const ReportDroppedFile*> rows; // 显示顺序。
        for (const auto& file : data.droppedFiles)
        {
            rows.push_back(&file);
        }
        const auto rank = [](const ReportDroppedFile* file) { return file->executed ? 0 : file->facts && file->facts->pe ? 1 : 2; }; // 关注程度。
        std::stable_sort(rows.begin(), rows.end(), [&rank](const ReportDroppedFile* left, const ReportDroppedFile* right) { return rank(left) < rank(right); });
        TableHead(writer, {writer.label(QStringLiteral("时间")), writer.label(QStringLiteral("进程")), writer.label(QStringLiteral("文件")), writer.label(QStringLiteral("类型")),
            writer.label(QStringLiteral("字节")), writer.label(QStringLiteral("哈希"))});
        for (std::size_t index = 0; index < rows.size() && index < kFileRowsShown; ++index)
        {
            const auto& file = *rows[index]; // 当前文件。
            QString type = file.facts ? TypeText(writer, *file.facts) : KeyLabel(writer, kSkippedTexts, file.skipped.toStdString()); // 类型与静态信息。
            if (file.facts && file.facts->pe)
            {
                type += QStringLiteral("<br>") + Chips(writer, kAnomalyTexts, file.facts->pe->anomalies, true) + Chips(writer, kCapabilityTexts, file.facts->pe->capabilities, false);
            }
            writer.raw(QStringLiteral("<tr>") + Cell(writer.relative({QStringLiteral("filetime"), file.firstUtc})) + Cell(writer.processLabel(file.pid, file.processName))
                + MonoCell(FileCell(writer, file)) + Cell(type) + NumCell(file.size) + MonoCell(HashCell(writer, file)) + QStringLiteral("</tr>\n"));
        }
        writer.raw(QStringLiteral("</tbody></table>\n"));
        if (rows.size() > kFileRowsShown)
        {
            writer.note(writer.text(writer.tr(QStringLiteral("网页里最多显示 %1 项，完整清单见同名 JSON 文件。")).arg(kFileRowsShown)));
        }
    }
}

void AppendFilesSection(Writer& writer, const ReportData& data)
{
    writer.raw(QStringLiteral("<section id=\"files\"><h2>") + writer.label(QStringLiteral("文件分析")) + QStringLiteral("</h2>\n"));
    AppendTargetFile(writer, data);
    AppendDroppedFiles(writer, data);
    writer.raw(QStringLiteral("</section>\n"));
}

void AppendIocDownloads(Writer& writer, const ReportData& data)
{
    // 内容编码成 Base64 放进链接，浏览器点击即保存；没有可分享的内容时不显示。
    if (ReportIndicators(data).empty())
    {
        return;
    }
    const auto link = [](const QString& name, const QString& type, const QByteArray& content) // 一个下载链接。
    {
        return QStringLiteral("<a href=\"data:%1;base64,%2\" download=\"%3\">").arg(type, QString::fromLatin1(content.toBase64()), name);
    };
    writer.raw(QStringLiteral("<p>") + writer.label(QStringLiteral("下载这份清单：")) + QLatin1Char(' ')
        + link(QStringLiteral("ksword-iocs.csv"), QStringLiteral("text/csv"), ReportIocCsv(data)) + writer.label(QStringLiteral("CSV 表格")) + QStringLiteral("</a> · ")
        + link(QStringLiteral("ksword-iocs.stix.json"), QStringLiteral("application/json"), ReportStixBundle(data)) + writer.label(QStringLiteral("STIX 2.1（可导入情报平台）"))
        + QStringLiteral("</a></p>\n"));
}
}
