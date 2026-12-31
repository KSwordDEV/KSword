#include "SourceRuleRelease.h"

#include <algorithm>
#include <array>
#include <fstream>
#include <limits>
#include <map>
#include <set>
#include <stdexcept>
#include <tuple>
#include <utility>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <bcrypt.h>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis::Rules {
struct source_rule_detail::VerifiedReleaseFiles {
    std::string manifestSha, reviewSha;
    std::uint64_t reviewLength = 0;
    std::map<std::string, std::uint64_t> notices; // 内容寻址的资料名由摘要唯一确定。
};

namespace {
using V = Evidence::JsonValue;
using Identity = std::tuple<std::string, std::string, std::string, std::string>;

// 输入JSON对象与成员名，返回真实字符串；缺失或错类型使正式包失败。
std::string Text(const V& object, std::string_view key)
{
    std::string value; // 当前原成员的拥有型文本。
    const auto* member = object.find(key);
    if (!member || !member->tryGetString(value) || value.empty())
        throw std::invalid_argument("release-text:" + std::string(key));
    return value;
}

// 输入对象与成员名，返回真实无符号计数；字符串不当作JSON整数。
std::uint64_t Number(const V& object, std::string_view key)
{
    std::uint64_t value = 0; // 本次精确计数，不接受负值或小数。
    const auto* member = object.find(key);
    if (!member || (member->type() != Evidence::JsonType::UInt && member->type() != Evidence::JsonType::Int) ||
        !member->tryGetU64(value))
        throw std::invalid_argument("release-number:" + std::string(key));
    return value;
}

// 输入对象与成员名，返回实际数组；缺失不替换成成功空数组。
const Evidence::JsonArray& Array(const V& object, std::string_view key)
{
    const auto* member = object.find(key); // 原清单子项，不保存临时JSON指针。
    const auto* array = member ? member->asArray() : nullptr;
    if (!array) throw std::invalid_argument("release-array:" + std::string(key));
    return *array;
}

// 输入原字节，返回CNG SHA256；分块是平台ULONG长度约束，不是总输入上限。
std::string Hash(std::string_view bytes)
{
    BCRYPT_ALG_HANDLE algorithm = nullptr; // 本次算法句柄。
    if (BCryptOpenAlgorithmProvider(&algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        throw std::runtime_error("release-hash-open");
    BCRYPT_HASH_HANDLE handle = nullptr; // 本次分块散列状态。
    auto status = BCryptCreateHash(algorithm, &handle, nullptr, 0, nullptr, 0, 0);
    std::size_t offset = 0; // 已加入散列的原字节数。
    while (status >= 0 && offset < bytes.size())
    {
        const auto count = static_cast<ULONG>((std::min)(bytes.size() - offset,
            static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())));
        status = BCryptHashData(handle, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data() + offset)), count, 0);
        offset += count;
    }
    std::array<UCHAR, 32> digest{}; // 完整SHA256输出。
    if (status >= 0) status = BCryptFinishHash(handle, digest.data(), static_cast<ULONG>(digest.size()), 0);
    if (handle) BCryptDestroyHash(handle);
    BCryptCloseAlgorithmProvider(algorithm, 0);
    if (status < 0) throw std::runtime_error("release-hash");
    constexpr char digits[] = "0123456789abcdef"; // 内容寻址统一小写字符。
    std::string result; // 返回完整原字节摘要。
    for (const auto byte : digest)
    {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 15]);
    }
    return result;
}

// 输入资料摘要，校验内容寻址文件名所用的严格小写SHA。
bool IsHash(std::string_view value)
{
    return value.size() == 64 && std::all_of(value.begin(), value.end(), [](char ch) {
        return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f');
    });
}

// 输入相对本地资料路径，读取完整原字节；不追网络、不回退到旧成功文件。
std::string Read(const std::filesystem::path& path)
{
    std::ifstream input(SourceRuleFileReadPath(path), std::ios::binary); // 同一资料的长路径兼容只读流。
    if (!input) throw std::runtime_error("release-file-unavailable:" + path.filename().string());
    std::string bytes;
    std::array<char, 32768> chunk;
    do {
        input.read(chunk.data(), static_cast<std::streamsize>(chunk.size()));
        bytes.append(chunk.data(), static_cast<std::size_t>(input.gcount()));
    } while (input);
    if (input.bad() || !input.eof() || bytes.empty()) throw std::runtime_error("release-file-read");
    return bytes;
}

// 输入原字节，按输入容量解析manifest；不沿默认小JSON预算截断完整库存。
V Parse(std::string_view bytes)
{
    Evidence::JsonLimits limits; // 原默认语法深度保留。
    limits.maxStringBytes = bytes.size();
    limits.maxContainerItems = bytes.size();
    limits.maxTotalNodes = bytes.size();
    limits.maxTotalBytes = bytes.size();
    const auto maximum = (std::numeric_limits<std::size_t>::max)();
    limits.maxEstimatedNodeBytes = bytes.size() > maximum / sizeof(V) ? maximum : bytes.size() * sizeof(V);
    auto parsed = Evidence::ParseJson(bytes, limits); // 真正解析本次已读完整清单。
    if (!parsed.ok()) throw std::invalid_argument("release-manifest-json");
    return std::move(parsed.value);
}

// 输入原source，返回大小写敏感的四元身份；原文件哈希另行保留在清单中。
Identity Key(const V& source)
{
    // 未支持的Sigma文件可能尚无ruleId；其身份仍保留真实source/version/path，不编造ID。
    const auto ruleId = source.find("ruleId") ? Text(source, "ruleId") : std::string{};
    return {Text(source, "id"), Text(source, "version"), Text(source, "path"), ruleId};
}

// 仅从本轮目录实读已核对相对路径的资料。
void CheckNoticeFile(const std::filesystem::path& directory, const std::string& checksum, std::uint64_t length)
{
    const auto bytes = Read(directory / "licenses" / "sha256" / (checksum + ".txt"));
    if (bytes.size() != length || Hash(bytes) != checksum)
        throw std::invalid_argument("release-notice-content");
}

// 逐引用核对隔离状态、路径、长度与摘要，同一实际文件每轮核验一次。
void VerifyNotice(const V& reference, const std::filesystem::path& directory, bool allowQuarantined,
    source_rule_detail::VerifiedReleaseFiles& files)
{
    const auto checksum = Text(reference, "sha256"); // 原资料身份，无论正文是否可分发均保留。
    if (!IsHash(checksum)) throw std::invalid_argument("release-notice-sha");
    const auto length = Number(reference, "byteLength");
    if (!reference.find("file"))
    {
        if (!allowQuarantined || Text(reference, "distribution") != "quarantined-original")
            throw std::invalid_argument("release-notice-distribution");
        return;
    }
    const auto relative = "licenses/sha256/" + checksum + ".txt"; // 不允许任意绝对路径或父目录跳转。
    if (Text(reference, "file") != relative || reference.find("distribution"))
        throw std::invalid_argument("release-notice-path");
    const auto [seen, inserted] = files.notices.emplace(checksum, length);
    if (seen->second != length) throw std::invalid_argument("release-notice-content");
    if (inserted) CheckNoticeFile(directory, checksum, length);
}
} // namespace

// 输入Rules原文件路径，返回同一文件的Windows I/O表示；不打开文件或改动发布包。
// 已有扩展/设备命名空间保持原语义，普通相对路径沿调用方工作目录解析。
std::filesystem::path SourceRuleFileReadPath(const std::filesystem::path& path)
{
    auto preferred = path; // 统一分隔符后识别调用方已提供的Windows命名空间。
    preferred.make_preferred();
    const auto& original = preferred.native(); // 原路径的Windows宽字符表示。
    if (original.starts_with(L"\\\\?\\") || original.starts_with(L"\\\\.\\"))
        return preferred;

    // Win32普通路径会先解析当前目录和点段；加扩展前缀前完成相同解析。
    auto absolute = std::filesystem::absolute(preferred).lexically_normal(); // 同一目标的完整路径。
    absolute.make_preferred();
    const auto& native = absolute.native(); // 含盘符或UNC根的完整宽路径，不含终止NUL。
    if (native.size() < MAX_PATH)
        return absolute;

    // 仅改变本地打开参数，不缩目录、不重写manifest，也不依赖宿主长路径策略。
    if (native.starts_with(L"\\\\"))
        return std::filesystem::path(L"\\\\?\\UNC\\" + native.substr(2));
    return std::filesystem::path(L"\\\\?\\" + native);
}

// 正式包逐条绑定原归属审核结果；未审和未定项隔离，不能靠许可标签启用。
// 旧研究IR的显式加载仍由原入口处理，正式描述符绝不降级为那个输入。
std::shared_ptr<const SourceRuleDatabase> LoadSourceRuleRelease(const std::filesystem::path& path,
    const V& descriptor, const std::shared_ptr<const SourceRuleDatabase>& previous)
{
    if (Number(descriptor, "schemaVersion") != 1 || Text(descriptor, "profile") != "ksword-source-release-v1")
        throw std::invalid_argument("release-descriptor-version");
    const auto* reference = descriptor.find("manifest"); // 指向完整发布目录的唯一指针。
    if (!reference) throw std::invalid_argument("release-manifest-reference");
    const auto checksum = Text(*reference, "sha256"); // 指针固定的清单原字节SHA。
    const auto relative = "behavior_analysis_source_release/" + checksum + "/manifest.json";
    if (!IsHash(checksum) || Text(*reference, "file") != relative)
        throw std::invalid_argument("release-manifest-path");
    const auto directory = path.parent_path() / "behavior_analysis_source_release" / checksum;
    const auto raw = Read(directory / "manifest.json"); // 整批先核内容身份再发布任何规则。
    if (Hash(raw) != checksum) throw std::invalid_argument("release-manifest-sha");
    // 仅复用已核清单内的规则关系。描述符可以来自不同目录，不能复用旧目录的文件或时间戳。
    if (previous && previous->error.empty() && previous->releaseManifestSha256 == checksum &&
        previous->bytes && previous->releaseFiles && previous->releaseFiles->manifestSha == checksum)
    {
        const auto& files = *previous->releaseFiles;
        if (Read(directory / "default.json") != *previous->bytes)
            throw std::invalid_argument("release-default-sha");
        const auto review = Read(directory / "permission-review.json");
        if (review.size() != files.reviewLength || Hash(review) != files.reviewSha)
            throw std::invalid_argument("release-permission-review-sha");
        for (const auto& [sha, length] : files.notices)
            CheckNoticeFile(directory, sha, length);
        return previous;
    }
    auto manifest = Parse(raw); // 正式目录只包含身份及原因，不包含隔离规则AST。
    if (Number(manifest, "schemaVersion") != 1 || Text(manifest, "kind") != "ksword-source-release-v1" ||
        Text(manifest, "permissionStatus") != "reviewed-subset")
        throw std::invalid_argument("release-policy-version");
    const auto* counts = manifest.find("counts"); // 真实导入/默认/不支持数分开校验。
    const auto* profile = manifest.find("defaultProfile"); // 同目录固定default.json。
    if (!counts || !profile || Text(*profile, "file") != "default.json")
        throw std::invalid_argument("release-default-profile");
    const auto payload = Read(directory / "default.json"); // 原共用加载器随后准备同一份字节。
    if (Hash(payload) != Text(*profile, "sha256")) throw std::invalid_argument("release-default-sha");
    const auto defaultIr = Parse(payload); // 描述符不得互相递归，更不能用隔离AST填入默认正文。
    if (Text(defaultIr, "profile") != "ksword-source-ir-v1")
        throw std::invalid_argument("release-undetermined-default-body");
    const auto* reviewReference = manifest.find("permissionReview");
    if (!reviewReference || Text(*reviewReference, "file") != "permission-review.json")
        throw std::invalid_argument("release-permission-review-reference");
    const auto reviewBytes = Read(directory / "permission-review.json");
    if (Hash(reviewBytes) != Text(*reviewReference, "sha256") || reviewBytes.size() != Number(*reviewReference, "byteLength"))
        throw std::invalid_argument("release-permission-review-sha");
    const auto review = Parse(reviewBytes);
    const auto* inputs = manifest.find("inputs");
    const auto* reviewedInputs = review.find("inputs");
    const bool perSourceReview = Number(review, "schemaVersion") == 2;
    if (Text(review, "kind") != (perSourceReview ? "ksword-reviewed-rule-permissions-v2" : "ksword-reviewed-rule-permissions-v1") ||
        (!perSourceReview && Number(review, "schemaVersion") != 1) ||
        !inputs || !reviewedInputs || Text(review, "unreviewedPermissionStatus") != "not-determined")
        throw std::invalid_argument("release-permission-review-version");
    for (const auto name : {"profileSha256", "noticeManifestSha256", "inventorySha256"})
        if (Text(*inputs, name) != Text(*reviewedInputs, name))
            throw std::invalid_argument("release-permission-review-inputs");
    // 旧v1包沿原全局来源读取；v2必须逐决策提供来源，不允许回退借其它规则的来源。
    const auto reviewSourceFor = [&](const V& decision) -> const V& {
        const auto* source = perSourceReview ? decision.find("source") : review.find("source");
        if (!source || !source->asObject() || !IsHash(Text(*source, "fileSha256")))
            throw std::invalid_argument("release-permission-review-source");
        return *source;
    };
    std::map<Identity, V> approvals; // 含来源/版本/路径/规则ID，不借跨来源同名批准。
    std::set<Identity> reviewedIdentities;
    for (const auto& decision : Array(review, "decisions"))
    {
        const auto& source = reviewSourceFor(decision);
        const Identity identity{Text(source, "id"), Text(source, "version"), Text(source, "path"), Text(decision, "ruleId")};
        if (!reviewedIdentities.insert(identity).second)
            throw std::invalid_argument("release-permission-review-decision");
        const auto permission = Text(decision, "permissionStatus");
        if (permission == "not-determined") continue;
        if (permission != "redistributable-with-notice" || !approvals.emplace(identity, decision).second)
            throw std::invalid_argument("release-permission-review-decision");
        Text(decision, "reason");
        Text(decision, "author");
        Text(decision, "sourceUrl");
        if (Array(decision, "obligations").empty()) throw std::invalid_argument("release-permission-review-obligations");
    }
    const auto& archives = Array(manifest, "sourceArchives"); // 清单与默认IR必须来自同一冻结归档集合。
    if (Evidence::WriteJson(V::makeArray(archives)) != Evidence::WriteJson(V::makeArray(Array(defaultIr, "sources"))))
        throw std::invalid_argument("release-default-source-set");
    std::map<std::string, std::string> versions; // 包声明的区分大小写来源/版本集合。
    for (const auto& source : archives)
    {
        if (!versions.emplace(Text(source, "id"), Text(source, "version")).second)
            throw std::invalid_argument("release-duplicate-source");
    }

    std::set<Identity> converted; // 全部已转换隔离规则身份，不按不区分大小写去重。
    std::map<Identity, V> convertedSources; // notice关联同时核对原文件/规则SHA，不能只借同名身份。
    std::map<Identity, V> enabledRules; // 精确批准与默认IR必须同集合且原IR哈希相同。
    std::set<Identity> identities; // 全库存身份，拒绝重复清单行。
    std::uint64_t unsupported = 0; // 原转换器明确拒绝的数量。
    std::uint64_t fieldLimited = 0; // 缺可靠字段来源的转换规则数，与语法不支持独立。
    for (const auto& entry : Array(manifest, "rules"))
    {
        const auto* source = entry.find("source"); // 本条不含正文的原身份。
        bool enabled = true; // 缺布尔或错类型不能回退成禁用。
        const auto* flag = entry.find("defaultEnabled");
        if (!source || !flag || !flag->tryGetBool(enabled) || !identities.insert(Key(*source)).second)
            throw std::invalid_argument("release-undetermined-rule-enabled-or-invalid");
        const auto permission = Text(entry, "permissionStatus");
        if ((permission != "not-determined" && permission != "redistributable-with-notice") ||
            (enabled && permission != "redistributable-with-notice"))
            throw std::invalid_argument("release-undetermined-rule-enabled-or-invalid");
        const auto version = versions.find(Text(*source, "id")); // 所有隔离/未支持行都必须属于包声明。
        if (version == versions.end() || version->second != Text(*source, "version") ||
            !IsHash(Text(*source, "fileSha256")))
            throw std::invalid_argument("release-inventory-source");
        const auto status = Text(entry, "status"); // 沿原库存converted/unsupported，不造新权限体系。
        if (status == "converted")
        {
            if (enabled != (permission == "redistributable-with-notice") ||
                Text(entry, "reason") != (enabled ? "reviewed-permission" : "permission-not-determined"))
                throw std::invalid_argument("release-quarantine-reason");
            if (enabled)
            {
                const auto approval = approvals.find(Key(*source));
                if (approval == approvals.end()) throw std::invalid_argument("release-enabled-without-review");
                const auto& decision = approval->second;
                const auto& reviewedSource = reviewSourceFor(decision);
                for (const auto& member : *reviewedSource.asObject())
                    if (Text(*source, member.first) != Text(reviewedSource, member.first))
                        throw std::invalid_argument("release-review-source-binding");
                const bool sigma = Text(*source, "id") == "sigma";
                if ((!sigma && (Text(*source, "id") != "yara-forge" || Text(*source, "ruleSha256") != Text(decision, "ruleSha256"))) ||
                    Text(*source, sigma ? "url" : "source_url") != Text(decision, "sourceUrl") ||
                    Text(*source, "author") != Text(decision, "author") ||
                    Text(entry, "permissionReviewId") != Text(decision, "reviewId"))
                    throw std::invalid_argument("release-review-rule-binding");
                enabledRules.emplace(Key(*source), decision);
            }
            converted.insert(Key(*source));
            convertedSources.emplace(Key(*source), *source);
            fieldLimited += !Array(entry, "fieldsWithoutReliableSource").empty();
        }
        else if (status == "unsupported")
        {
            if (enabled) throw std::invalid_argument("release-unsupported-enabled");
            ++unsupported;
            Text(entry, "reason");
        }
        else throw std::invalid_argument("release-inventory-status");
    }
    if (Number(*counts, "defaultEnabled") != enabledRules.size() || Number(*counts, "inventoryTotal") != identities.size() ||
        Number(*counts, "converted") != converted.size() || Number(*counts, "permissionQuarantined") != converted.size() - enabledRules.size() ||
        Number(*counts, "syntaxUnsupported") != unsupported ||
        Number(*counts, "convertedWithFieldsWithoutReliableSource") != fieldLimited)
            throw std::invalid_argument("release-inventory-counts");

    std::set<Identity> defaultIdentities;
    for (const auto& rule : Array(defaultIr, "rules"))
    {
        const auto* source = rule.find("source");
        if (!source || !enabledRules.contains(Key(*source)) || !defaultIdentities.insert(Key(*source)).second)
            throw std::invalid_argument("release-default-rule-set");
        const auto& decision = enabledRules.at(Key(*source));
        if (Hash(Evidence::WriteJson(rule, 2) + "\n") != Text(decision, "irSha256"))
            throw std::invalid_argument("release-default-reviewed-ir-sha");
    }
    if (defaultIdentities.size() != enabledRules.size()) throw std::invalid_argument("release-default-rule-set");
    if (enabledRules.size() != approvals.size()) throw std::invalid_argument("release-approved-rule-omitted");
    const auto* reviewCounts = manifest.find("permissionReviewCounts");
    std::uint64_t reviewedUndetermined = 0;
    for (const auto& decision : Array(review, "decisions"))
        reviewedUndetermined += Text(decision, "permissionStatus") == "not-determined";
    for (const auto& group : Array(review, "unresolvedGroups"))
        reviewedUndetermined += Number(group, "converted") + Number(group, "unsupported");
    if (!reviewCounts || Number(*reviewCounts, "reviewedRedistributable") != approvals.size() ||
        Number(*reviewCounts, "reviewedUndetermined") != reviewedUndetermined ||
        Number(*reviewCounts, "unreviewed") + reviewedUndetermined + approvals.size() != identities.size())
        throw std::invalid_argument("release-permission-review-counts");

    std::set<Identity> noticed; // 每条已转换规则必须具有实际资料关联。
    auto files = std::make_shared<source_rule_detail::VerifiedReleaseFiles>();
    files->manifestSha = checksum;
    files->reviewSha = Text(*reviewReference, "sha256");
    files->reviewLength = reviewBytes.size();
    auto verify = [&](const V& notice, bool allowQuarantined = false) {
        VerifyNotice(notice, directory, allowQuarantined, *files);
    };
    for (const auto& item : Array(manifest, "notices"))
    {
        const auto* source = item.find("source"); // 原规则身份和资料SHA分开保留。
        if (!source || !converted.contains(Key(*source)) || !noticed.insert(Key(*source)).second ||
            Text(item, "permissionStatus") != (enabledRules.contains(Key(*source)) ? "redistributable-with-notice" : "not-determined"))
            throw std::invalid_argument("release-notice-rule-relation");
        if (Evidence::WriteJson(convertedSources.at(Key(*source))) != Evidence::WriteJson(*source))
            throw std::invalid_argument("release-notice-source-hashes");
        const bool approvedSigma = Text(*source, "id") == "sigma" && enabledRules.contains(Key(*source));
        const auto* original = item.find("originalSource"); // 仅受审Sigma整文件允许携带正文。
        if (!original || (original->find("file") != nullptr) != approvedSigma)
            throw std::invalid_argument("release-quarantined-body");
        if (Text(*original, "sha256") != Text(*source, "fileSha256"))
            throw std::invalid_argument("release-original-file-sha");
        if (const auto* rule = item.find("originalRule"))
        {
            if (Text(*rule, "sha256") != Text(*source, "ruleSha256"))
                throw std::invalid_argument("release-original-rule-sha");
        }
        verify(*original, !approvedSigma);
        bool hasNotice = false; // 不允许仅有正文摘要而缺许可/归属材料。
        for (const auto name : {"repositoryLicense", "repositoryNotice"})
        {
            if (const auto* notice = item.find(name))
            {
                if (!notice->find("file")) throw std::invalid_argument("release-required-notice-missing");
                verify(*notice);
                hasNotice = true;
            }
        }
        if (!hasNotice) throw std::invalid_argument("release-required-notice-missing");
        if (const auto approved = enabledRules.find(Key(*source)); approved != enabledRules.end())
        {
            const auto& decision = approved->second;
            const auto* repository = item.find(approvedSigma ? "repositoryLicense" : "repositoryNotice");
            if (!repository || Text(*repository, "sha256") != Text(decision, approvedSigma ? "repositoryLicenseSha256" : "repositoryNoticeSha256") ||
                (!approvedSigma && Text(item, "upstreamCommit") != Text(decision, "upstreamCommit")))
                throw std::invalid_argument("release-review-notice-binding");
            std::set<std::string> required;
            for (const auto& material : Array(decision, "materials"))
            {
                const auto distribution = Text(material, "distribution");
                if (distribution == "full") required.insert(Text(material, "sha256"));
                else if (distribution != "reference-only") throw std::invalid_argument("release-review-material-distribution");
            }
            const auto* originalRule = decision.find("upstreamRule");
            if (!originalRule) throw std::invalid_argument("release-review-original-rule");
            if (approvedSigma)
            {
                const auto fileSha = Text(*source, "fileSha256");
                const auto rootSha = Text(decision, "repositoryLicenseSha256");
                const auto licenseSha = Text(decision, "licenseTextSha256");
                const auto archive = std::find_if(archives.begin(), archives.end(), [&](const V& value) {
                    return Text(value, "id") == Text(*source, "id");
                });
                if (Text(*originalRule, "materialSha256") != fileSha || Text(*originalRule, "sha256") != fileSha ||
                    originalRule->find("firstLine") || originalRule->find("lastLine") ||
                    !required.contains(fileSha) || !required.contains(rootSha) || !required.contains(licenseSha) ||
                    archive == archives.end() || Text(*archive, "licenseSha256") != rootSha ||
                    Text(decision, "sourceUrl") != "https://github.com/SigmaHQ/sigma/blob/" + Text(*source, "version") + "/" + Text(*source, "path"))
                    throw std::invalid_argument("release-review-sigma-whole-file-or-license");
                // 全文身份来自受审记录和原旁包，不声称目标Sigma根选定了外仓commit。
                bool licenseBound = false;
                for (const auto& material : Array(manifest, "supplementalNotices"))
                {
                    const auto* notice = material.find("notice");
                    if (!notice || Text(*notice, "sha256") != licenseSha) continue;
                    const auto* binding = material.find("binding");
                    const auto* upstream = material.find("upstream");
                    licenseBound = binding && upstream && Text(*binding, "sourceId") == Text(*source, "id") &&
                        Text(*binding, "sourceVersion") == Text(*source, "version") &&
                        Text(*upstream, "repository") == "SigmaHQ/Detection-Rule-License";
                }
                if (!licenseBound) throw std::invalid_argument("release-review-sigma-license-binding");
            }
            required.insert(Text(*originalRule, "sha256"));
            std::set<std::string> present;
            for (const auto& material : Array(item, "reviewMaterials"))
            {
                if (!present.insert(Text(material, "sha256")).second)
                    throw std::invalid_argument("release-review-duplicate-material");
                verify(material);
            }
            if (required != present) throw std::invalid_argument("release-review-required-materials");
        }
    }
    if (noticed != converted) throw std::invalid_argument("release-notice-rule-set");
    for (const auto& material : Array(manifest, "supplementalNotices"))
    {
        const auto* notice = material.find("notice"); // 保留既有补充资料与上游关系。
        if (!notice || !material.find("binding") || !material.find("upstream"))
            throw std::invalid_argument("release-material-reference");
        const auto& upstream = *material.find("upstream"); // 固定上游资料身份及实际长度。
        const auto& binding = *material.find("binding"); // 此资料明确记录的来源归属。
        const auto version = versions.find(Text(binding, "sourceId"));
        if (version == versions.end() || version->second != Text(binding, "sourceVersion") ||
            Text(upstream, "sha256") != Text(*notice, "sha256") ||
            Number(upstream, "byteLength") != Number(*notice, "byteLength"))
            throw std::invalid_argument("release-material-binding");
        const auto originalPath = Text(upstream, "upstreamPath"); // 只有规则正文允许保留摘要而不携全文。
        const bool ruleBody = originalPath.ends_with(".yar") || originalPath.ends_with(".yara");
        bool approvedFull = false;
        for (const auto& [identity, decision] : enabledRules)
            for (const auto& approvedMaterial : Array(decision, "materials"))
                approvedFull = approvedFull || (Text(approvedMaterial, "sha256") == Text(*notice, "sha256") &&
                    Text(approvedMaterial, "distribution") == "full");
        if (ruleBody && notice->find("file") && !approvedFull) throw std::invalid_argument("release-material-rule-body");
        verify(*notice, ruleBody);
    }

    // sourceArchives保留原锁身份；archiveNotices给出这份发布包实际携带的根许可地址。
    const auto& archiveNotices = Array(manifest, "archiveNotices");
    if (archives.size() != archiveNotices.size()) throw std::invalid_argument("release-archive-notices");
    for (std::size_t index = 0; index < archives.size(); ++index)
    {
        const auto& source = archives[index]; // 原锁中这一来源的身份。
        const auto& item = archiveNotices[index]; // 对应实际本地许可引用。
        const auto* notice = item.find("notice");
        if (!notice || !notice->find("file") || Text(item, "sourceId") != Text(source, "id") ||
            Text(item, "sourceVersion") != Text(source, "version") ||
            Text(*notice, "sha256") != Text(source, "licenseSha256"))
            throw std::invalid_argument("release-archive-notice-relation");
        verify(*notice);
    }

    auto loaded = LoadSourceRuleDatabase(directory / "default.json"); // 复用唯一IR准备语义。
    if (!loaded->error.empty() || !loaded->bytes || *loaded->bytes != payload ||
        loaded->rules.size() != enabledRules.size() || loaded->unsupported != unsupported)
        throw std::invalid_argument("release-default-ir-invalid");
    auto database = std::make_shared<SourceRuleDatabase>(*loaded); // 不修改已返回的const冻结库。
    for (auto& rule : database->rules)
    {
        const auto& decision = enabledRules.at(Key(rule.source));
        // DRL要求命中消息保留作者；全部受审规则的标题/摘要统一带原作者，原IR不改。
        const auto attribution = " [" + Text(decision, "author") + "]";
        rule.title += attribution;
        rule.titleZh += attribution;
        rule.summary += attribution;
        rule.summaryZh += attribution;
    }
    database->releaseManifestSha256 = checksum;
    database->releaseManifest = std::move(manifest);
    database->releaseFiles = std::move(files);
    return database;
}

// 紧凑报告给事件和内存结果；完整目录只由catalog显式返回一次。
Evidence::JsonValue DescribeSourceRuleRelease(const SourceRuleDatabase& database)
{
    if (database.releaseManifestSha256.empty()) return V::makeNull();
    const auto* counts = database.releaseManifest.find("counts"); // 同一已核manifest的真实统计。
    const auto* reviewCounts = database.releaseManifest.find("permissionReviewCounts");
    return V::makeObject({{"manifestSha256", V::makeString(database.releaseManifestSha256)},
        {"counts", counts ? *counts : V::makeNull()},
        {"permissionReviewCounts", reviewCounts ? *reviewCounts : V::makeNull()},
        {"policy", V::makeString("reviewed-subset; undetermined-external-rules-quarantined")}});
}
} // namespace Ksword::BehaviorAnalysis::Rules
