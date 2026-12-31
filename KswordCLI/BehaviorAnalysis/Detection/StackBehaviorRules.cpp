#include "StackBehaviorRules.h"
#include "StackBehaviorAnalysis.h"
#include "../../../shared/usermode/backend/Common.h"

#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <limits>
#include <new>
#include <set>
#include <stdexcept>

#pragma comment(lib, "bcrypt.lib")

namespace Ksword::BehaviorAnalysis::Detection {
namespace {
using V = Evidence::JsonValue;
using Rules::Truth;

// 输入文本或无损计数，输出共享JSON值；不经浮点数转换来源身份或工作量。
V Text(std::string_view value)
{
    return V::makeString(std::string(value));
}

// 输入64位计数，输出无损十进制字符串，包含32位程序上的完整原schema值。
V Number(std::uint64_t value)
{
    return V::makeU64Text(value, Evidence::U64Format::Decimal);
}

// 输入共享三值枚举，输出稳定机器标识；Unknown与False始终分开。
std::string_view TruthId(Truth value)
{
    if (value == Truth::True)
    {
        return "true";
    }
    return value == Truth::False ? "false" : "unknown";
}

// 输入对象及允许键集合，拒绝坏形状或未知键，防止忽略拼错条件后继续发布成功库。
void CheckKeys(const V& value, std::initializer_list<std::string_view> allowed)
{
    const auto* fields = value.asObject(); // 借用本次已解析对象，不复制来源成员。
    if (!fields)
    {
        throw std::invalid_argument("expected-object");
    }
    for (const auto& field : *fields)
    {
        if (std::find(allowed.begin(), allowed.end(), field.first) == allowed.end())
        {
            throw std::invalid_argument("unknown-key:" + field.first);
        }
    }
}

// 输入当前对象的必填文本键，输出拥有型原字符串；空值和内嵌NUL均不能当合法条件。
std::string Required(const V& value, std::string_view key)
{
    std::string text; // 保存原字符串，保持大小写及条件字节不变。
    const auto* field = value.find(key); // 缺键与错误类型都明确拒绝。
    if (!field || !field->tryGetString(text) || text.empty() || text.find('\0') != text.npos)
    {
        throw std::invalid_argument("invalid-text:" + std::string(key));
    }
    return text;
}

// 输入事件类别及finding，核对自有事实分支；不允许把普通异常规则改名成保护失败结论。
bool SupportedPair(std::string_view eventType, std::string_view finding)
{
    if (eventType == "stack.selected-address-write-observed") return finding == "selected-stack-declaration-violated";
    if (eventType == "exception.observed")
    {
        return finding == "stack-exhaustion-diagnostic" || finding == "guard-page-observed" ||
            finding == "fast-fail-reported" || finding == "guard-outside-stack-envelope" ||
            finding == "write-fault-in-committed-stack" || finding == "second-chance-after-accepted-continuation" ||
            finding == "fast-fail-with-initial-cfg-policy" || finding == "stack-exhaustion-with-context" ||
            finding == "stack-pointer-outside-observed-envelope" ||
            finding == "guard-within-observed-stack-envelope" || finding == "stack-exhaustion-below-commit-limit";
    }
    if (eventType == "stack.snapshot")
    {
        return finding == "stack-range-anomaly-candidate";
    }
    if (eventType == "protection.failure-observed")
    {
        return finding == "protection-failure-observed";
    }
    if (eventType == "stack.slot-write-observed")
    {
        return finding == "return-slot-write-observed";
    }
    if (eventType == "stack.slot-content-observed")
    {
        return finding == "saved-address-content-changed" || finding == "return-slot-content-changed";
    }
    return eventType == "control-flow.transfer-observed" &&
        (finding == "invalid-control-transfer-observed" || finding == "return-address-mismatch-observed");
}

// CNG资源只属于一次原字节摘要计算；析构统一释放，不保留可变的全局哈希状态。
struct HashHandles {
    BCRYPT_ALG_HANDLE algorithm = nullptr; // SHA-256算法句柄。
    BCRYPT_HASH_HANDLE hash = nullptr; // 本次包的增量哈希对象。
    ~HashHandles()
    {
        if (hash)
        {
            BCryptDestroyHash(hash);
        }
        if (algorithm)
        {
            BCryptCloseAlgorithmProvider(algorithm, 0);
        }
    }
};

// 输入实际解析的完整原字节，输出小写SHA；按ULONG可表示片段送入CNG，不截断文件长度。
std::string SourceSha256(std::string_view bytes)
{
    HashHandles handles; // 任何异常都由本地析构释放已打开的CNG对象。
    if (BCryptOpenAlgorithmProvider(&handles.algorithm, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0 ||
        BCryptCreateHash(handles.algorithm, &handles.hash, nullptr, 0, nullptr, 0, 0) < 0)
    {
        throw std::runtime_error("sha256-open-failed");
    }
    for (std::size_t offset = 0; offset < bytes.size();)
    {
        const auto count = (std::min)(bytes.size() - offset,
            static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())); // 仅API单次长度边界。
        auto* input = reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data() + offset)); // 借用同一冻结输入。
        if (BCryptHashData(handles.hash, input, static_cast<ULONG>(count), 0) < 0)
        {
            throw std::runtime_error("sha256-update-failed");
        }
        offset += count;
    }
    std::array<UCHAR, 32> digest{}; // SHA-256固定摘要宽度，与规则数量无关。
    if (BCryptFinishHash(handles.hash, digest.data(), static_cast<ULONG>(digest.size()), 0) < 0)
    {
        throw std::runtime_error("sha256-finish-failed");
    }
    constexpr std::string_view digits = "0123456789abcdef"; // 稳定的小写十六进制编码。
    std::string text; // 最终来源摘要，不重新打开规则文件。
    text.reserve(digest.size() * 2);
    for (const auto byte : digest)
    {
        text.push_back(digits[byte >> 4]);
        text.push_back(digits[byte & 15]);
    }
    return text;
}

// 输入真实包长度，按实际字节推导容器/节点预算；保留共享JSON的深度契约，不限制规则条数。
Evidence::JsonLimits ParseLimits(std::size_t bytes)
{
    Evidence::JsonLimits limits; // 只调整本入口的包容量，不改变共享解析器或其它规则加载器。
    if (bytes > (std::numeric_limits<std::size_t>::max)() / sizeof(V))
    {
        throw std::length_error("json-node-capacity-overflow");
    }
    limits.maxStringBytes = bytes;
    limits.maxContainerItems = bytes;
    limits.maxTotalNodes = bytes;
    limits.maxTotalBytes = bytes;
    limits.maxEstimatedNodeBytes = bytes * sizeof(V);
    return limits;
}

// 输入单条原规则，完整读取后准备共享谓词；原条件不改写，准备错误由整库错误统一公布。
StackBehaviorRule PrepareRule(const V& value, unsigned fieldViewRevision)
{
    CheckKeys(value, {"id", "eventType", "when", "finding", "confidence"});
    StackBehaviorRule rule; // 当前行的独立拥有型元数据与AST。
    rule.originalRule = value;
    rule.id = Required(value, "id");
    rule.eventType = Required(value, "eventType");
    rule.condition = Required(value, "when");
    rule.finding = Required(value, "finding");
    rule.confidence = Required(value, "confidence");
    if (!SupportedPair(rule.eventType, rule.finding) ||
        (rule.confidence != "low" && rule.confidence != "medium" && rule.confidence != "high"))
    {
        throw std::invalid_argument("unsupported-event-or-finding:" + rule.id);
    }
    rule.preparation = Rules::PreparePredicateExpression(rule.condition, Rules::Phase::Observation,
        StackBehaviorFieldCatalog(fieldViewRevision), Rules::PredicateExpressionProfile);
    return rule;
}

// 输入本次加载错误，输出独立失败库；不能把先前库作为缺文件或无效包的回退。
std::shared_ptr<const StackBehaviorRuleDatabase> LoadFailure(std::string error)
{
    auto database = std::make_shared<StackBehaviorRuleDatabase>(); // 本次失败结果的唯一拥有者。
    database->error = std::move(error);
    return database;
}

// 从一个原生只读句柄完整读取包；禁止共享写入，允许替换路径但不切换已打开的文件对象。
std::string ReadPackage(const std::filesystem::path& path)
{
    const ks::r3::common::UniqueHandle file(CreateFileW(path.c_str(), GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (!file.valid())
    {
        throw std::runtime_error("open:" + std::to_string(GetLastError()));
    }
    std::string bytes; // 实际完整输入；增长失败由加载入口转换成明确资源错误。
    std::array<char, 65536> buffer{}; // 分块I/O缓冲，不是文件大小或规则数量上限。
    for (;;)
    {
        DWORD returned = 0; // 本次实际读取字节数，零表示同一文件对象已到末尾。
        if (!ReadFile(file.get(), buffer.data(), static_cast<DWORD>(buffer.size()), &returned, nullptr))
        {
            throw std::runtime_error("read:" + std::to_string(GetLastError()));
        }
        if (!returned)
        {
            return bytes;
        }
        bytes.append(buffer.data(), returned);
    }
}

// 输入已分析的同源事实及规则分支，输出不可求值的稳定原因；空串表示可交给共享解释器。
std::string_view Eligibility(const StackBehaviorRule& rule, const StackBehaviorEvidence& evidence,
    const StackBehaviorAnalysis& analysis)
{
    if (!evidence.sourceEventObserved || !analysis.strongIdentity)
    {
        return "same-event-strong-identity-unavailable";
    }
    if (rule.eventType == "stack.selected-address-write-observed")
        return evidence.selectedStack && analysis.selectedStackConstraintViolated != Truth::Unknown ? "" :
            "selected-stack-declaration-or-original-read-unavailable";
    if (rule.eventType == "exception.observed")
    {
        if (rule.finding == "stack-pointer-outside-observed-envelope" && evidence.knownAlternateStack)
            return "declared-range-explained-by-alternate-stack";
        return evidence.exceptionCode.known() ? "" : "exception-code-not-collected";
    }
    if (rule.eventType == "stack.snapshot")
    {
        if (evidence.knownAlternateStack && analysis.outsideDeclaredStack == Truth::True)
        {
            return "declared-range-explained-by-alternate-stack";
        }
        return analysis.outsideDeclaredStack == Truth::Unknown ? "same-event-stack-range-unavailable" : "";
    }
    if (rule.eventType == "protection.failure-observed")
    {
        return analysis.protectionFailure == Truth::True ? "" : "protection-check-source-not-validated";
    }
    if (rule.eventType == "stack.slot-write-observed")
    {
        return analysis.returnSlotWrite == Truth::Unknown ? "return-slot-write-not-collected" : "";
    }
    // Snapshot differences use independent eligibility; no ISA write or live
    // frame is borrowed for an ordinary address-endpoint difference.
    if (rule.eventType == "stack.slot-content-observed") {
        const auto truth = rule.finding == "return-slot-content-changed" ?
            analysis.returnSlotContentChanged : analysis.savedAddressContentChanged;
        return truth == Truth::Unknown ? "slot-endpoint-bytes-or-call-lifetime-unavailable" : "";
    }
    if (rule.finding == "return-address-mismatch-observed")
    {
        // 同帧RET比较允许明确相同的False；缺原CALL或已失效生命周期时不能进入求值。
        return analysis.returnAddressMismatch == Truth::Unknown ? "same-frame-call-return-comparison-unavailable" : "";
    }
    return analysis.invalidTransfer == Truth::True ? "" : "validated-control-transfer-not-collected";
}
} // namespace

// 输入拥有型原字节，输出完整冻结数据库；所有规则准备成功前不清除error。
std::shared_ptr<const StackBehaviorRuleDatabase> PrepareStackBehaviorRuleDatabase(std::string bytes, unsigned fieldViewRevision)
{
    auto database = std::make_shared<StackBehaviorRuleDatabase>(); // 本次结果，不引用旧成功库。
    std::size_t rowIndex = 0; // 失败定位到来源数组的1起始行号，0表示包级校验。
    try
    {
        if (StackBehaviorFieldCatalog(fieldViewRevision).empty())
            throw std::invalid_argument("unsupported-field-view-revision");
        database->fieldViewRevision = fieldViewRevision;
        database->bytes = std::make_shared<const std::string>(std::move(bytes));
        const auto& input = *database->bytes; // 摘要、JSON和来源原条件共享这份字节。
        database->sourceSha256 = SourceSha256(input);
        const auto parsed = Evidence::ParseJson(input, ParseLimits(input.size())); // 仅实际输入决定容量。
        if (!parsed.ok())
        {
            throw std::invalid_argument(std::string("json:") + Evidence::JsonParseStatusName(parsed.status) +
                "@" + std::to_string(parsed.errorOffset));
        }
        database->document = parsed.value;
        CheckKeys(parsed.value, {"schemaVersion", "profile", "rules", "limitations"});
        const auto* schema = parsed.value.find("schemaVersion"); // 版本必须是原JSON整数，不能接受字符串代填。
        if (!schema || schema->type() != Evidence::JsonType::UInt ||
            !schema->tryGetU64(database->schemaVersion) || database->schemaVersion != 1)
        {
            throw std::invalid_argument("unsupported-schema-version");
        }
        database->profile = Required(parsed.value, "profile");
        if (database->profile != StackBehaviorAnalysisProfile)
        {
            throw std::invalid_argument("unsupported-profile");
        }
        const auto* rules = parsed.value.find("rules"); // 规则容量来自实际数组，不能按预设7条截断。
        const auto* limitations = parsed.value.find("limitations"); // 保留并校验来源对事实覆盖的限定。
        if (!rules || !rules->asArray() || rules->asArray()->empty() || !limitations || !limitations->asArray())
        {
            throw std::invalid_argument("invalid-rule-package-shape");
        }
        for (const auto& limitation : *limitations->asArray())
        {
            std::string text; // 仅核对来源限制为非空文本，不改写或重新解释声明。
            if (!limitation.tryGetString(text) || text.empty())
            {
                throw std::invalid_argument("invalid-limitation");
            }
        }
        std::set<std::string> ids; // 区分大小写的稳定ID集合，不以本地化名称判重。
        std::string preparationError; // 第一条准备错误；失败时仍保留各行的原文与诊断。
        database->rules.reserve(rules->asArray()->size());
        for (const auto& value : *rules->asArray())
        {
            ++rowIndex;
            auto rule = PrepareRule(value, fieldViewRevision); // 原条件只由共享准备器生成AST。
            if (!ids.insert(rule.id).second)
            {
                throw std::invalid_argument("duplicate-rule-id:" + rule.id);
            }
            if ((rule.preparation.error != Rules::ExpressionError::None || !rule.preparation.predicate.valid()) &&
                preparationError.empty())
            {
                preparationError = "stack-rules-prepare:" + rule.id + ":" +
                    std::string(Rules::ExpressionErrorId(rule.preparation.error));
            }
            database->rules.push_back(std::move(rule));
        }
        database->error = std::move(preparationError); // 只有整包和全部条件成功时才为空。
    }
    catch (const std::bad_alloc&)
    {
        database->error = "stack-rules-load-allocation-failed";
    }
    catch (const std::length_error&)
    {
        database->error = "stack-rules-load-capacity-overflow";
    }
    catch (const std::exception& error)
    {
        database->error = "stack-rules-load:row=" + std::to_string(rowIndex) + ":" + error.what();
    }
    return database;
}

// 输入明确路径，输出本次实际文件的冻结库或本次错误；不缓存路径或沿用旧成功。
std::shared_ptr<const StackBehaviorRuleDatabase> LoadStackBehaviorRuleDatabase(const std::filesystem::path& path)
{
    try
    {
        return PrepareStackBehaviorRuleDatabase(ReadPackage(path));
    }
    catch (const std::bad_alloc&)
    {
        return LoadFailure("stack-rules-load-allocation-failed");
    }
    catch (const std::length_error&)
    {
        return LoadFailure("stack-rules-load-capacity-overflow");
    }
    catch (const std::exception& error)
    {
        return LoadFailure(std::string("stack-rules-file:") + error.what());
    }
}

// 由目录/会话入口显式调用；动态获取当前EXE路径，禁止在每次Describe中重复加载。
std::shared_ptr<const StackBehaviorRuleDatabase> LoadStackBehaviorRuleDatabase()
{
    try
    {
        std::vector<wchar_t> image(256); // 初始路径缓冲，不是规则数量或最终路径长度限制。
        for (;;)
        {
            const auto length = GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size()));
            if (!length)
            {
                return LoadFailure("stack-rules-image-path:" + std::to_string(GetLastError()));
            }
            if (length < image.size())
            {
                const std::filesystem::path executable(std::wstring(image.data(), length)); // 当前程序路径。
                return LoadStackBehaviorRuleDatabase(executable.parent_path() / StackBehaviorRuleRelativePath);
            }
            if (image.size() > (std::numeric_limits<DWORD>::max)() / 2 || image.size() > image.max_size() / 2)
            {
                throw std::length_error("image-path-capacity-overflow");
            }
            image.resize(image.size() * 2);
        }
    }
    catch (const std::bad_alloc&)
    {
        return LoadFailure("stack-rules-load-allocation-failed");
    }
    catch (const std::length_error&)
    {
        return LoadFailure("stack-rules-load-capacity-overflow");
    }
    catch (const std::exception& error)
    {
        return LoadFailure(std::string("stack-rules-image-path:") + error.what());
    }
}

// 输入同一事件的事实与冻结库，输出全部规则三值及确定命中；没有来源时不生成False或旧命中。
Evidence::JsonValue EvaluateStackBehaviorRules(const StackBehaviorRuleDatabase* database,
    const StackBehaviorEvidence& evidence, const StackBehaviorAnalysis& analysis, std::size_t workLimit)
{
    const bool loaded = database && database->error.empty(); // 先核对整库状态，部分准备不能用于匹配。
    const auto loadError = database ? std::string_view(database->error) : "stack-rules-database-not-provided";
    std::vector<Rules::FieldSample> fields; // 借用evidence/analysis的文本，整个求值期间两者保持不变。
    std::string evaluationError; // 投影失败必须令本次所有规则Unknown，不能当作已知空事件。
    if (loaded)
    {
        try
        {
            fields = ProjectStackBehaviorFields(evidence, analysis, database->fieldViewRevision);
        }
        catch (const std::bad_alloc&)
        {
            evaluationError = "stack-rules-evaluate-allocation-failed";
        }
        catch (const std::length_error&)
        {
            evaluationError = "stack-rules-evaluate-capacity-overflow";
        }
    }
    const Rules::PredicateInput input(fields); // 共享解释器校验同一有序字段视图，不读取现场或补造缺失字段。
    Evidence::JsonArray results; // 全规则结果，容量来自本次冻结数据库。
    Evidence::JsonArray matches; // 只有True进入命中，Unknown和False仍留在results供追溯。
    std::size_t unknown = 0; // 未知规则数量，不是未发生的事件数。
    std::size_t budget = 0; // 共享预算耗尽的规则数量，独立于缺事实或加载错误。
    if (database)
    {
        results.reserve(database->rules.size());
        for (const auto& rule : database->rules)
        {
            Rules::Evaluation evaluation; // 初始Unknown，只有完整准备和准入后才执行共享求值。
            std::string_view stage = "load"; // load/eligibility/evaluate/budget分别保留失败阶段。
            std::string_view reason = loadError; // 原加载错误不能被旧成功或默认False覆盖。
            if (loaded && evaluationError.empty())
            {
                stage = "eligibility";
                reason = Eligibility(rule, evidence, analysis);
                if (reason.empty())
                {
                    stage = "evaluate";
                    try
                    {
                        evaluation = Rules::EvaluatePredicate(rule.preparation.predicate,
                            Rules::Phase::Observation, input, workLimit);
                        reason = Rules::EvaluationFaultId(evaluation.fault);
                        if (evaluation.fault == Rules::EvaluationFault::Budget)
                        {
                            stage = "budget";
                            ++budget;
                        }
                        else if (evaluation.truth == Truth::Unknown && reason.empty())
                        {
                            reason = "required-fact-unknown";
                        }
                    }
                    catch (const std::bad_alloc&)
                    {
                        reason = "stack-rules-evaluate-allocation-failed";
                    }
                    catch (const std::length_error&)
                    {
                        reason = "stack-rules-evaluate-capacity-overflow";
                    }
                }
            }
            else if (loaded)
            {
                stage = "evaluate";
                reason = evaluationError;
            }
            unknown += evaluation.truth == Truth::Unknown;
            const auto& preparation = rule.preparation; // 同一原条件的准备位置与共享错误枚举。
            auto row = V::makeObject({{"ruleId", Text(rule.id)}, {"ruleSetVersion", Text(database->profile)},
                {"eventType", Text(rule.eventType)}, {"condition", Text(rule.condition)}, {"finding", Text(rule.finding)},
                {"confidence", Text(rule.confidence)}, {"truth", Text(TruthId(evaluation.truth))},
                {"stage", Text(stage)}, {"reason", Text(reason)}, {"workUsed", Number(evaluation.workUsed)},
                {"preparationError", Text(Rules::ExpressionErrorId(preparation.error))},
                {"preparationBindingError", V::makeUInt(static_cast<unsigned>(preparation.preparationError))},
                {"conditionByteOffset", Number(preparation.location.offset)}, {"originalRule", rule.originalRule}});
            if (evaluation.truth == Truth::True)
            {
                matches.push_back(row); // JSON不可变共享节点，保留相同原条件和来源身份。
            }
            results.push_back(std::move(row));
        }
    }
    const auto* limitations = database ? database->document.find("limitations") : nullptr; // 原包限制声明。
    return V::makeObject({{"kind", Text("stack-behavior-rule-evaluation-v1")},
        {"source", V::makeObject({{"id", Text("ksword-stack-behavior")},
            {"sha256", database && !database->sourceSha256.empty() ? Text(database->sourceSha256) : V::makeNull()},
            {"version", database && !database->profile.empty() ? Text(database->profile) : V::makeNull()},
            {"schemaVersion", database && database->schemaVersion ? V::makeUInt(database->schemaVersion) : V::makeNull()},
            {"expressionProfile", Text(Rules::PredicateExpressionProfile)}})},
        {"load", V::makeObject({{"state", Text(loaded ? "ready" : "unknown")}, {"error", Text(loadError)}})},
        {"evaluation", V::makeObject({{"state", Text(!loaded || !evaluationError.empty() ? "unknown" : unknown ? "partial" : "complete")},
            {"error", Text(evaluationError)}, {"unknownRules", Number(unknown)}, {"budgetRules", Number(budget)},
            {"workLimitPerRule", Number((std::min)(workLimit, Rules::MaxPredicateWork))}})},
        {"limitations", limitations ? *limitations : V::makeNull()},
        {"rules", V::makeArray(std::move(results))}, {"matches", V::makeArray(std::move(matches))}});
}

} // namespace Ksword::BehaviorAnalysis::Detection
