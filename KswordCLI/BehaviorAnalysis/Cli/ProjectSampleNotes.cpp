#include "ProjectCommands.h"
#include "Controller.h"
#include "../Project/ProjectStorage.h"

namespace ks::cli::behavior_analysis {
namespace {
using namespace Ksword::BehaviorAnalysis;
using namespace Ksword::BehaviorAnalysis::ProjectStorage;

// 合法备注仅LF/Tab及引号、反斜杠需两字节转义，UTF-8原样输出；固定身份字段不足512字节。
// 在写入之前由编译期保证完整64 KiB正文能装入Controller已预留结果预算，不做保存后的大小拒绝。
static_assert(2 * kMaxNotesBytes + 512 <= kResultBytes);

// 输入已核验项目、采样和正文，输出三端共用的备注身份；saved只表示本次显式保存成功。
JsonValue NotesResult(std::string_view projectId, std::string_view sampleId,
    std::string_view descriptionHash, std::string_view notes, bool saved)
{
    return Object({
        {"projectId", Text(projectId)},
        {"sampleId", Text(sampleId)},
        {"descriptionHash", Text(descriptionHash)},
        {"notes", Text(notes)},
        {"saved", JsonValue::makeBool(saved)}
    });
}
}

// 主分发已核对打开的projectId；这里核对参数并调用原文档，不读当前进程或改采样原档。
Reply ProjectCommands::DispatchSampleNotes(ProjectMethod method, const JsonValue& params)
{
    const bool save = method == ProjectMethod::SaveSampleNotes; // 读取入口永不申请写操作。
    std::string sampleId; // 显式选择的已登记采样UUID，不使用上次列表行号。
    std::string descriptionHash; // 保存时必须传入开始编辑时读到的原描述散列。
    std::string expectedNotes; // 乐观并发基准原文，空串也是有效基准。
    std::string notes; // 本次待保存或实际读到的UTF-8正文，换行使用既有LF格式。
    const bool valid = save ?
        Fields(params, {"projectId", "sampleId", "descriptionHash", "expectedNotes", "notes"}) &&
            GetString(params, "descriptionHash", descriptionHash) && IsHash(descriptionHash) &&
            GetString(params, "expectedNotes", expectedNotes) && IsText(expectedNotes, kMaxNotesBytes, true) &&
            GetString(params, "notes", notes) && IsText(notes, kMaxNotesBytes, true) :
        Fields(params, {"projectId", "sampleId"}); // 读取不能夹带隐式修改参数。
    if (!valid || !GetUuid(params, "sampleId", sampleId))
    {
        return {{}, {}, {"invalid-params", save ?
            "Expected sampleId, descriptionHash, expectedNotes and notes (UTF-8, LF, at most 64 KiB)" :
            "Expected projectId and a canonical sampleId UUID"}};
    }

    if (save)
    {
        // 原写租约、正式目录身份和旧正文比较由ProjectDocument统一完成；冲突保留客户端草稿。
        const auto result = document_.SaveSampleNotes(sampleId, descriptionHash, notes, expectedNotes);
        if (!result)
        {
            return ProjectErrorReply(result);
        }
    }
    else
    {
        SampleInfo sample; // 同一已登记目录行提供描述身份，缺文件不能变成缺采样。
        const auto result = document_.ReadSampleNotes(sampleId, sample, notes);
        if (!result)
        {
            return ProjectErrorReply(result);
        }
        descriptionHash = sample.descriptionHash;
    }
    // 保存响应消费已提交的正文，不再读写文件，也不改变project generation或冻结设置。
    return {NotesResult(document_.Info()->projectId, sampleId, descriptionHash, notes, save), {}, {}, false, save};
}
}
