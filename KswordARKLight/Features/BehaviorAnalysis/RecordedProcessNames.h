#pragma once

#include "StoredEvidence.h"
#include <map>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis
{
    // 输入原记录，返回来源的已采创建代次；弱ETW payload名称不提供代次。
    std::uint64_t RecordedSourceCreation(const EvidenceRecord& record);
    // 输入原记录，返回与来源强身份匹配的映像指针；指针生命周期从属于record。
    const Ksword::Evidence::CapturedProcessImage* RecordedSourceImage(const EvidenceRecord& record);
    // 输入原记录，返回同条来源名称；payload明确指向其它PID时不借作报头名称。
    std::wstring RecordedSourceName(const EvidenceRecord& record);
    // 输入已解码请求，返回有效位确认的目标强实例；未知返回零身份。
    RecordedProcessInstance RecordedTargetInstance(const EvidenceRecord& record);
    // 输入规范原生来源文档，返回native.target的强实例；不使用API请求补身份。
    RecordedProcessInstance RecordedNativeTarget(const Ksword::Evidence::JsonValue& source);

    class RecordedProcessNames
    {
    public:
        RecordedProcessNames() = default; // 创建尚未发布的空段内名称草稿。
        // 输入同包原行，收录来源、创建目标和ETW报头的强实例资料；不持有事件。
        void rememberRecord(const EvidenceRecord& record);
        // 输入已核验同采样资料并合并到本索引；调用方负责段/checkpoint发布边界。
        void merge(const RecordedProcessImageMap& images);
        // 输出自持有资料的只读引用，调用方复制到已核验快照，不暴露可变索引。
        const RecordedProcessImageMap& images() const
        {
            return images_;
        }
        // 输入同采样冻结快照，索引主表、窗外请求和原生target中已核验资料，不访问现场。
        explicit RecordedProcessNames(const SegmentEvidence& evidence);
        // 输入完整强实例，返回已采名称；零身份和未命中返回空字符串。
        std::wstring name(RecordedProcessInstance instance) const;
        // 输入输出同一快照，补齐已有来源强实例的展示资料；不修改身份或原始文档。
        void apply(SegmentEvidence& evidence) const;

    private:
        // 输入已由共享reader核验的可选资料，保留原路径；同实例只有名称时允许补齐路径。
        void remember(const Ksword::Evidence::CapturedProcessImage* image);
        // 输入规范原生文档，调用共享映像reader读取target资料后加入索引。
        void rememberNative(const Ksword::Evidence::JsonValue& source);
        RecordedProcessImageMap images_; // 仅属于本次同采样快照或尚未发布的段内草稿。
    };
}
