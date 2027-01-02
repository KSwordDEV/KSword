#pragma once

// ============================================================
// BehaviorScore.h
// 作用：把一次采样的行为签名（命中规则、内存加载链）折算成 0 到 100 的威胁分，并给出每项贡献。
// 规则：
// - 最高级别的签名决定分数区间：高危 70–100、可疑 40–69、提示 15–39、没有级别 5–14；
// - 同一规则只算一次，次数不影响分数；每多一条不同的签名按级别加分，加到区间上限为止；
// - 因此分数与报告的文字判定始终一致，不会出现“可疑”却 90 分的情况。
// 约束：纯计算，不依赖 Qt 与 Win32，任意线程可用。
// ============================================================

#include <cstddef>
#include <span>
#include <vector>

namespace Ksword::Evidence::Score
{
    // ScoreResult：计分结果。
    struct ScoreResult
    {
        int score = 0;                   // 总分 0..100；没有签名时为 0。
        std::vector<int> contributions;  // 与输入一一对应的得分贡献；到达上限后为 0。
    };

    // ScoreBehavior：按签名级别计分。
    // 传入 severities：每条不同签名的级别 0..3（0 没有级别、1 提示、2 可疑、3 高危），顺序不限；越界按最近的有效值处理。
    // 传出：总分与逐项贡献，贡献之和等于总分。
    ScoreResult ScoreBehavior(std::span<const int> severities);
}
