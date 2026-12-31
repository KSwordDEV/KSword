#pragma once

#include <filesystem>

// 只运行新增v2结构与合成raw文件差额；复用原fixture的断言报告，不访问ETW、驱动或目标进程。
// root须为调用者指定的、尚不存在的固定Release项目目录；本入口不删除或覆盖已有目录。
void TestProcessCreateFactV2(const std::filesystem::path& root, void (*check)(bool, const char*));
