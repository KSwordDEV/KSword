#pragma once

#include <iosfwd>

namespace Ksword::Validation {

// 验证owner从现有非GUI runner调用：输入日志流，输出失败断言数；不建进程、文件或窗口。
int RunEtwCapturedProcessNameTests(std::ostream& output);

} // namespace Ksword::Validation
