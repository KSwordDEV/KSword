#pragma once

#include <iosfwd>

namespace Ksword::Validation
{
    // 由--created-image-handles-only调用；输入日志流，返回0或1，仅使用自身进程与重复句柄。
    int RunCreatedImageHandleTests(std::ostream& output);
}
