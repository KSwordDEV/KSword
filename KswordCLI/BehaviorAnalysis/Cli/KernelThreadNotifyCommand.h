#pragma once

namespace ks::cli::behavior_analysis {
// 登记只观察capture和独立strict read，以及正式内置help；由Commands统一调用。
void RegisterKernelThreadNotifyCommands();
}
