#pragma once

// 由NativeEtwControllerTests --names-only调用；无输入、无采集及文件I/O。
// 只核对生产名称纯值读取接口，全部断言通过返回0，否则返回1。
int VerifyCapturedProcessNamesOnly();
