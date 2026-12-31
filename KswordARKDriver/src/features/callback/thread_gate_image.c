// 本文件只读核验原Win10完整映像并取得原生计数例程，不写内核代码或改变安全策略。
#include "thread_gate.h"
#include "../../platform/runtime_signature_scan.h"
#include <ntimage.h>

// 通过已导出例程取得所属内核映像，禁止R3上传内核地址。
typedef PVOID(NTAPI* KSW_GATE_IMAGE_BASE)(PVOID Address, PVOID* Base);

// 输入输出为模块私有函数指针；仅精确离线核对过的映像可以返回成功。
BOOLEAN KswThreadGateResolve(KSW_THREAD_GATE_COUNT_ROUTINE* Suspend, KSW_THREAD_GATE_COUNT_ROUTINE* Resume)
{
    UNICODE_STRING name; // 正式导出的只读解析名称。
    KSW_GATE_IMAGE_BASE imageBase; // 标准内核映像归属函数。
    PVOID base = NULL; // 本次运行内核实际基址。
    IMAGE_DOS_HEADER dos; // 有界磁盘头副本。
    IMAGE_NT_HEADERS64 nt; // 完整amd64映像身份副本。
    IMAGE_DEBUG_DIRECTORY debug; // 每次仅检查一个有界调试目录。
    UCHAR rsds[24]; // RSDS签名和GUID/age完整副本。
    UCHAR bytes[16]; // 两个精确入口的运行中机器码副本。
    ULONG offset; // 固定有界调试目录游标。
    BOOLEAN matched = FALSE; // 只有完整身份一致才允许检查例程。
    static const UCHAR identity[24] = { // 原Win10磁盘CE707A40，PDB F923DA2D238E7C7CE180B962B19A3781/1。
        'R','S','D','S',0x2d,0xda,0x23,0xf9,0x8e,0x23,0x7c,0x7c,
        0xe1,0x80,0xb9,0x62,0xb1,0x9a,0x37,0x81,1,0,0,0};
    static const UCHAR suspendEntry[16] = { // PsSuspendThread真实两参入口，不匹配时禁止调用。
        0x48,0x89,0x54,0x24,0x10,0x48,0x89,0x4c,0x24,0x08,0x53,0x56,0x57,0x41,0x56,0x41};
    static const UCHAR resumeEntry[16] = { // PsResumeThread真实两参入口。
        0x48,0x89,0x5c,0x24,0x08,0x48,0x89,0x74,0x24,0x10,0x57,0x48,0x83,0xec,0x20,0x48};
    *Suspend = NULL; // 失败不得遗留可调用的部分能力。
    *Resume = NULL; // 归还能力与持有能力必须成对存在。
    RtlInitUnicodeString(&name, L"RtlPcToFileHeader"); // 只使用正式导出解析映像。
    imageBase = (KSW_GATE_IMAGE_BASE)MmGetSystemRoutineAddress(&name); // 不扫描或猜测内核基址。
    if (imageBase == NULL || imageBase((PVOID)KeBugCheckEx, &base) == NULL || base == NULL) { // 缺归属直接不支持。
        return FALSE; // 不改变原只读通知能力。
    }
    if (!KswordARKRuntimeReadMemory(base, &dos, sizeof(dos)) || dos.e_magic != IMAGE_DOS_SIGNATURE ||
        dos.e_lfanew <= 0 || dos.e_lfanew > 0x1000) { // 所有偏移先核边界。
        return FALSE; // 拒绝无效映像头。
    }
    if (!KswordARKRuntimeReadMemory((PUCHAR)base + dos.e_lfanew, &nt, sizeof(nt)) ||
        nt.Signature != IMAGE_NT_SIGNATURE || nt.FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        nt.OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC ||
        nt.OptionalHeader.NumberOfRvaAndSizes <= IMAGE_DIRECTORY_ENTRY_DEBUG ||
        nt.FileHeader.TimeDateStamp != 3986539294UL || nt.OptionalHeader.SizeOfImage != 17063936UL) { // 精确PE身份。
        return FALSE; // 不跨版本移植私有RVA。
    }
    if (nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress >= nt.OptionalHeader.SizeOfImage ||
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size > 4096UL ||
        nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size > nt.OptionalHeader.SizeOfImage -
            nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress) { // 调试目录必须完整位于映像。
        return FALSE; // 不解析越界RSDS。
    }
    for (offset = 0UL; offset + sizeof(debug) <= nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size;
         offset += (ULONG)sizeof(debug)) { // 固定最多4096字节，不访问外部PDB。
        if (!KswordARKRuntimeReadMemory((PUCHAR)base + nt.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress + offset,
            &debug, sizeof(debug))) { // 每条目录独立安全读取。
            return FALSE; // 读取失败不猜测内容。
        }
        if (debug.Type != IMAGE_DEBUG_TYPE_CODEVIEW || debug.SizeOfData < sizeof(rsds) ||
            debug.AddressOfRawData > nt.OptionalHeader.SizeOfImage - sizeof(rsds)) { // 仅检查完整CodeView。
            continue; // 其它目录不作为身份。
        }
        if (KswordARKRuntimeReadMemory((PUCHAR)base + debug.AddressOfRawData, rsds, sizeof(rsds)) &&
            RtlCompareMemory(rsds, identity, sizeof(identity)) == sizeof(identity)) { // GUID及age均完全一致。
            matched = TRUE; // 尚未授予函数调用资格。
        }
    }
    if (!matched || !KswordARKRuntimeReadMemory((PUCHAR)base + 0x68f5a0UL, bytes, sizeof(bytes)) ||
        RtlCompareMemory(bytes, suspendEntry, sizeof(bytes)) != sizeof(bytes)) { // 核验实际挂起入口。
        return FALSE; // 不在错误地址上试调用。
    }
    if (!KswordARKRuntimeReadMemory((PUCHAR)base + 0x5e93b0UL, bytes, sizeof(bytes)) ||
        RtlCompareMemory(bytes, resumeEntry, sizeof(bytes)) != sizeof(bytes)) { // 核验实际归还入口。
        return FALSE; // 缺归还能力禁止持有。
    }
    *Suspend = (KSW_THREAD_GATE_COUNT_ROUTINE)((PUCHAR)base + 0x68f5a0UL); // 只发布本次实际映像中的已核入口。
    *Resume = (KSW_THREAD_GATE_COUNT_ROUTINE)((PUCHAR)base + 0x5e93b0UL); // 同一完整身份的归还例程。
    return TRUE; // 仅代表能力可用，不代表首次业务现场通过。
}
