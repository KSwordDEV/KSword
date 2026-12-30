#pragma once

// AutostartComSupport.h
// 作用：自启功能共用的小型 COM 辅助函数与类（只在 TaskbarCompanion 内部使用）。
// KSword 与注册助手通常以管理员运行。CoCreateInstance 按注册表查找类所在的 DLL，其中包括当前用户的类注册，
// 普通权限进程也能写；这里的创建函数改为按固定位置加载 System32 下的 DLL，再调用它导出的 DllGetClassObject。

#include <Windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>

#include <cwctype>
#include <string>

#pragma comment(lib, "taskschd.lib")

namespace ks::autostart::com_support
{
    // CreateObjectFromModule：调用已加载 DLL 导出的 DllGetClassObject，创建 classId 类的对象并查询 interfaceId 接口。
    // 调用方式：当前线程已初始化 COM；module 由调用方加载且之后不再卸载（创建出的对象依赖它）；
    // objectOut 接收新对象，调用方负责 Release。
    inline HRESULT CreateObjectFromModule(HMODULE module, REFCLSID classId, REFIID interfaceId, void** objectOut)
    {
        if (objectOut == nullptr)
        {
            return E_POINTER;
        }
        *objectOut = nullptr;
        if (module == nullptr)
        {
            return HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        }

        // GetClassObjectFunction：COM 进程内服务器导出的 DllGetClassObject 的函数类型。
        using GetClassObjectFunction = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
        const GetClassObjectFunction getClassObject = reinterpret_cast<GetClassObjectFunction>(
            ::GetProcAddress(module, "DllGetClassObject"));
        if (getClassObject == nullptr)
        {
            return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
        }

        // classFactory：类工厂，用完即释放；对象由它创建。
        IClassFactory* classFactory = nullptr;
        HRESULT result = getClassObject(classId, IID_IClassFactory, reinterpret_cast<LPVOID*>(&classFactory));
        if (FAILED(result) || classFactory == nullptr)
        {
            return FAILED(result) ? result : E_NOINTERFACE;
        }
        result = classFactory->CreateInstance(nullptr, interfaceId, objectOut);
        classFactory->Release();
        return result;
    }

    // CreateSystemTaskService：从 System32 下的 taskschd.dll 直接创建任务计划程序对象（ITaskService）。
    // 调用方式：当前线程已初始化 COM；输入接收指针的地址，成功返回 S_OK 并写入新对象（调用方负责 Release）。
    inline HRESULT CreateSystemTaskService(ITaskService** serviceOut)
    {
        // taskSchedulerModule：只在 System32 中查找 taskschd.dll；本进程不再卸载它。
        static const HMODULE taskSchedulerModule = ::LoadLibraryExW(L"taskschd.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        return CreateObjectFromModule(taskSchedulerModule, CLSID_TaskScheduler, IID_ITaskService,
            reinterpret_cast<void**>(serviceOut));
    }

    // CreateMachineRegisteredObject：按 HKLM（机器级）登记的进程内服务器创建对象，不读当前用户的类注册。
    // 调用方式：当前线程已初始化 COM（STA）；适用于 ThreadingModel 为 Apartment 或 Both、在本线程使用的类；
    // objectOut 接收新对象，调用方负责 Release。可直接传 IID_PPV_ARGS(&comPtr)。
    // 只接受位于 System32 下的 DLL：登记值中的 %SystemRoot%、%windir% 用系统接口取得的 Windows 目录替换，
    // 仍含其它变量、带相对路径成分或不在 System32 下时返回 CO_E_BAD_PATH。
    inline HRESULT CreateMachineRegisteredObject(REFCLSID classId, REFIID interfaceId, void** objectOut)
    {
        if (objectOut == nullptr)
        {
            return E_POINTER;
        }
        *objectOut = nullptr;

        // classText：形如 {xxxxxxxx-...} 的类标识文本，用来拼出 HKLM 下的登记位置。
        wchar_t classText[64] = {};
        if (::StringFromGUID2(classId, classText, 64) == 0)
        {
            return E_INVALIDARG;
        }
        const std::wstring keyPath = std::wstring(L"SOFTWARE\\Classes\\CLSID\\") + classText + L"\\InprocServer32";

        // registeredPath：登记的 DLL 路径原文（不展开环境变量）。
        wchar_t registeredPath[MAX_PATH * 2] = {};
        DWORD registeredBytes = static_cast<DWORD>(sizeof(registeredPath));
        const LSTATUS readStatus = ::RegGetValueW(HKEY_LOCAL_MACHINE, keyPath.c_str(), nullptr,
            RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND, nullptr, registeredPath, &registeredBytes);
        if (readStatus != ERROR_SUCCESS)
        {
            return HRESULT_FROM_WIN32(readStatus);
        }

        // windowsDirectory / systemDirectory：系统接口给出的 Windows 与 System32 目录。
        wchar_t windowsBuffer[MAX_PATH] = {};
        wchar_t systemBuffer[MAX_PATH] = {};
        const UINT windowsLength = ::GetSystemWindowsDirectoryW(windowsBuffer, MAX_PATH);
        const UINT systemLength = ::GetSystemDirectoryW(systemBuffer, MAX_PATH);
        if (windowsLength == 0 || windowsLength >= MAX_PATH || systemLength == 0 || systemLength >= MAX_PATH)
        {
            return CO_E_BAD_PATH;
        }
        const std::wstring windowsDirectory(windowsBuffer, windowsLength);
        const std::wstring systemDirectory(systemBuffer, systemLength);

        // upperText：返回大写副本，用于不区分大小写的查找与比较。
        const auto upperText = [](std::wstring text) {
            for (wchar_t& character : text)
            {
                character = static_cast<wchar_t>(std::towupper(character));
            }
            return text;
        };
        // replaceToken：把 text 中的 token（不区分大小写）全部替换为 value。
        const auto replaceToken = [&upperText](std::wstring text, const std::wstring& token, const std::wstring& value) {
            const std::wstring upperToken = upperText(token);
            std::size_t position = upperText(text).find(upperToken);
            while (position != std::wstring::npos)
            {
                text.replace(position, token.size(), value);
                position = upperText(text).find(upperToken, position + value.size());
            }
            return text;
        };

        // modulePath：去掉首尾引号并展开系统目录变量后的完整路径。
        std::wstring modulePath(registeredPath);
        if (modulePath.size() >= 2 && modulePath.front() == L'"' && modulePath.back() == L'"')
        {
            modulePath = modulePath.substr(1, modulePath.size() - 2);
        }
        modulePath = replaceToken(modulePath, L"%SystemRoot%", windowsDirectory);
        modulePath = replaceToken(modulePath, L"%windir%", windowsDirectory);
        const std::wstring upperModulePath = upperText(modulePath);
        const std::wstring upperSystemPrefix = upperText(systemDirectory + L"\\");
        if (modulePath.find(L'%') != std::wstring::npos
            || modulePath.find(L"..") != std::wstring::npos
            || modulePath.find(L'/') != std::wstring::npos
            || upperModulePath.compare(0, upperSystemPrefix.size(), upperSystemPrefix) != 0)
        {
            return CO_E_BAD_PATH;
        }

        // module：按完整路径加载，它的依赖只在其所在目录和 System32 中查找；本进程不再卸载它。
        const HMODULE module = ::LoadLibraryExW(modulePath.c_str(), nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (module == nullptr)
        {
            return HRESULT_FROM_WIN32(::GetLastError());
        }
        return CreateObjectFromModule(module, classId, interfaceId, objectOut);
    }

    // ScopedComApartment：在当前线程初始化 COM，离开作用域时按需反初始化。
    // 线程已是其它套间模式时（RPC_E_CHANGED_MODE）继续使用现有套间，不做反初始化。
    class ScopedComApartment final
    {
    public:
        ScopedComApartment()
        {
            const HRESULT result = ::CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
            m_shouldUninitialize = SUCCEEDED(result);
        }
        ~ScopedComApartment()
        {
            if (m_shouldUninitialize)
            {
                ::CoUninitialize();
            }
        }
        ScopedComApartment(const ScopedComApartment&) = delete;
        ScopedComApartment& operator=(const ScopedComApartment&) = delete;

    private:
        bool m_shouldUninitialize = false; // 本对象是否负责调用 CoUninitialize。
    };

    // ScopedBstr：持有一个 BSTR，离开作用域时释放；get() 返回的指针只在本对象存活期间有效。
    class ScopedBstr final
    {
    public:
        explicit ScopedBstr(const wchar_t* text)
            : m_value(::SysAllocString(text))
        {
        }
        ~ScopedBstr()
        {
            if (m_value != nullptr)
            {
                ::SysFreeString(m_value);
            }
        }
        ScopedBstr(const ScopedBstr&) = delete;
        ScopedBstr& operator=(const ScopedBstr&) = delete;
        BSTR get() const
        {
            return m_value;
        }

    private:
        BSTR m_value = nullptr; // 分配的 BSTR，可能因内存不足为空。
    };
}
