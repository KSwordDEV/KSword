#pragma once

// AutostartComSupport.h
// 作用：自启功能里查询与注册计划任务共用的两个小型 COM 辅助类（只在 TaskbarCompanion 内部使用）。

#include <Windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <taskschd.h>

#pragma comment(lib, "taskschd.lib")

namespace ks::autostart::com_support
{
    // CreateSystemTaskService：从 System32 下的 taskschd.dll 直接创建任务计划程序对象（ITaskService）。
    // 调用方式：当前线程已初始化 COM；输入接收指针的地址，成功返回 S_OK 并写入新对象（调用方负责 Release）。
    // 不用 CoCreateInstance：它按注册表查找类所在的 DLL，而当前用户的类注册普通权限进程也能写；
    // KSword 与注册助手都以管理员运行，这里按 System32 绝对位置加载 DLL，再调用它导出的 DllGetClassObject，不经过注册表。
    inline HRESULT CreateSystemTaskService(ITaskService** serviceOut)
    {
        if (serviceOut == nullptr)
        {
            return E_POINTER;
        }
        *serviceOut = nullptr;

        // taskSchedulerModule：只在 System32 中查找 taskschd.dll；创建出的对象依赖这个 DLL，本进程不再卸载它。
        static const HMODULE taskSchedulerModule = ::LoadLibraryExW(L"taskschd.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
        if (taskSchedulerModule == nullptr)
        {
            return HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
        }

        // GetClassObjectFunction：COM 进程内服务器导出的 DllGetClassObject 的函数类型。
        using GetClassObjectFunction = HRESULT(STDAPICALLTYPE*)(REFCLSID, REFIID, LPVOID*);
        const GetClassObjectFunction getClassObject = reinterpret_cast<GetClassObjectFunction>(
            ::GetProcAddress(taskSchedulerModule, "DllGetClassObject"));
        if (getClassObject == nullptr)
        {
            return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
        }

        // classFactory：任务计划程序的类工厂，用完即释放；对象由它创建。
        IClassFactory* classFactory = nullptr;
        HRESULT result = getClassObject(CLSID_TaskScheduler, IID_IClassFactory, reinterpret_cast<LPVOID*>(&classFactory));
        if (FAILED(result) || classFactory == nullptr)
        {
            return FAILED(result) ? result : E_NOINTERFACE;
        }
        result = classFactory->CreateInstance(nullptr, IID_ITaskService, reinterpret_cast<void**>(serviceOut));
        classFactory->Release();
        return result;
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
