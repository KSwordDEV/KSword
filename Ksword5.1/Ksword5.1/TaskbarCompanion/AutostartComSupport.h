#pragma once

// AutostartComSupport.h
// 作用：自启功能里查询与注册计划任务共用的两个小型 COM 辅助类（只在 TaskbarCompanion 内部使用）。

#include <Windows.h>
#include <objbase.h>
#include <oleauto.h>

namespace ks::autostart::com_support
{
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
