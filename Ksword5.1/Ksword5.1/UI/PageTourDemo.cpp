#include "PageTourDemo.h"

#include <QObject>
#include <QWidget>

#include <utility>

// ============================================================
// PageTourDemo.cpp
// 作用：切换演示的登记与查找。演示回调保存在目标控件的一个子对象里，随控件一起销毁，
//       不需要全局表，也不会在控件销毁后留下悬空回调。
// ============================================================

namespace ks::ui
{
namespace
{
    // kDemoHolderName：保存演示回调的子对象名，查找时按名字精确匹配。
    const char kDemoHolderName[] = "ks_page_tour_demo";

    // DemoHolder：挂在目标控件下的子对象，持有演示回调。
    class DemoHolder final : public QObject
    {
    public:
        // 构造：parent 为目标控件；demo 为登记的演示。
        DemoHolder(QObject* parent, PageTourDemo demo)
            : QObject(parent)
            , m_demo(std::move(demo))
        {
            setObjectName(QString::fromLatin1(kDemoHolderName));
        }

        // demo：登记的演示回调。
        const PageTourDemo& demo() const
        {
            return m_demo;
        }

        // replace：替换为新的演示回调。
        void replace(PageTourDemo demo)
        {
            m_demo = std::move(demo);
        }

    private:
        PageTourDemo m_demo; // 演示回调。
    };

    // FindHolder：取目标控件的直接子对象里的演示持有者。
    DemoHolder* FindHolder(const QWidget* target)
    {
        if (target == nullptr)
        {
            return nullptr;
        }
        for (QObject* const child : target->children())
        {
            if (child != nullptr && child->objectName() == QLatin1String(kDemoHolderName))
            {
                return dynamic_cast<DemoHolder*>(child);
            }
        }
        return nullptr;
    }
}

void RegisterPageTourDemo(QWidget* const target, PageTourDemo demo)
{
    if (target == nullptr)
    {
        return;
    }
    if (DemoHolder* const existing = FindHolder(target))
    {
        existing->replace(std::move(demo));
        return;
    }
    new DemoHolder(target, std::move(demo));
}

const PageTourDemo* FindPageTourDemo(const QWidget* const target)
{
    const DemoHolder* const holder = FindHolder(target); // 演示持有者。
    return holder != nullptr ? &holder->demo() : nullptr;
}

void SplitPageTourTarget(const QString& target, QString* const name, QString* const value)
{
    const qsizetype hash = target.indexOf(QLatin1Char('#')); // 分隔符位置。
    if (name != nullptr)
    {
        *name = hash < 0 ? target : target.left(hash);
    }
    if (value != nullptr)
    {
        *value = hash < 0 ? QString() : target.mid(hash + 1);
    }
}
}
