#pragma once

// ============================================================
// BehaviorAnalysisNewProjectDialog.h
// 作用：行为分析“新建项目”小对话框——选择保存位置（父文件夹）并输入项目名称。
//       名称不合法或同名文件夹已存在时直接在对话框里提示，不再借用“保存文件”对话框。
// 调用方式：
//   const QString manifest = ChooseNewBehaviorProject(this, lastParentFolder);
//   if (!manifest.isEmpty()) openProject(manifest, true);
// ============================================================

#include <QString>

class QWidget;

namespace ks::behavior_analysis
{
    // ChooseNewBehaviorProject 作用：显示模态新建对话框。
    // 入参 parent：父窗口；initialParent：默认保存位置（父文件夹），为空时使用用户主目录。
    // 返回：确认后返回新项目清单路径（<父文件夹>/<名称>/project.ksaproj）；取消返回空字符串。
    // 说明：只检查名称和同名文件夹，真正创建仍由项目页的后台任务完成。
    QString ChooseNewBehaviorProject(QWidget* parent, const QString& initialParent);
}
