package io.github.kmipkit.jetbrains;

import com.intellij.notification.NotificationGroupManager;
import com.intellij.notification.NotificationType;
import com.intellij.openapi.actionSystem.ActionUpdateThread;
import com.intellij.openapi.actionSystem.AnAction;
import com.intellij.openapi.actionSystem.AnActionEvent;
import com.intellij.openapi.actionSystem.CommonDataKeys;
import com.intellij.openapi.fileEditor.FileDocumentManager;
import com.intellij.openapi.progress.ProgressManager;
import com.intellij.openapi.project.Project;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.codeInsight.daemon.DaemonCodeAnalyzer;
import java.util.List;
import java.util.stream.Collectors;

/** Tools | KMIPKit: Validate This Policy. Saves it, and runs {@code kmipkit policy validate}. */
public final class ValidatePolicyAction extends AnAction {
    @Override
    public ActionUpdateThread getActionUpdateThread() {
        return ActionUpdateThread.BGT;
    }

    @Override
    public void update(AnActionEvent event) {
        VirtualFile file = event.getData(CommonDataKeys.VIRTUAL_FILE);
        event.getPresentation().setEnabledAndVisible(file != null && file.isInLocalFileSystem()
            && file.getName().matches(".*\\.ya?ml"));
    }

    @Override
    public void actionPerformed(AnActionEvent event) {
        Project project = event.getProject();
        VirtualFile file = event.getData(CommonDataKeys.VIRTUAL_FILE);
        if (project == null || file == null) {
            return;
        }
        if (!Validation.allowed(project)) {
            tell(project, "KMIPKit runs nothing in a project that is not trusted.", NotificationType.WARNING);
            return;
        }
        FileDocumentManager.getInstance().saveAllDocuments();
        String path = file.getPath();
        List<Tool.Problem> problems;
        try {
            problems = ProgressManager.getInstance().runProcessWithProgressSynchronously(
                () -> Validation.run(path), "kmipkit policy validate", true, project);
        } catch (RuntimeException e) {
            tell(project, e.getMessage(), NotificationType.ERROR);
            return;
        }
        if (problems.isEmpty()) {
            tell(project, file.getName() + ": the policy is valid.", NotificationType.INFORMATION);
        } else {
            tell(project, problems.stream()
                .map(p -> (p.line() + 1) + ":" + (p.column() + 1) + ": " + p.message())
                .collect(Collectors.joining("\n")), NotificationType.ERROR);
        }
        DaemonCodeAnalyzer.getInstance(project).restart();
    }

    private static void tell(Project project, String text, NotificationType type) {
        NotificationGroupManager.getInstance().getNotificationGroup("KMIPKit").createNotification(text, type).notify(project);
    }
}
