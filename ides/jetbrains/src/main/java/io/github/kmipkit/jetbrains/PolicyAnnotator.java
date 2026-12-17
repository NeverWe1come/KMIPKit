package io.github.kmipkit.jetbrains;

import com.intellij.lang.annotation.AnnotationHolder;
import com.intellij.lang.annotation.ExternalAnnotator;
import com.intellij.lang.annotation.HighlightSeverity;
import com.intellij.openapi.editor.Document;
import com.intellij.openapi.util.TextRange;
import com.intellij.openapi.vfs.VirtualFile;
import com.intellij.psi.PsiDocumentManager;
import com.intellij.psi.PsiFile;
import java.util.List;

/**
 * The problems of a policy, in the editor: what {@code kmipkit policy validate} says of the
 * file as last saved. Nothing runs in a project that is not trusted.
 */
public final class PolicyAnnotator extends ExternalAnnotator<String, List<Tool.Problem>> {
    @Override
    public String collectInformation(PsiFile file) {
        VirtualFile virtual = file.getVirtualFile();
        if (virtual == null || !virtual.isInLocalFileSystem() || !Validation.allowed(file.getProject())
            || !Tool.isPolicyFile(virtual.getName(), file.getViewProvider().getContents())) {
            return null;
        }
        return virtual.getPath();
    }

    @Override
    public List<Tool.Problem> doAnnotate(String path) {
        try {
            return Validation.run(path);
        } catch (RuntimeException e) {
            // Said by the action, which is asked; here it would be said at every keystroke.
            return List.of();
        }
    }

    @Override
    public void apply(PsiFile file, List<Tool.Problem> problems, AnnotationHolder holder) {
        Document document = PsiDocumentManager.getInstance(file.getProject()).getDocument(file);
        if (document == null) {
            return;
        }
        for (Tool.Problem problem : problems) {
            int line = Math.min(problem.line(), Math.max(document.getLineCount() - 1, 0));
            int start = Math.min(document.getLineStartOffset(line) + problem.column(), document.getLineEndOffset(line));
            int end = Math.max(document.getLineEndOffset(line), start);
            holder.newAnnotation(HighlightSeverity.ERROR, problem.message()).range(new TextRange(start, end)).create();
        }
    }
}
