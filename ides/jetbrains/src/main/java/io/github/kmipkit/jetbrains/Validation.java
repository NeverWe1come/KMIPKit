package io.github.kmipkit.jetbrains;

import com.intellij.execution.configurations.GeneralCommandLine;
import com.intellij.execution.process.CapturingProcessHandler;
import com.intellij.execution.process.ProcessOutput;
import com.intellij.ide.trustedProjects.TrustedProjects;
import com.intellij.openapi.project.Project;
import java.util.List;

/** Runs {@code kmipkit policy validate FILE --json}, only in a trusted project. */
final class Validation {
    private Validation() {}

    static boolean allowed(Project project) {
        return project != null && TrustedProjects.isProjectTrusted(project);
    }

    /**
     * The problems of the policy saved at {@code path}.
     *
     * @throws IllegalStateException with what to tell the user, when the tool did not run
     *     or failed
     */
    static List<Tool.Problem> run(String path) {
        GeneralCommandLine command = new GeneralCommandLine(Tool.validate(KmipkitSettings.get().toolPath(), path))
            // Never the folder of the file: Windows may look there for the program before the PATH.
            .withWorkDirectory(System.getProperty("user.home"));
        ProcessOutput output;
        try {
            output = new CapturingProcessHandler(command).runProcess(30_000);
        } catch (Exception e) {
            throw new IllegalStateException("the tool " + KmipkitSettings.get().toolPath()
                + " could not be run (Settings | Tools | KMIPKit): " + e.getMessage(), e);
        }
        // 0: valid, 3: problems found; anything else is the tool's error.
        if (output.isTimeout() || (output.getExitCode() != 0 && output.getExitCode() != 3)) {
            throw new IllegalStateException("kmipkit failed: " + output.getStderr().trim());
        }
        return Tool.problems(output.getStdout(), path);
    }
}
