package io.github.kmipkit.jetbrains;

import com.intellij.openapi.application.ApplicationManager;
import com.intellij.openapi.components.PersistentStateComponent;
import com.intellij.openapi.components.Service;
import com.intellij.openapi.components.State;
import com.intellij.openapi.components.Storage;

/** The settings of the IDE (not of a project, so that a project cannot set the tool). */
@Service
@State(name = "KMIPKit", storages = @Storage("kmipkit.xml"))
public final class KmipkitSettings implements PersistentStateComponent<KmipkitSettings.State> {
    /** What is stored. */
    public static final class State {
        /** The tool: its name on the PATH, or its full path. */
        public String toolPath = "kmipkit";
    }

    private State state = new State();

    public static KmipkitSettings get() {
        return ApplicationManager.getApplication().getService(KmipkitSettings.class);
    }

    public String toolPath() {
        return state.toolPath == null || state.toolPath.isBlank() ? "kmipkit" : state.toolPath.trim();
    }

    @Override
    public State getState() {
        return state;
    }

    @Override
    public void loadState(State loaded) {
        state = loaded;
    }
}
