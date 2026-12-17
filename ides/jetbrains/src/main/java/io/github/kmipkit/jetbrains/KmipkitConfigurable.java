package io.github.kmipkit.jetbrains;

import com.intellij.openapi.options.Configurable;
import java.awt.BorderLayout;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;

/** Settings | Tools | KMIPKit: the path of the tool. */
public final class KmipkitConfigurable implements Configurable {
    private JTextField path;

    @Override
    public String getDisplayName() {
        return "KMIPKit";
    }

    @Override
    public JComponent createComponent() {
        path = new JTextField(KmipkitSettings.get().toolPath());
        JPanel panel = new JPanel(new BorderLayout(8, 0));
        panel.add(new JLabel("The tool kmipkit (its name on the PATH, or its full path):"), BorderLayout.WEST);
        panel.add(path, BorderLayout.CENTER);
        JPanel top = new JPanel(new BorderLayout());
        top.add(panel, BorderLayout.NORTH);
        return top;
    }

    @Override
    public boolean isModified() {
        return path != null && !path.getText().trim().equals(KmipkitSettings.get().toolPath());
    }

    @Override
    public void apply() {
        KmipkitSettings.get().getState().toolPath = path.getText().trim();
    }

    @Override
    public void reset() {
        if (path != null) {
            path.setText(KmipkitSettings.get().toolPath());
        }
    }
}
