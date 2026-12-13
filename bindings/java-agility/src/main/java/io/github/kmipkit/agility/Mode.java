package io.github.kmipkit.agility;

/** What a guard does with what its policies find. */
public enum Mode {
    /** Nothing: every request is sent as it is. */
    OFF,
    /** Only report: what would be refused or filled in is sent as it is, and told to the listener. */
    WARN,
    /** Refuse what the policies do not allow, and fill in what they say. */
    ENFORCE;

    static Mode of(int number) {
        return values()[number];
    }
}
