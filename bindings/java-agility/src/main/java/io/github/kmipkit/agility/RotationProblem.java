package io.github.kmipkit.agility;

/**
 * Something that is not as it should be after a {@link Guard#rotate}
 * or a {@link Guard#migrate}, although the new key was made.
 *
 * @param kind what it is, for a program to decide by
 * @param message the same in words, with the identifier of the key; text of
 *     a server: escape its control characters before a terminal sees it
 */
public record RotationProblem(Kind kind, String message) {
    /** What a problem is. */
    public enum Kind {
        /**
         * A new key does not have the name: another program rotated the key
         * first, or the server does not move names. A migration that
         * stopped before its end always has it: call it again.
         */
        NAME_NOT_MOVED,
        /** A new key is not <em>Active</em>, and does not wait for an <em>Offset</em>. */
        NOT_ACTIVE,
        /** A date of a new key ends its use, or will before its next rotation. */
        DATES,
        /**
         * With an <em>Offset</em>, a replaced key was not left
         * <em>Active</em>: no key protects data until it passes.
         */
        REPLACED_NOT_ACTIVE,
        /** A new key does not have the mark of the policies in force. */
        NOT_MARKED,
        /** Something could not be read, so it is not known to be right. */
        UNREAD,
        /**
         * The server made a key that is not what the recipe says, or
         * answered with the one to replace. A rotation neither activates nor
         * marks it; a migration does not move the name to it.
         */
        NOT_AS_RECIPE,
        /**
         * Of a migration: the links between the two keys could not be
         * written, or one has another: another program replaces the key too.
         * The name was not moved.
         */
        NOT_LINKED,
        /** Of a migration: the replaced key has other names, which lead to it. */
        OTHER_NAMES,
        /** A kind of a newer library that this package does not know. */
        OTHER;

        static Kind of(String word) {
            return switch (word) {
                case "name not moved" -> NAME_NOT_MOVED;
                case "not active" -> NOT_ACTIVE;
                case "dates" -> DATES;
                case "replaced not active" -> REPLACED_NOT_ACTIVE;
                case "not marked" -> NOT_MARKED;
                case "unread" -> UNREAD;
                case "not as recipe" -> NOT_AS_RECIPE;
                case "not linked" -> NOT_LINKED;
                case "other names" -> OTHER_NAMES;
                default -> OTHER;
            };
        }
    }
}
