package io.github.kmipkit.agility;

/**
 * Something that is not as it should be after a {@link Guard#rotate},
 * although the new key was made.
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
         * first, or the server does not move names.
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
                default -> OTHER;
            };
        }
    }
}
