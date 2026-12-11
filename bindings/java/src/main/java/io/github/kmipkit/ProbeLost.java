package io.github.kmipkit;

import java.util.List;

/**
 * Objects that may be on the server although the {@link Probe} cannot say so:
 * the answer to the request that made them was lost, and the server does not
 * tell them from others.
 *
 * @param names the names they would have
 * @param why why it is not known
 */
public record ProbeLost(List<String> names, String why) {}
