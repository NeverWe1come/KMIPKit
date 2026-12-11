package io.github.kmipkit;

import java.util.List;

/**
 * What the {@link Probe} found for one setting.
 *
 * @param setting the setting, by its name in a profile: {@code mask_names}
 * @param outcome what was found
 * @param value the value the server needs, by its name in a profile
 *     ({@link ProbeOutcome#NEEDS}), or null
 * @param why the reason ({@link ProbeOutcome#NOT_PROBED},
 *     {@link ProbeOutcome#CONFLICT}), or null
 * @param text the outcome in the words of the report
 * @param evidence the numbers of the requests that show it in the report
 * @param details what was found on each transport and version
 */
public record ProbeFinding(String setting, ProbeOutcome outcome, String value, String why, String text,
                           List<Integer> evidence, List<String> details) {}
