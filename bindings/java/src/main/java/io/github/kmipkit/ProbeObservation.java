package io.github.kmipkit;

import java.util.List;

/**
 * Something the {@link Probe} saw of the server that no setting changes: what
 * it answers to a <em>Query Function</em>, whether it has an operation it
 * lists, which attributes it sends otherwise than KMIP defines them.
 *
 * @param subject what was looked at, by its name in KMIP:
 *     {@code Query Extension Map}
 * @param transport the way of talking to the server
 * @param version the version of KMIP of the messages
 * @param verdict what KMIP says of it
 * @param text what was seen, in one line
 * @param evidence the numbers of the requests that show it in the report
 */
public record ProbeObservation(String subject, ProbeTransport transport, KmipVersion version, ProbeVerdict verdict,
                               String text, List<Integer> evidence) {}
