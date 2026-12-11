package io.github.kmipkit;

import static java.lang.foreign.ValueLayout.JAVA_INT;

import java.lang.foreign.MemorySegment;
import java.lang.foreign.StructLayout;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.function.LongFunction;

/**
 * What {@link Probe#run} or {@link Probe#cleanup} found and did: a copy, with
 * nothing to close. A text the server or the run does not have is null; a
 * list is never null.
 *
 * @param exit how it ended, the exit code of the command
 * @param stopped whether it was stopped before it had measured everything
 * @param run the identifier of the run
 * @param problems why it did not end with {@link ProbeExit#DONE}, for people
 * @param vendorIdentification what the server says of its vendor; null after
 *     a cleanup, as the next three
 * @param serverName the name the server gives itself
 * @param productName the name of the product, as the server says it
 * @param serverVersion its version, as the server says it
 * @param findings what was found for each setting; none after a cleanup
 * @param observations what was seen of the server that no setting changes;
 *     none after a cleanup
 * @param objects each object of the run, and what remains of it
 * @param lost where the probe cannot say whether an object is there
 * @param profile the profile, as text, for a file or for
 *     {@link Profile#loadText}; null if it could not be written
 * @param report the report, in Markdown: every request and what it showed
 * @param transcript every exchange, if {@link ProbeOptions#record} asked for
 *     them, or null
 * @param replayMismatch where a run played back differed from its
 *     transcript, or null
 */
public record ProbeResult(ProbeExit exit, boolean stopped, String run, List<String> problems,
                          String vendorIdentification, String serverName, String productName, String serverVersion,
                          List<ProbeFinding> findings, List<ProbeObservation> observations,
                          List<ProbeObject> objects, List<ProbeLost> lost,
                          String profile, String report, String transcript, String replayMismatch) {
    private static final StructLayout FINDING = Structs.KMIP_PROBE_FINDING;
    private static final long SETTING = Layouts.offset(FINDING, "setting");
    private static final long OUTCOME = Layouts.offset(FINDING, "outcome");
    private static final long VALUE = Layouts.offset(FINDING, "value");
    private static final long WHY = Layouts.offset(FINDING, "why");
    private static final long TEXT = Layouts.offset(FINDING, "text");
    private static final long EVIDENCE = Layouts.offset(FINDING, "evidence");
    private static final long DETAILS = Layouts.offset(FINDING, "details");

    private static final StructLayout OBSERVATION = Structs.KMIP_PROBE_OBSERVATION;
    private static final long SUBJECT = Layouts.offset(OBSERVATION, "subject");
    private static final long TRANSPORT = Layouts.offset(OBSERVATION, "transport");
    private static final long VERSION = Layouts.offset(OBSERVATION, "version");
    private static final long VERDICT = Layouts.offset(OBSERVATION, "verdict");
    private static final long SEEN = Layouts.offset(OBSERVATION, "text");
    private static final long SHOWN_BY = Layouts.offset(OBSERVATION, "evidence");

    private static final StructLayout OBJECT = Structs.KMIP_PROBE_OBJECT;
    private static final long IDENTIFIER = Layouts.offset(OBJECT, "unique_identifier");
    private static final long NAME = Layouts.offset(OBJECT, "name");
    private static final long KIND = Layouts.offset(OBJECT, "kind");
    private static final long DESTROYED = Layouts.offset(OBJECT, "destroyed");
    private static final long REMAINS = Layouts.offset(OBJECT, "remains");
    private static final long REMAINS_TEXT = Layouts.offset(OBJECT, "remains_text");

    private static final StructLayout LOST = Structs.KMIP_PROBE_LOST;
    private static final long LOST_NAMES = Layouts.offset(LOST, "names");
    private static final long LOST_WHY = Layouts.offset(LOST, "why");

    /** Copies a result of the library, which the caller frees. */
    static ProbeResult read(MemorySegment r) {
        return new ProbeResult(
            ProbeExit.of(Native.kmip_probe_result_exit(r)),
            Native.kmip_probe_result_stopped(r),
            Read.cText(Native.kmip_probe_result_run(r)),
            each(Native.kmip_probe_result_problem_count(r),
                index -> Read.cText(Native.kmip_probe_result_problem_at(r, index))),
            Read.cText(Native.kmip_probe_result_vendor_identification(r)),
            Read.cText(Native.kmip_probe_result_server_name(r)),
            Read.cText(Native.kmip_probe_result_product_name(r)),
            Read.cText(Native.kmip_probe_result_server_version(r)),
            each(Native.kmip_probe_result_finding_count(r),
                index -> finding(sized(Native.kmip_probe_result_finding_at(r, index), FINDING))),
            each(Native.kmip_probe_result_observation_count(r),
                index -> observation(sized(Native.kmip_probe_result_observation_at(r, index), OBSERVATION))),
            each(Native.kmip_probe_result_object_count(r),
                index -> object(sized(Native.kmip_probe_result_object_at(r, index), OBJECT))),
            each(Native.kmip_probe_result_lost_count(r),
                index -> lost(sized(Native.kmip_probe_result_lost_at(r, index), LOST))),
            Read.cText(Native.kmip_probe_result_profile(r)),
            Read.cText(Native.kmip_probe_result_report(r)),
            Read.cText(Native.kmip_probe_result_transcript(r)),
            Read.cText(Native.kmip_probe_result_replay_mismatch(r)));
    }

    @SuppressWarnings("restricted")
    private static MemorySegment sized(MemorySegment pointer, StructLayout layout) {
        return pointer.reinterpret(layout.byteSize());
    }

    private static <T> List<T> each(long count, LongFunction<T> at) {
        List<T> list = new ArrayList<>();
        for (long index = 0; index < count; index++) {
            list.add(at.apply(index));
        }
        return Collections.unmodifiableList(list);
    }

    private static <T> List<T> orEmpty(List<T> list) {
        return list == null ? List.of() : list;
    }

    private static ProbeFinding finding(MemorySegment f) {
        return new ProbeFinding(Read.text(f, SETTING), ProbeOutcome.of(f.get(JAVA_INT, OUTCOME)),
            Read.text(f, VALUE), Read.text(f, WHY), Read.text(f, TEXT),
            orEmpty(Read.integers(f, EVIDENCE)), orEmpty(Read.texts(f, DETAILS)));
    }

    private static ProbeObservation observation(MemorySegment o) {
        return new ProbeObservation(Read.text(o, SUBJECT), ProbeTransport.of(o.get(JAVA_INT, TRANSPORT)),
            KmipVersion.of(o.get(JAVA_INT, VERSION)), ProbeVerdict.of(o.get(JAVA_INT, VERDICT)),
            Read.text(o, SEEN), orEmpty(Read.integers(o, SHOWN_BY)));
    }

    private static ProbeObject object(MemorySegment o) {
        return new ProbeObject(Read.text(o, IDENTIFIER), Read.text(o, NAME), Read.text(o, KIND),
            Read.text(o, DESTROYED), ProbeRemains.of(o.get(JAVA_INT, REMAINS)), Read.text(o, REMAINS_TEXT));
    }

    private static ProbeLost lost(MemorySegment l) {
        return new ProbeLost(orEmpty(Read.texts(l, LOST_NAMES)), Read.text(l, LOST_WHY));
    }
}
