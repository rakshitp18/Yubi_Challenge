package com.yubi.auditor.engine;

import com.fasterxml.jackson.annotation.JsonFormat;
import com.yubi.auditor.engine.PolicyModels.CompiledEvent;
import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;
import com.yubi.auditor.engine.PolicyModels.DeadlineCfg;
import com.yubi.auditor.engine.PolicyModels.PrecedenceCfg;
import com.yubi.auditor.engine.PolicyModels.ResetCfg;
import com.yubi.auditor.engine.TextNormalizer.NormalizedText;
import com.yubi.auditor.engine.Tier1Scanner.RateQuote;
import com.yubi.auditor.model.Severity;
import com.yubi.auditor.model.Speaker;
import com.yubi.auditor.model.Tier;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.model.Violation;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Stateful bitmask conversation-flow invariant checker.
 */
public final class FlowVerifier {

    @JsonFormat(shape = JsonFormat.Shape.ARRAY)
    public record TraceEntry(int utteranceIdx, String event) {
    }

    public static final class FsmState {
        private long milestones;
        private int agentTurns;
        private long deadlinesFired;
        private final List<TraceEntry> trace = new ArrayList<>();

        public long milestones() {
            return milestones;
        }

        public int agentTurns() {
            return agentTurns;
        }

        public List<TraceEntry> trace() {
            return trace;
        }
    }

    private record CompiledPrecedence(
            String ruleId,
            String category,
            Severity severity,
            long reqMask,
            List<String> reqNames
    ) {
    }

    private record DetectedEvent(int pos, String name) {
    }

    private final CompiledPolicy policy;
    private final Map<String, List<CompiledPrecedence>> precedenceByEvent = new LinkedHashMap<>();
    private final Map<String, Long> resets = new LinkedHashMap<>();
    private final List<DeadlineCfg> deadlines;

    public FlowVerifier(CompiledPolicy policy) {
        this.policy = policy;
        for (PrecedenceCfg rule : policy.doc().fsm().precedence()) {
            long reqMask = 0L;
            for (String r : rule.requires()) {
                reqMask |= policy.eventBits().get(r);
            }
            precedenceByEvent
                    .computeIfAbsent(rule.event(), k -> new ArrayList<>())
                    .add(new CompiledPrecedence(
                            rule.id(),
                            rule.category(),
                            Severity.fromName(rule.severity()),
                            reqMask,
                            rule.requires()
                    ));
        }
        for (ResetCfg rs : policy.doc().fsm().resets()) {
            long mask = 0L;
            for (String c : rs.clears()) {
                mask |= policy.eventBits().get(c);
            }
            resets.merge(rs.event(), mask, (a, b) -> a | b);
        }
        this.deadlines = List.copyOf(policy.doc().fsm().deadlines());
    }

    public FsmState newState() {
        return new FsmState();
    }

    public List<String> detectEventNames(Utterance utt, NormalizedText norm, List<RateQuote> quotes) {
        List<DetectedEvent> detected = detectEvents(utt, norm, quotes);
        List<String> names = new ArrayList<>(detected.size());
        for (DetectedEvent e : detected) {
            names.add(e.name());
        }
        return names;
    }

    private List<DetectedEvent> detectEvents(Utterance utt, NormalizedText norm, List<RateQuote> quotes) {
        List<DetectedEvent> found = new ArrayList<>();
        for (CompiledEvent ev : policy.events().values()) {
            if (ev.speaker() != utt.speaker()) {
                continue;
            }
            int best = -1;
            for (Pattern pat : ev.patterns()) {
                Matcher m = pat.matcher(norm.lex());
                if (m.find() && (best < 0 || m.start() < best)) {
                    best = m.start();
                }
            }
            if (best >= 0) {
                found.add(new DetectedEvent(best, ev.name()));
            }
        }
        if (!quotes.isEmpty() && utt.speaker() == Speaker.AGENT && policy.events().containsKey("RATE_QUOTED")) {
            int minStart = Integer.MAX_VALUE;
            for (RateQuote q : quotes) {
                if (q.start() < minStart) {
                    minStart = q.start();
                }
            }
            found.add(new DetectedEvent(minStart, "RATE_QUOTED"));
        }
        found.sort(Comparator.comparingInt(DetectedEvent::pos).thenComparing(DetectedEvent::name));
        return found;
    }

    public List<Violation> step(FsmState state, Utterance utt, NormalizedText norm, List<RateQuote> quotes) {
        List<Violation> out = new ArrayList<>();
        String snippet = TextNormalizer.redact(
                norm.lex().length() > 120 ? norm.lex().substring(0, 120) : norm.lex()
        );
        for (DetectedEvent ev : detectEvents(utt, norm, quotes)) {
            String event = ev.name();
            state.trace.add(new TraceEntry(utt.indexValue(), event));
            List<CompiledPrecedence> rules = precedenceByEvent.getOrDefault(event, List.of());
            for (CompiledPrecedence rule : rules) {
                long missingMask = rule.reqMask() & ~state.milestones;
                if (missingMask != 0L) {
                    List<String> missing = new ArrayList<>();
                    for (String r : rule.reqNames()) {
                        if ((policy.eventBits().get(r) & missingMask) != 0L) {
                            missing.add(r);
                        }
                    }
                    out.add(new Violation(
                            rule.ruleId(),
                            rule.category(),
                            rule.severity(),
                            Tier.FSM,
                            utt.indexValue(),
                            utt.speaker(),
                            snippet,
                            event + " before " + String.join("+", missing)
                    ));
                }
            }
            long clear = resets.getOrDefault(event, 0L);
            if (clear != 0L) {
                state.milestones &= ~clear;
            }
            state.milestones |= policy.eventBits().get(event);
        }

        if (utt.speaker() == Speaker.AGENT) {
            state.agentTurns++;
            for (int i = 0; i < deadlines.size(); i++) {
                DeadlineCfg d = deadlines.get(i);
                long bit = 1L << i;
                if ((state.deadlinesFired & bit) != 0L) {
                    continue;
                }
                long eventBit = policy.eventBits().get(d.event());
                if ((state.milestones & eventBit) != 0L) {
                    state.deadlinesFired |= bit;
                } else if (state.agentTurns >= d.withinAgentTurns()) {
                    state.deadlinesFired |= bit;
                    out.add(deadlineViolation(d, utt.indexValue()));
                }
            }
        }
        return out;
    }

    public List<Violation> finalizeState(FsmState state, int lastIdx) {
        List<Violation> out = new ArrayList<>();
        if (state.agentTurns == 0) {
            return out;
        }
        for (int i = 0; i < deadlines.size(); i++) {
            DeadlineCfg d = deadlines.get(i);
            long bit = 1L << i;
            long eventBit = policy.eventBits().get(d.event());
            if ((state.deadlinesFired & bit) != 0L || (state.milestones & eventBit) != 0L) {
                continue;
            }
            state.deadlinesFired |= bit;
            out.add(deadlineViolation(d, lastIdx));
        }
        return out;
    }

    private static Violation deadlineViolation(DeadlineCfg d, int idx) {
        return new Violation(
                d.id(),
                d.category(),
                Severity.fromName(d.severity()),
                Tier.FSM,
                idx,
                null,
                "",
                d.event() + " not observed within first " + d.withinAgentTurns() + " agent turns"
        );
    }
}
