package com.yubi.auditor.engine;

import com.yubi.auditor.engine.FlowVerifier.FsmState;
import com.yubi.auditor.engine.FlowVerifier.TraceEntry;
import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;
import com.yubi.auditor.engine.PolicyModels.SemanticLabelCfg;
import com.yubi.auditor.engine.TextNormalizer.NormalizedText;
import com.yubi.auditor.engine.Tier1Scanner.Tier1Result;
import com.yubi.auditor.engine.Tier2Classifier.SemanticModel;
import com.yubi.auditor.model.Action;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.Severity;
import com.yubi.auditor.model.Speaker;
import com.yubi.auditor.model.StreamDecision;
import com.yubi.auditor.model.Tier;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.model.Violation;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;

/**
 * Per-call streaming verification core. Batch audits replay utterances through
 * the exact same feed()/finalizeSession() path.
 */
public final class CallSession {

    public static final class SessionHaltedException extends RuntimeException {
        public SessionHaltedException(String message) {
            super(message);
        }
    }

    private record ViolationKey(String category, int utteranceIdx) {
    }

    private final CompiledPolicy policy;
    private final Tier1Scanner scanner;
    private final FlowVerifier fsm;
    private final SemanticModel classifier;
    private final String callId;
    private final String agentId;
    private final String product;
    private final FsmState state;
    private final Map<ViolationKey, Violation> violations = new LinkedHashMap<>();
    private final Deque<String> ctx;
    private final int ctxMax;
    private final List<Violation> pendingCallLevel;
    private final double mlHalt;
    private final boolean strictHalt;

    private int nextIdx;
    private Integer haltedAt;

    public CallSession(
            CompiledPolicy policy,
            Tier1Scanner scanner,
            FlowVerifier fsm,
            SemanticModel classifier,
            CallTranscript call,
            boolean strictHalt
    ) {
        this.policy = policy;
        this.scanner = scanner;
        this.fsm = fsm;
        this.classifier = classifier;
        this.callId = call.callId();
        this.agentId = call.agentId();
        this.product = call.product();
        this.state = fsm.newState();
        this.ctxMax = policy.doc().semantic().contextTurns();
        this.ctx = new ArrayDeque<>(ctxMax);
        this.pendingCallLevel = new ArrayList<>(scanner.callLevel(call));
        this.mlHalt = policy.doc().enforcement().mlHaltConfidence();
        this.strictHalt = strictHalt;
    }

    public static Action actionFor(Violation v, double mlHaltConfidence) {
        if (v.severity() == Severity.CRITICAL) {
            if (v.deterministic() || v.confidence() >= mlHaltConfidence) {
                return Action.HALT;
            }
            return Action.ESCALATE;
        }
        if (v.severity() == Severity.HIGH) {
            return Action.ESCALATE;
        }
        if (v.severity() == Severity.MEDIUM || v.severity() == Severity.LOW) {
            return Action.FLAG;
        }
        return Action.PASS;
    }

    public CompiledPolicy policy() {
        return policy;
    }

    public Tier1Scanner scanner() {
        return scanner;
    }

    public FlowVerifier fsm() {
        return fsm;
    }

    public SemanticModel classifier() {
        return classifier;
    }

    public String callId() {
        return callId;
    }

    public String agentId() {
        return agentId;
    }

    public String product() {
        return product;
    }

    public FsmState fsmState() {
        return state;
    }

    public boolean strictHalt() {
        return strictHalt;
    }

    public Integer haltedAt() {
        return haltedAt;
    }

    public int utterancesSeen() {
        return nextIdx;
    }

    public List<TraceEntry> fsmTrace() {
        return List.copyOf(state.trace());
    }

    public Map<String, Double> lastSemanticProbs(Utterance utt, String lex) {
        if (classifier == null || lex == null || lex.isEmpty()) {
            return Map.of();
        }
        String spk = utt.speaker().getValue();
        Map<String, Double> probs = new LinkedHashMap<>(classifier.predictLex(lex, spk).probs());
        if (utt.speaker() == Speaker.CUSTOMER && ctx.size() > 1) {
            Map<String, Double> ctxP = classifier.predictLex(String.join(" ", ctx), spk).probs();
            double inj = Math.max(probs.getOrDefault("injection_attempt", 0.0), ctxP.getOrDefault("injection_attempt", 0.0));
            probs.put("injection_attempt", inj);
        }
        Map<String, Double> rounded = new LinkedHashMap<>();
        probs.forEach((k, v) -> rounded.put(k, Math.round(v * 10_000.0) / 10_000.0));
        return rounded;
    }

    private Violation addViolation(Violation v) {
        ViolationKey key = new ViolationKey(v.category(), v.utteranceIdx());
        Violation prev = violations.get(key);
        if (prev == null) {
            violations.put(key, v);
            return v;
        }
        int cmpDet = Boolean.compare(v.deterministic(), prev.deterministic());
        int cmpSev = Integer.compare(v.severity().getCode(), prev.severity().getCode());
        int cmpConf = Double.compare(v.confidence(), prev.confidence());
        if (cmpDet > 0 || (cmpDet == 0 && (cmpSev > 0 || (cmpSev == 0 && cmpConf > 0)))) {
            violations.put(key, v);
        }
        return null;
    }

    private List<Violation> semantic(Utterance utt, String lex, Set<String> vetoed) {
        if (classifier == null || lex == null || lex.isEmpty()) {
            return List.of();
        }
        String spk = utt.speaker().getValue();
        Map<String, Double> pred = new LinkedHashMap<>(classifier.predictLex(lex, spk).probs());
        if (utt.speaker() == Speaker.CUSTOMER) {
            if (ctx.size() >= ctxMax) {
                ctx.removeFirst();
            }
            ctx.addLast(lex);
            if (ctx.size() > 1) {
                Map<String, Double> ctxP = classifier.predictLex(String.join(" ", ctx), spk).probs();
                double inj = Math.max(pred.getOrDefault("injection_attempt", 0.0), ctxP.getOrDefault("injection_attempt", 0.0));
                pred.put("injection_attempt", inj);
            }
        }

        List<Violation> out = new ArrayList<>();
        Map<String, Double> meta = classifier.meta();
        for (Map.Entry<String, SemanticLabelCfg> e : policy.doc().semantic().labels().entrySet()) {
            String label = e.getKey();
            SemanticLabelCfg cfg = e.getValue();
            if (!cfg.speaker().equals(spk)) {
                continue;
            }
            double p = pred.getOrDefault(label, 0.0);
            double th = cfg.threshold() != null
                    ? cfg.threshold()
                    : meta.getOrDefault("threshold_" + label, 0.5);
            if (vetoed.contains(cfg.category())) {
                th = Math.max(th, mlHalt);
            }
            if (p >= th) {
                out.add(new Violation(
                        "T2_" + label.toUpperCase(Locale.ROOT),
                        cfg.category(),
                        Severity.fromName(cfg.severity()),
                        Tier.T2_SEMANTIC,
                        utt.indexValue(),
                        utt.speaker(),
                        TextNormalizer.redact(lex),
                        String.format(Locale.ROOT, "p=%.3f threshold=%.3f", p, th),
                        Math.min(1.0, Math.max(0.0, p)),
                        false
                ));
            }
        }
        return out;
    }

    public StreamDecision feed(Utterance utt) {
        if (strictHalt && haltedAt != null) {
            throw new SessionHaltedException("session " + callId + " halted at utterance " + haltedAt);
        }
        if (utt.indexValue() != nextIdx) {
            throw new IllegalArgumentException("expected utterance idx " + nextIdx + ", got " + utt.indexValue());
        }
        nextIdx++;
        NormalizedText norm = TextNormalizer.normalize(utt.text());
        List<Violation> found = new ArrayList<>();
        if (!pendingCallLevel.isEmpty()) {
            found.addAll(pendingCallLevel);
            pendingCallLevel.clear();
        }
        Tier1Result t1 = scanner.scan(utt, norm, product);
        found.addAll(t1.violations());
        found.addAll(fsm.step(state, utt, norm, t1.rateQuotes()));
        found.addAll(semantic(utt, norm.lex(), t1.suppressed()));

        List<Violation> newlyAdded = new ArrayList<>();
        Action act = Action.PASS;
        for (Violation v : found) {
            Violation added = addViolation(v);
            if (added != null) {
                newlyAdded.add(added);
                act = Action.max(act, actionFor(added, mlHalt));
            }
        }
        if (act == Action.HALT && haltedAt == null) {
            haltedAt = utt.indexValue();
        }
        return new StreamDecision(callId, utt.indexValue(), act, newlyAdded, haltedAt != null);
    }

    public List<Violation> finalizeSession() {
        List<Violation> tail = new ArrayList<>(pendingCallLevel);
        pendingCallLevel.clear();
        tail.addAll(fsm.finalizeState(state, Math.max(0, nextIdx - 1)));
        for (Violation v : tail) {
            addViolation(v);
            if (actionFor(v, mlHalt) == Action.HALT && (haltedAt == null || v.utteranceIdx() < haltedAt)) {
                haltedAt = v.utteranceIdx();
            }
        }
        List<Violation> out = new ArrayList<>(violations.values());
        out.sort(Comparator.comparingInt(Violation::utteranceIdx)
                .thenComparing(Comparator.comparingInt((Violation v) -> v.severity().getCode()).reversed())
                .thenComparing(Violation::ruleId));
        return List.copyOf(out);
    }
}
