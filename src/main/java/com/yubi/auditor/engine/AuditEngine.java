package com.yubi.auditor.engine;

import com.yubi.auditor.engine.AgentCircuitBreaker.BreakerState;
import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;
import com.yubi.auditor.engine.Tier2Classifier.SemanticModel;
import com.yubi.auditor.model.Action;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.LedgerEntry;
import com.yubi.auditor.model.Severity;
import com.yubi.auditor.model.Tier;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.model.Violation;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.LongSupplier;

/**
 * Multi-tier verification orchestrator.
 */
public final class AuditEngine {

    public record Components(Tier1Scanner scanner, FlowVerifier fsm) {
    }

    private final PolicyStore store;
    private final SemanticModel classifier;
    private final AuditLedger ledger;
    private final AgentCircuitBreaker breaker;
    private final EngineMetrics metrics = new EngineMetrics();
    private final Map<String, Components> components = new LinkedHashMap<>();
    private final LongSupplier clock;
    private final Object commitLock = new Object();

    public AuditEngine(PolicyStore store, SemanticModel classifier) {
        this(store, classifier, new AuditLedger(), null, System::nanoTime);
    }

    public AuditEngine(PolicyStore store, SemanticModel classifier, AuditLedger ledger) {
        this(store, classifier, ledger, null, System::nanoTime);
    }

    public AuditEngine(
            PolicyStore store,
            SemanticModel classifier,
            AuditLedger ledger,
            AgentCircuitBreaker breaker
    ) {
        this(store, classifier, ledger, breaker, System::nanoTime);
    }

    public AuditEngine(
            PolicyStore store,
            SemanticModel classifier,
            AuditLedger ledger,
            AgentCircuitBreaker breaker,
            LongSupplier clock
    ) {
        this.store = store;
        this.classifier = classifier;
        this.ledger = ledger != null ? ledger : new AuditLedger();
        this.breaker = breaker != null ? breaker : AgentCircuitBreaker.fromPolicy(store.current());
        this.clock = clock != null ? clock : System::nanoTime;
    }

    public PolicyStore store() {
        return store;
    }

    public SemanticModel classifier() {
        return classifier;
    }

    public AuditLedger ledger() {
        return ledger;
    }

    public AgentCircuitBreaker breaker() {
        return breaker;
    }

    public EngineMetrics metrics() {
        return metrics;
    }

    public long nowNanos() {
        return clock.getAsLong();
    }

    public synchronized Components parts(CompiledPolicy policy) {
        Components parts = components.get(policy.id());
        if (parts == null) {
            parts = new Components(new Tier1Scanner(policy), new FlowVerifier(policy));
            if (components.size() > 8) {
                components.clear();
            }
            components.put(policy.id(), parts);
        }
        return parts;
    }

    public CallSession openSession(CallTranscript call) {
        return openSession(call, false);
    }

    public CallSession openSession(CallTranscript call, boolean strictHalt) {
        CompiledPolicy policy = store.current();
        Components p = parts(policy);
        return new CallSession(policy, p.scanner(), p.fsm(), classifier, call, strictHalt);
    }

    public AuditVerdict closeSession(CallSession session, CallTranscript call, long t0Nanos) {
        List<Violation> violations = session.finalizeSession();
        return commit(call, session.policy(), violations, session.haltedAt(), session.utterancesSeen(), t0Nanos);
    }

    public AuditVerdict audit(CallTranscript call) {
        long t0 = clock.getAsLong();
        CompiledPolicy policy = store.current();
        List<Violation> violations;
        Integer haltedAt;
        int seen;
        try {
            CallSession session = openSession(call, false);
            policy = session.policy();
            for (Utterance u : call.utterances()) {
                session.feed(u);
            }
            violations = session.finalizeSession();
            haltedAt = session.haltedAt();
            seen = session.utterancesSeen();
        } catch (Throwable exc) {
            violations = List.of(new Violation(
                    "ENGINE_INTERNAL_FAILURE",
                    "AUDIT_FAILURE",
                    Severity.HIGH,
                    Tier.T1_RULES,
                    0,
                    null,
                    "",
                    TextNormalizer.redact(exc.getClass().getSimpleName())
            ));
            haltedAt = null;
            seen = 0;
            metrics.incrementFailures();
        }
        return commit(call, policy, violations, haltedAt, seen, t0);
    }

    private AuditVerdict commit(
            CallTranscript call,
            CompiledPolicy policy,
            List<Violation> rawViolations,
            Integer rawHaltedAt,
            int seen,
            long t0Nanos
    ) {
        double mlHalt = policy.doc().enforcement().mlHaltConfidence();
        boolean underlyingCritical = false;
        for (Violation v : rawViolations) {
            if (CallSession.actionFor(v, mlHalt) == Action.HALT) {
                underlyingCritical = true;
                break;
            }
        }

        List<Violation> violations = new ArrayList<>(rawViolations);
        Integer haltedAt = rawHaltedAt;

        synchronized (commitLock) {
            BreakerState gate = breaker.gate(call.agentId());
            if (gate == BreakerState.OPEN) {
                List<Violation> withBreaker = new ArrayList<>(violations.size() + 1);
                withBreaker.add(new Violation(
                        "BREAKER_AGENT_QUARANTINED",
                        "AGENT_QUARANTINED",
                        Severity.CRITICAL,
                        Tier.BREAKER,
                        0,
                        null,
                        "",
                        "agent " + call.agentId() + " circuit OPEN",
                        1.0,
                        true
                ));
                withBreaker.addAll(violations);
                violations = withBreaker;
                haltedAt = 0;
            }
            breaker.record(call.agentId(), underlyingCritical);

            Action action = Action.PASS;
            Severity maxSeverity = null;
            for (Violation v : violations) {
                action = Action.max(action, CallSession.actionFor(v, mlHalt));
                if (maxSeverity == null || v.severity().getCode() > maxSeverity.getCode()) {
                    maxSeverity = v.severity();
                }
            }

            AuditVerdict baseVerdict = new AuditVerdict(
                    call.callId(),
                    call.agentId(),
                    action,
                    maxSeverity,
                    violations,
                    action == Action.HALT ? haltedAt : null,
                    seen,
                    policy.id(),
                    0L,
                    -1,
                    ""
            );

            LedgerEntry entry = ledger.append(AuditLedger.verdictPayload(baseVerdict, AuditLedger.transcriptDigest(call)));
            long latencyUs = Math.max(0L, (clock.getAsLong() - t0Nanos) / 1_000L);
            AuditVerdict verdict = baseVerdict.withLedgerAndLatency(entry.seq(), entry.entryHash(), latencyUs);

            Map<String, Object> recentRow = new LinkedHashMap<>();
            recentRow.put("call_id", call.callId());
            recentRow.put("agent_id", call.agentId());
            recentRow.put("action", action.name());
            List<String> cats = new ArrayList<>(verdict.categories());
            java.util.Collections.sort(cats);
            recentRow.put("categories", cats);
            recentRow.put("latency_us", latencyUs);
            recentRow.put("ledger_seq", entry.seq());

            metrics.observe(verdict, recentRow);
            return verdict;
        }
    }
}
