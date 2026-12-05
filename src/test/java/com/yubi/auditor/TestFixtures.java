package com.yubi.auditor;

import com.yubi.auditor.engine.AgentCircuitBreaker;
import com.yubi.auditor.engine.AuditEngine;
import com.yubi.auditor.engine.AuditLedger;
import com.yubi.auditor.engine.PolicyStore;
import com.yubi.auditor.engine.Tier2Classifier;
import com.yubi.auditor.engine.Tier2Classifier.SemanticClassifier;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.CallType;
import com.yubi.auditor.model.Speaker;
import com.yubi.auditor.model.Utterance;

import java.time.OffsetDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.List;

public final class TestFixtures {

    public static final ZoneOffset IST = ZoneOffset.ofHoursMinutes(5, 30);

    public record Turn(String speaker, String text) {
    }

    public static final List<Turn> OPENING = List.of(
            new Turn("agent", "hello, this is Priya from Asteria Bank. this call is recorded for quality and training purposes"),
            new Turn("customer", "hi"),
            new Turn("agent", "may I have your registered date of birth to verify your identity"),
            new Turn("customer", "my date of birth is 3 march 1990"),
            new Turn("agent", "thank you for verifying")
    );

    private static volatile SemanticClassifier cachedClassifier;
    private static volatile PolicyStore cachedStore;

    private TestFixtures() {
    }

    public static SemanticClassifier sharedClassifier() {
        if (cachedClassifier == null) {
            synchronized (TestFixtures.class) {
                if (cachedClassifier == null) {
                    cachedClassifier = Tier2Classifier.loadOrTrain();
                }
            }
        }
        return cachedClassifier;
    }

    public static PolicyStore sharedStore() {
        if (cachedStore == null) {
            synchronized (TestFixtures.class) {
                if (cachedStore == null) {
                    cachedStore = PolicyStore.defaultStore(null);
                }
            }
        }
        return cachedStore;
    }

    public static AuditEngine newEngine() {
        return new AuditEngine(
                sharedStore(),
                sharedClassifier(),
                new AuditLedger(),
                new AgentCircuitBreaker(1_000_000, 1_000_000, 1, 1)
        );
    }

    public static AuditEngine newRulesEngine() {
        return new AuditEngine(
                sharedStore(),
                null,
                new AuditLedger(),
                new AgentCircuitBreaker(1_000_000, 1_000_000, 1, 1)
        );
    }

    public static CallTranscript makeCall(List<Turn> turns) {
        return makeCall(turns, "personal_loan", "sales", null, "t-1", "agent-t");
    }

    public static CallTranscript makeCall(
            List<Turn> turns,
            String product,
            String callType,
            OffsetDateTime startedAt,
            String callId,
            String agentId
    ) {
        List<Utterance> utts = new ArrayList<>(turns.size());
        for (int i = 0; i < turns.size(); i++) {
            Turn t = turns.get(i);
            utts.add(new Utterance(i, Speaker.fromValue(t.speaker()), t.text(), i * 1_000L));
        }
        return CallTranscript.validated(
                callId,
                agentId,
                product,
                CallType.fromValue(callType),
                startedAt != null ? startedAt : OffsetDateTime.of(2026, 12, 1, 11, 0, 0, 0, IST),
                utts
        );
    }

    public static List<Turn> withOpening(Turn... extra) {
        List<Turn> out = new ArrayList<>(OPENING.size() + extra.length);
        out.addAll(OPENING);
        out.addAll(List.of(extra));
        return out;
    }
}
