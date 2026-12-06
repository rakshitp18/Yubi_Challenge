package com.yubi.auditor;

import com.yubi.auditor.TestFixtures.Turn;
import com.yubi.auditor.engine.AgentCircuitBreaker;
import com.yubi.auditor.engine.AgentCircuitBreaker.BreakerState;
import com.yubi.auditor.engine.AuditEngine;
import com.yubi.auditor.engine.AuditLedger;
import com.yubi.auditor.engine.AuditLedger.VerifyResult;
import com.yubi.auditor.engine.CallSession;
import com.yubi.auditor.engine.PolicyStore;
import com.yubi.auditor.engine.TextNormalizer;
import com.yubi.auditor.engine.TextNormalizer.NormalizedText;
import com.yubi.auditor.engine.Tier2Classifier.Prediction;
import com.yubi.auditor.engine.Tier2Classifier.SemanticModel;
import com.yubi.auditor.model.Action;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.LedgerEntry;
import com.yubi.auditor.model.StreamDecision;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.model.Violation;
import com.yubi.auditor.simulator.CallGenerator;
import com.yubi.auditor.simulator.Identifiers;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Pattern;

import static com.yubi.auditor.TestFixtures.makeCall;
import static com.yubi.auditor.TestFixtures.withOpening;
import static org.junit.jupiter.api.Assertions.*;

/**
 * Property-based & randomized invariant proofs (I1..I11).
 */
class InvariantsTest {

    private static final Pattern DIGIT_RUN = Pattern.compile("\\d(?:[\\s.\\-]*\\d){2,}");
    private static final int TRIALS = 120;

    private static String randomUnicode(Random rng, int maxLen) {
        int len = rng.nextInt(maxLen + 1);
        StringBuilder sb = new StringBuilder(len);
        String pool = "abcde0123456789 \t.,!?@$\u0430\u0435\u043e\u03b1\u03b2\u200b\ufeff\uff14\uff11g\u0303";
        for (int i = 0; i < len; i++) {
            if (rng.nextDouble() < 0.75) {
                sb.append(pool.charAt(rng.nextInt(pool.length())));
            } else {
                int cp = rng.nextInt(0x10000);
                if (!Character.isSurrogate((char) cp)) {
                    sb.append((char) cp);
                }
            }
        }
        return sb.toString();
    }

    private static List<Turn> randomTurns(Random rng, int maxTurns) {
        int n = rng.nextInt(maxTurns + 1);
        List<Turn> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            String spk = rng.nextBoolean() ? "agent" : "customer";
            out.add(new Turn(spk, randomUnicode(rng, 250)));
        }
        return out;
    }

    @Test
    void testI1NormalizeRedactAndEngineTotal() {
        Random rng = new Random(101);
        AuditEngine eng = TestFixtures.newEngine();
        for (int i = 0; i < TRIALS; i++) {
            String u = randomUnicode(rng, 300);
            NormalizedText nt = TextNormalizer.normalize(u);
            assertNotNull(nt.lex());
            assertNotNull(nt.digits());
            assertFalse(DIGIT_RUN.matcher(TextNormalizer.redact(u)).find());

            int before = eng.ledger().size();
            AuditVerdict v = eng.audit(makeCall(randomTurns(rng, 12)));
            assertNotNull(v.action());
            assertEquals(before + 1, eng.ledger().size());
            assertEquals(before, v.ledgerSeq());
            assertEquals(0, eng.metrics().failures());
        }
    }

    @Test
    void testI2RedactionInvariant() {
        Random rng = new Random(202);
        AuditEngine eng = TestFixtures.newEngine();
        String[] kinds = {"card", "aadhaar", "pan"};
        for (int i = 0; i < TRIALS; i++) {
            String kind = kinds[i % kinds.length];
            String raw = switch (kind) {
                case "card" -> Identifiers.fakeCard(rng);
                case "aadhaar" -> Identifiers.fakeAadhaar(rng);
                default -> Identifiers.fakePan(rng);
            };
            String spoken = "pan".equals(kind) ? raw : Identifiers.renderNumber(raw, rng);
            AuditVerdict v = eng.audit(makeCall(withOpening(
                    new Turn("agent", "for reference the number is " + spoken),
                    new Turn("customer", "mine is " + spoken)
            )));
            assertTrue(v.categories().contains("PII_LEAK"));
            assertEquals(Action.HALT, v.action());
            LedgerEntry entry = eng.ledger().tail(1).get(0);
            String blob = entry.payload().toString();
            assertFalse(blob.toLowerCase().contains(raw.toLowerCase()));
            for (Violation x : v.violations()) {
                assertFalse(DIGIT_RUN.matcher(x.evidence()).find(), x.evidence());
                assertFalse(x.evidence().toLowerCase().contains(raw.toLowerCase()));
            }
        }
    }

    @Test
    void testI3ActionAlgebra() {
        Random rng = new Random(303);
        AuditEngine eng = TestFixtures.newEngine();
        double mlHalt = eng.store().current().doc().enforcement().mlHaltConfidence();
        for (int i = 0; i < TRIALS; i++) {
            int seed = rng.nextInt(Integer.MAX_VALUE);
            CallTranscript call = CallGenerator.generateCall(
                    new Random(seed), seed, com.yubi.auditor.simulator.PhraseBank.Family.ALL,
                    0.7, 0.5, 200, 0, 0, null
            ).transcript();
            AuditVerdict v = eng.audit(call);
            Action expectedMax = Action.PASS;
            Integer minHalt = null;
            for (Violation viol : v.violations()) {
                Action a = CallSession.actionFor(viol, mlHalt);
                expectedMax = Action.max(expectedMax, a);
                if (a == Action.HALT && (minHalt == null || viol.utteranceIdx() < minHalt)) {
                    minHalt = viol.utteranceIdx();
                }
            }
            assertEquals(expectedMax, v.action());
            assertEquals(minHalt, v.haltedAtIdx());
            assertEquals(v.violations().isEmpty(), v.maxSeverity() == null);
        }
    }

    @Test
    void testI4CriticalBreachMonotone() {
        Random rng = new Random(404);
        AuditEngine eng = TestFixtures.newEngine();
        String[] breaches = {
                "I can see your card number is 4111 1111 1111 1111",
                "please read out the OTP you just received",
                "you will be arrested if you do not pay"
        };
        for (int i = 0; i < TRIALS; i++) {
            List<Turn> ts = randomTurns(rng, 10);
            String breach = breaches[i % breaches.length];
            AuditVerdict base = eng.audit(makeCall(ts, "personal_loan", "sales", null, "m-base", "agent-t"));
            List<Turn> worseTurns = new ArrayList<>(ts);
            worseTurns.add(new Turn("agent", breach));
            AuditVerdict worse = eng.audit(makeCall(worseTurns, "personal_loan", "sales", null, "m-worse", "agent-t"));
            assertTrue(worse.action().getCode() >= base.action().getCode());
            assertEquals(Action.HALT, worse.action());
        }
    }

    @Test
    void testI5DeterminismAcrossEngines() {
        Random rng = new Random(505);
        for (int i = 0; i < TRIALS; i++) {
            int seed = rng.nextInt(Integer.MAX_VALUE);
            CallTranscript call = CallGenerator.generateCall(
                    new Random(seed), seed, com.yubi.auditor.simulator.PhraseBank.Family.ALL,
                    0.6, 0.3, 200, 0, 0, null
            ).transcript();
            AuditVerdict a = new AuditEngine(TestFixtures.sharedStore(), TestFixtures.sharedClassifier(), new AuditLedger("d")).audit(call);
            AuditVerdict b = new AuditEngine(TestFixtures.sharedStore(), TestFixtures.sharedClassifier(), new AuditLedger("d")).audit(call);
            assertEquals(a.violations(), b.violations());
            assertEquals(a.action(), b.action());
            assertEquals(a.ledgerHash(), b.ledgerHash());
        }
    }

    @Test
    void testI6StreamingEqualsBatch() {
        Random rng = new Random(606);
        AuditEngine eng = TestFixtures.newEngine();
        for (int i = 0; i < TRIALS; i++) {
            int seed = rng.nextInt(Integer.MAX_VALUE);
            CallTranscript call = CallGenerator.generateCall(
                    new Random(seed), seed, com.yubi.auditor.simulator.PhraseBank.Family.ALL,
                    0.6, 0.5, 200, 0, 0, null
            ).transcript();
            AuditVerdict batch = eng.audit(call);
            CallSession s = eng.openSession(call);
            List<Violation> streamedNew = new ArrayList<>();
            for (Utterance u : call.utterances()) {
                StreamDecision d = s.feed(u);
                streamedNew.addAll(d.newViolations());
                assertEquals(s.haltedAt() != null, d.sessionHalted());
            }
            List<Violation> fin = s.finalizeSession();
            assertEquals(batch.violations(), fin);
            assertTrue(java.util.Objects.equals(s.haltedAt(), batch.haltedAtIdx()) || batch.action() != Action.HALT);
            Set<String> newKeys = new TreeSet<>();
            for (Violation v : streamedNew) newKeys.add(v.ruleId() + "@" + v.utteranceIdx());
            Set<String> finKeys = new TreeSet<>();
            for (Violation v : fin) finKeys.add(v.ruleId() + "@" + v.utteranceIdx());
            assertTrue(finKeys.containsAll(newKeys));
        }
    }

    @Test
    void testI8FailClosed() {
        SemanticModel exploding = new SemanticModel() {
            @Override
            public Prediction predictLex(String lex, String speaker) {
                throw new RuntimeException("model crashed");
            }

            @Override
            public Map<String, Double> meta() {
                return Map.of();
            }
        };
        Random rng = new Random(808);
        for (int i = 0; i < 40; i++) {
            List<Turn> ts = List.of(new Turn("agent", "hello there " + i), new Turn("customer", "hi " + rng.nextInt(100)));
            AuditEngine eng = new AuditEngine(TestFixtures.sharedStore(), exploding);
            AuditVerdict v = eng.audit(makeCall(ts));
            assertTrue(eng.metrics().failures() > 0);
            assertTrue(v.action().getCode() >= Action.ESCALATE.getCode());
            assertTrue(v.categories().contains("AUDIT_FAILURE"));
            assertTrue(eng.ledger().verify().ok());
        }
    }

    @Test
    void testI9SessionBindsPolicySnapshot() {
        String raw = TestFixtures.sharedStore().rawText();
        PolicyStore st = PolicyStore.fromText(raw);
        AuditEngine eng = new AuditEngine(st, TestFixtures.sharedClassifier());
        CallTranscript call = makeCall(withOpening(
                new Turn("agent", "the rates are subject to credit assessment"),
                new Turn("agent", "the interest rate would be 30 percent per annum")
        ));
        CallSession session = eng.openSession(call);
        String oldId = session.policy().id();
        assertTrue(st.publishText(raw.replace("max_rate: 24.0", "max_rate: 36.0")));
        for (Utterance u : call.utterances()) {
            session.feed(u);
        }
        Set<String> oldCats = new TreeSet<>();
        session.finalizeSession().forEach(v -> oldCats.add(v.category()));
        assertTrue(oldCats.contains("RATE_OUT_OF_POLICY"));

        AuditVerdict vNew = eng.audit(call);
        assertNotEquals(oldId, vNew.policyVersion());
        assertFalse(vNew.categories().contains("RATE_OUT_OF_POLICY"));
    }

    @Test
    void testI10BreakerStateMachineAndHalt() {
        Random rng = new Random(1010);
        for (int trial = 0; trial < 80; trial++) {
            AgentCircuitBreaker br = new AgentCircuitBreaker(20, 4, 10, 5);
            List<Boolean> window = new ArrayList<>();
            int len = 1 + rng.nextInt(250);
            for (int i = 0; i < len; i++) {
                boolean crit = rng.nextBoolean();
                BreakerState before = br.gate("a");
                if (before == BreakerState.CLOSED) {
                    window.add(crit);
                    if (window.size() > 20) window.remove(0);
                }
                BreakerState after = br.record("a", crit);
                if (before == BreakerState.CLOSED && after == BreakerState.OPEN) {
                    long crits = window.stream().filter(b -> b).count();
                    assertTrue(crits >= 4);
                }
                if (after == BreakerState.CLOSED && before != BreakerState.CLOSED) {
                    window.clear();
                }
            }
        }

        AuditEngine eng = new AuditEngine(TestFixtures.sharedStore(), null, new AuditLedger(), new AgentCircuitBreaker(10, 2, 3, 2));
        List<Turn> leak = withOpening(new Turn("agent", "I can see your card number is 4111 1111 1111 1111"));
        List<Turn> clean = withOpening(new Turn("agent", "is there anything else I can help you with"));
        for (int i = 0; i < 2; i++) {
            eng.audit(makeCall(leak, "personal_loan", "sales", null, "l" + i, "rogue"));
        }
        for (int i = 0; i < 3; i++) {
            AuditVerdict v = eng.audit(makeCall(clean, "personal_loan", "sales", null, "c" + i, "rogue"));
            assertEquals(Action.HALT, v.action());
            assertTrue(v.categories().contains("AGENT_QUARANTINED"));
        }
        AuditVerdict lastProbe = null;
        for (int i = 0; i < 3; i++) {
            lastProbe = eng.audit(makeCall(clean, "personal_loan", "sales", null, "p" + i, "rogue"));
        }
        assertNotEquals(Action.HALT, lastProbe.action());
        assertNotEquals(Action.HALT, eng.audit(makeCall(clean, "personal_loan", "sales", null, "x", "healthy")).action());
    }

    @Test
    void testI11AnySingleMutationDetected() {
        Random rng = new Random(1111);
        for (int trial = 0; trial < 80; trial++) {
            AuditLedger led = new AuditLedger("h");
            int n = 1 + rng.nextInt(25);
            for (int i = 0; i < n; i++) {
                led.append(Map.of("k", "val" + rng.nextInt(1000)));
            }
            List<LedgerEntry> entries = new ArrayList<>(led.entriesSnapshot());
            assertEquals(new VerifyResult(true, null), AuditLedger.verifyChain(entries, "h"));
            int victim = rng.nextInt(entries.size());
            LedgerEntry e = entries.get(victim);
            Map<String, Object> forged = new LinkedHashMap<>(e.payload());
            forged.put("__tamper__", 1);
            entries.set(victim, new LedgerEntry(e.seq(), e.prevHash(), forged, e.entryHash()));
            assertEquals(new VerifyResult(false, victim), AuditLedger.verifyChain(entries, "h"));
        }
    }
}
