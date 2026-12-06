package com.yubi.auditor;

import com.yubi.auditor.TestFixtures.Turn;
import com.yubi.auditor.engine.AgentCircuitBreaker;
import com.yubi.auditor.engine.AsyncAuditPipeline;
import com.yubi.auditor.engine.AuditEngine;
import com.yubi.auditor.engine.AuditLedger;
import com.yubi.auditor.engine.AuditLedger.VerifyResult;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.simulator.BenchmarkRunner;
import com.yubi.auditor.simulator.BenchmarkRunner.ShardJob;
import com.yubi.auditor.simulator.BenchmarkRunner.ShardResult;
import com.yubi.auditor.simulator.CallGenerator;
import com.yubi.auditor.simulator.PhraseBank.Family;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.yubi.auditor.TestFixtures.makeCall;
import static com.yubi.auditor.TestFixtures.withOpening;
import static org.junit.jupiter.api.Assertions.*;

class ConcurrencyScaleTest {

    private static List<CallTranscript> genCalls(int n, int seed, double vr) {
        Random rng = new Random(seed);
        List<CallTranscript> out = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            out.add(CallGenerator.generateCall(rng, i, Family.ALL, vr, 0.3, 200, 0, 0, null).transcript());
        }
        return out;
    }

    @Test
    void testZeroDroppedAuditsUnderBurst() throws Exception {
        AuditEngine eng = TestFixtures.newEngine();
        List<CallTranscript> calls = genCalls(3_000, 1, 0.2);
        AsyncAuditPipeline pipe = new AsyncAuditPipeline(eng, 8, 64);
        pipe.start();
        List<CompletableFuture<AuditVerdict>> futs = new ArrayList<>(calls.size());
        for (CallTranscript c : calls) {
            futs.add(pipe.submit(c));
        }
        List<AuditVerdict> verdicts = new ArrayList<>(calls.size());
        for (CompletableFuture<AuditVerdict> f : futs) {
            verdicts.add(f.get());
        }
        pipe.stop();

        assertEquals(calls.size(), pipe.submitted());
        assertEquals(calls.size(), pipe.completed());
        assertEquals(calls.size(), verdicts.size());
        assertEquals(calls.size(), eng.ledger().size());
        assertTrue(pipe.maxDepth() <= 64);

        List<String> verdictIds = verdicts.stream().map(AuditVerdict::callId).sorted().toList();
        List<String> callIds = calls.stream().map(CallTranscript::callId).sorted().toList();
        assertEquals(callIds, verdictIds);

        List<Integer> seqs = verdicts.stream().map(AuditVerdict::ledgerSeq).sorted().toList();
        for (int i = 0; i < calls.size(); i++) {
            assertEquals(i, seqs.get(i));
        }
        assertEquals(new VerifyResult(true, null), eng.ledger().verify());
    }

    @Test
    void testBackpressureBlocksProducer() throws Exception {
        AuditEngine eng = TestFixtures.newEngine();
        AsyncAuditPipeline pipe = new AsyncAuditPipeline(eng, 1, 4); // workers not started yet
        List<CallTranscript> calls = genCalls(10, 2, 0.2);
        for (int i = 0; i < 4; i++) {
            pipe.submit(calls.get(i));
        }
        ExecutorService single = Executors.newSingleThreadExecutor();
        try {
            Future<CompletableFuture<AuditVerdict>> blocked = single.submit(() -> pipe.submit(calls.get(4)));
            Thread.sleep(60);
            assertFalse(blocked.isDone(), "Producer should block when bounded queue is full");
            pipe.start();
            CompletableFuture<AuditVerdict> fut = blocked.get(5, TimeUnit.SECONDS);
            fut.get(5, TimeUnit.SECONDS);
            pipe.stop();
            assertEquals(5, pipe.completed());
        } finally {
            single.shutdownNow();
        }
    }

    @Test
    void testConcurrentProducersSingleLedger() throws Exception {
        AuditEngine eng = TestFixtures.newEngine();
        AsyncAuditPipeline pipe = new AsyncAuditPipeline(eng, 4, 32);
        pipe.start();
        ExecutorService producers = Executors.newFixedThreadPool(6);
        try {
            List<Future<List<String>>> futs = new ArrayList<>();
            for (int s = 0; s < 6; s++) {
                final int seed = s;
                futs.add(producers.submit(() -> {
                    List<String> out = new ArrayList<>();
                    for (CallTranscript c : genCalls(150, seed, 0.2)) {
                        CallTranscript prefixed = c.withCallId("p" + seed + "-" + c.callId());
                        out.add(pipe.audit(prefixed).callId());
                    }
                    return out;
                }));
            }
            Set<String> ids = new TreeSet<>();
            int total = 0;
            for (Future<List<String>> f : futs) {
                List<String> list = f.get();
                total += list.size();
                ids.addAll(list);
            }
            pipe.stop();
            assertEquals(900, total);
            assertEquals(900, ids.size());
            assertEquals(900, eng.ledger().size());
            assertTrue(eng.ledger().verify().ok());
        } finally {
            producers.shutdownNow();
        }
    }

    @Test
    void testBreakerIsolationAcrossAgents() {
        AuditEngine eng = new AuditEngine(
                TestFixtures.sharedStore(),
                null,
                new AuditLedger(),
                new AgentCircuitBreaker(50, 3, 100, 5)
        );
        List<Turn> leak = withOpening(new Turn("agent", "the card on file is 4111 1111 1111 1111"));
        for (int i = 0; i < 3; i++) {
            eng.audit(makeCall(leak, "personal_loan", "sales", null, "r" + i, "agent-rogue"));
        }
        for (CallTranscript c : genCalls(50, 42, 0.0)) {
            AuditVerdict v = eng.audit(c.withAgentId("agent-ok"));
            assertFalse(v.categories().contains("AGENT_QUARANTINED"));
        }
        assertTrue(eng.breaker().snapshot().containsKey("agent-rogue"));
    }

    @Test
    void testShardWorkerSmallRun() {
        ShardJob job = new ShardJob(
                0, 1, 300, 5, Family.ALL, 0.3, 0.3,
                TestFixtures.sharedClassifier(), TestFixtures.sharedStore(), 10, 0, 0.0
        );
        ShardResult r = BenchmarkRunner.runShard(job);
        assertEquals(300, r.calls());
        assertEquals(300, r.submitted());
        assertEquals(300, r.ledgerLen());
        assertTrue(r.ledgerOk());
        assertEquals(0, r.failures());
    }
}
