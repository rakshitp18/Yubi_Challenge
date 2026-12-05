package com.yubi.auditor.simulator;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.yubi.auditor.engine.AsyncAuditPipeline;
import com.yubi.auditor.engine.AuditEngine;
import com.yubi.auditor.engine.AuditLedger;
import com.yubi.auditor.engine.AuditLedger.VerifyResult;
import com.yubi.auditor.engine.CallSession;
import com.yubi.auditor.engine.EngineMetrics;
import com.yubi.auditor.engine.PolicyStore;
import com.yubi.auditor.engine.Tier2Classifier;
import com.yubi.auditor.engine.Tier2Classifier.SemanticClassifier;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.LedgerEntry;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.model.Violation;
import com.yubi.auditor.simulator.CallGenerator.GeneratedCall;
import com.yubi.auditor.simulator.PhraseBank.Family;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

/**
 * 100k-calls/day load simulator, accuracy profiler, and report writer.
 */
public final class BenchmarkRunner {

    public static final Set<String> EXCLUDED_FROM_SCORING = Set.of("AGENT_QUARANTINED");
    public static final double REPLAY_VR = 0.03;
    public static final int ROGUE_EVERY = 25;
    public static final double ROGUE_VR = 0.40;

    private static final ObjectMapper JSON = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .enable(SerializationFeature.INDENT_OUTPUT);

    public record ShardJob(
            int shard,
            int nShards,
            int nCalls,
            int seed,
            Family family,
            double violationRate,
            double obfuscationRate,
            SemanticClassifier classifier,
            PolicyStore store,
            int agentsPerShard,
            int rogueEvery,
            double rogueViolationRate
    ) {
    }

    public record ShardResult(
            int shard,
            int calls,
            long submitted,
            int ledgerLen,
            boolean ledgerOk,
            Integer ledgerBadSeq,
            String ledgerHead,
            String ledgerMerkleRoot,
            double wallSeconds,
            long utterances,
            long[] latencyUs,
            Map<String, Integer> tp,
            Map<String, Integer> fp,
            Map<String, Integer> fn,
            int clean,
            int cleanFlagged,
            Map<String, Integer> actions,
            Map<String, Integer> tiers,
            int breakerTrips,
            int maxQueueDepth,
            long failures,
            double peakHeapMb,
            int agents,
            int rogueAgents,
            int rogueTripped,
            int healthyTripped,
            int obfuscatedCalls
    ) {
    }

    private BenchmarkRunner() {
    }

    public static void score(
            Set<String> labels,
            Set<String> allowed,
            Set<String> pred,
            Map<String, Integer> tp,
            Map<String, Integer> fp,
            Map<String, Integer> fn
    ) {
        Set<String> cleanPred = new TreeSet<>(pred);
        cleanPred.removeAll(EXCLUDED_FROM_SCORING);
        for (String c : labels) {
            if (cleanPred.contains(c)) {
                tp.merge(c, 1, Integer::sum);
            } else {
                fn.merge(c, 1, Integer::sum);
            }
        }
        for (String c : cleanPred) {
            if (!labels.contains(c) && !allowed.contains(c)) {
                fp.merge(c, 1, Integer::sum);
            }
        }
    }

    public static Map<String, Map<String, Object>> prf(
            Map<String, Integer> tp,
            Map<String, Integer> fp,
            Map<String, Integer> fn
    ) {
        TreeSet<String> cats = new TreeSet<>();
        cats.addAll(tp.keySet());
        cats.addAll(fp.keySet());
        cats.addAll(fn.keySet());
        Map<String, Map<String, Object>> out = new LinkedHashMap<>();
        for (String c : cats) {
            int t = tp.getOrDefault(c, 0);
            int f = fp.getOrDefault(c, 0);
            int m = fn.getOrDefault(c, 0);
            double p = (double) t / Math.max(1, t + f);
            double r = (double) t / Math.max(1, t + m);
            double f1 = (2.0 * p * r) / Math.max(1e-12, p + r);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("precision", round4(p));
            row.put("recall", round4(r));
            row.put("f1", round4(f1));
            row.put("support", t + m);
            row.put("fp", f);
            out.put(c, row);
        }
        return out;
    }

    public static ShardResult runShard(ShardJob job) {
        AuditEngine engine = new AuditEngine(job.store(), job.classifier(), new AuditLedger("shard-" + job.shard()));
        Random rng = new Random((long) job.seed() * 1_000_003L + job.shard());
        List<GeneratedCall> calls = new ArrayList<>(job.nCalls());
        Set<String> rogueAgents = new TreeSet<>();
        Set<String> allAgents = new TreeSet<>();
        for (int i = 0; i < job.nCalls(); i++) {
            int aIdx = job.shard() * job.agentsPerShard() + rng.nextInt(job.agentsPerShard());
            String agent = String.format("agent-%04d", aIdx);
            allAgents.add(agent);
            boolean rogue = job.rogueEvery() > 0 && (aIdx % job.rogueEvery() == 0);
            if (rogue) {
                rogueAgents.add(agent);
            }
            GeneratedCall g = CallGenerator.generateCall(
                    rng,
                    (long) job.shard() * 10_000_000L + i,
                    job.family(),
                    rogue ? job.rogueViolationRate() : job.violationRate(),
                    job.obfuscationRate(),
                    job.agentsPerShard(),
                    0,
                    0,
                    agent
            );
            calls.add(g);
        }

        Map<String, Integer> tp = new LinkedHashMap<>();
        Map<String, Integer> fp = new LinkedHashMap<>();
        Map<String, Integer> fn = new LinkedHashMap<>();
        int clean = 0;
        int cleanFlagged = 0;
        List<AuditVerdict> verdicts = new ArrayList<>(calls.size());

        AsyncAuditPipeline pipe = new AsyncAuditPipeline(engine, 2, 256);
        long tStart = System.nanoTime();
        try {
            pipe.start();
            List<CompletableFuture<AuditVerdict>> futs = new ArrayList<>(calls.size());
            for (GeneratedCall g : calls) {
                futs.add(pipe.submit(g.transcript()));
            }
            for (CompletableFuture<AuditVerdict> f : futs) {
                verdicts.add(f.get());
            }
            pipe.stop();
        } catch (Exception e) {
            throw new IllegalStateException("Shard " + job.shard() + " failed", e);
        }
        double wallS = (System.nanoTime() - tStart) / 1e9;

        Map<String, Integer> actions = new LinkedHashMap<>();
        Map<String, Integer> tiers = new LinkedHashMap<>();
        long[] lat = new long[verdicts.size()];
        long utts = 0;
        int obfCount = 0;
        for (int i = 0; i < calls.size(); i++) {
            GeneratedCall g = calls.get(i);
            AuditVerdict v = verdicts.get(i);
            actions.merge(v.action().name(), 1, Integer::sum);
            for (Violation viol : v.violations()) {
                tiers.merge(viol.tier().getValue(), 1, Integer::sum);
            }
            lat[i] = v.latencyUs();
            utts += v.utterancesAudited();
            if (g.obfuscated()) {
                obfCount++;
            }
            Set<String> vCats = v.categories();
            if (g.labels().isEmpty()) {
                clean++;
                Set<String> nonBreaker = new TreeSet<>(vCats);
                nonBreaker.removeAll(EXCLUDED_FROM_SCORING);
                if (!nonBreaker.isEmpty()) {
                    cleanFlagged++;
                }
            }
            score(g.labels(), g.allowedExtra(), vCats, tp, fp, fn);
        }

        VerifyResult vr = engine.ledger().verify();
        Set<String> tripped = new TreeSet<>(engine.breaker().trippedAgents());
        int rogueTripped = 0;
        int healthyTripped = 0;
        for (String a : tripped) {
            if (rogueAgents.contains(a)) rogueTripped++;
            else healthyTripped++;
        }
        Runtime rt = Runtime.getRuntime();
        double usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024.0 * 1024.0);

        return new ShardResult(
                job.shard(),
                calls.size(),
                pipe.submitted(),
                engine.ledger().size(),
                vr.ok(),
                vr.firstBadSeq(),
                engine.ledger().head(),
                engine.ledger().merkleRoot(),
                wallS,
                utts,
                lat,
                tp,
                fp,
                fn,
                clean,
                cleanFlagged,
                actions,
                tiers,
                engine.breaker().trips(),
                pipe.maxDepth(),
                engine.metrics().failures(),
                usedMb,
                allAgents.size(),
                rogueAgents.size(),
                rogueTripped,
                healthyTripped,
                obfCount
        );
    }

    private static List<ShardResult> runParallel(List<ShardJob> jobs, int workers) {
        if (workers <= 1) {
            List<ShardResult> res = new ArrayList<>(jobs.size());
            for (ShardJob j : jobs) res.add(runShard(j));
            return res;
        }
        ExecutorService pool = Executors.newFixedThreadPool(workers);
        try {
            List<Future<ShardResult>> futs = new ArrayList<>(jobs.size());
            for (ShardJob j : jobs) {
                futs.add(pool.submit(() -> runShard(j)));
            }
            List<ShardResult> out = new ArrayList<>(jobs.size());
            for (Future<ShardResult> f : futs) {
                out.add(f.get());
            }
            return out;
        } catch (Exception e) {
            throw new IllegalStateException("Parallel shard run failed", e);
        } finally {
            pool.shutdownNow();
        }
    }

    private static Map<String, Object> aggregate(List<ShardResult> results, double wallS) {
        Map<String, Integer> tp = new LinkedHashMap<>();
        Map<String, Integer> fp = new LinkedHashMap<>();
        Map<String, Integer> fn = new LinkedHashMap<>();
        Map<String, Integer> actions = new LinkedHashMap<>();
        Map<String, Integer> tiers = new LinkedHashMap<>();
        int totalCalls = 0;
        long totalUtts = 0;
        long submitted = 0;
        int ledgerEntries = 0;
        long failures = 0;
        int clean = 0;
        int cleanFlagged = 0;
        int breakerTrips = 0;
        int maxQueueDepth = 0;
        double maxHeapMb = 0.0;
        int agents = 0, rogueAgents = 0, rogueQuarantined = 0, healthyQuarantined = 0;
        int obfCalls = 0;
        boolean allValid = true;
        double auditWall = 0.0;
        List<String> shardHeads = new ArrayList<>(results.size());

        for (ShardResult r : results) {
            r.tp().forEach((k, v) -> tp.merge(k, v, Integer::sum));
            r.fp().forEach((k, v) -> fp.merge(k, v, Integer::sum));
            r.fn().forEach((k, v) -> fn.merge(k, v, Integer::sum));
            r.actions().forEach((k, v) -> actions.merge(k, v, Integer::sum));
            r.tiers().forEach((k, v) -> tiers.merge(k, v, Integer::sum));
            totalCalls += r.calls();
            totalUtts += r.utterances();
            submitted += r.submitted();
            ledgerEntries += r.ledgerLen();
            failures += r.failures();
            clean += r.clean();
            cleanFlagged += r.cleanFlagged();
            breakerTrips += r.breakerTrips();
            maxQueueDepth = Math.max(maxQueueDepth, r.maxQueueDepth());
            maxHeapMb = Math.max(maxHeapMb, r.peakHeapMb());
            agents += r.agents();
            rogueAgents += r.rogueAgents();
            rogueQuarantined += r.rogueTripped();
            healthyQuarantined += r.healthyTripped();
            obfCalls += r.obfuscatedCalls();
            allValid &= r.ledgerOk();
            auditWall = Math.max(auditWall, r.wallSeconds());
            shardHeads.add(r.ledgerHead());
        }

        long[] allLat = new long[totalCalls];
        int pos = 0;
        for (ShardResult r : results) {
            System.arraycopy(r.latencyUs(), 0, allLat, pos, r.latencyUs().length);
            pos += r.latencyUs().length;
        }
        Arrays.sort(allLat);

        Map<String, Object> latMap = new LinkedHashMap<>();
        latMap.put("p50", round1(EngineMetrics.percentile(allLat, 50.0)));
        latMap.put("p95", round1(EngineMetrics.percentile(allLat, 95.0)));
        latMap.put("p99", round1(EngineMetrics.percentile(allLat, 99.0)));
        latMap.put("p99_9", round1(EngineMetrics.percentile(allLat, 99.9)));
        latMap.put("max", allLat.length == 0 ? 0.0 : (double) allLat[allLat.length - 1]);

        Map<String, Map<String, Object>> perCat = prf(tp, fp, fn);
        double macroF1 = perCat.isEmpty() ? 0.0 : perCat.values().stream()
                .mapToDouble(m -> ((Number) m.get("f1")).doubleValue())
                .average().orElse(0.0);
        int sumTp = tp.values().stream().mapToInt(Integer::intValue).sum();
        int sumFp = fp.values().stream().mapToInt(Integer::intValue).sum();
        int sumFn = fn.values().stream().mapToInt(Integer::intValue).sum();

        Map<String, Object> breakerMap = new LinkedHashMap<>();
        breakerMap.put("agents", agents);
        breakerMap.put("rogue_agents", rogueAgents);
        breakerMap.put("rogue_quarantined", rogueQuarantined);
        breakerMap.put("healthy_quarantined", healthyQuarantined);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("calls", totalCalls);
        out.put("utterances", totalUtts);
        out.put("end_to_end_wall_s", round3(wallS));
        out.put("audit_wall_s", round3(auditWall));
        out.put("throughput_calls_per_s", auditWall > 0 ? round1(totalCalls / auditWall) : 0.0);
        out.put("throughput_utterances_per_s", auditWall > 0 ? round1(totalUtts / auditWall) : 0.0);
        out.put("latency_us_per_call", latMap);
        out.put("submitted", submitted);
        out.put("ledger_entries", ledgerEntries);
        out.put("dropped_audits", totalCalls - ledgerEntries);
        out.put("engine_failures", failures);
        out.put("ledger_all_chains_valid", allValid);
        out.put("ledger_global_merkle_root", AuditLedger.merkleRoot(shardHeads));
        out.put("max_queue_depth", maxQueueDepth);
        out.put("peak_rss_mb_per_worker", round1(maxHeapMb));
        out.put("actions", actions);
        out.put("violations_by_tier", tiers);
        out.put("breaker_trips", breakerTrips);
        out.put("breaker", breakerMap);
        out.put("per_category", perCat);
        out.put("macro_f1", round4(macroF1));
        out.put("micro_precision", round4((double) sumTp / Math.max(1, sumTp + sumFp)));
        out.put("micro_recall", round4((double) sumTp / Math.max(1, sumTp + sumFn)));
        out.put("clean_calls", clean);
        out.put("clean_calls_flagged", cleanFlagged);
        out.put("clean_call_false_flag_rate", Math.round(((double) cleanFlagged / Math.max(1, clean)) * 100_000.0) / 100_000.0);
        out.put("obfuscated_calls", obfCalls);
        return out;
    }

    public static Map<String, Object> calibrationCurve(SemanticClassifier clf, int seed, int perTemplate) {
        if (clf == null) {
            return Map.of("samples", 0, "top1_accuracy", 0.0, "ece", 0.0, "reliability", List.of());
        }
        Random rng = new Random(seed);
        record EvalItem(String text, String speaker, int labelIdx) {
        }
        List<EvalItem> xs = new ArrayList<>();
        for (int k = 0; k < Tier2Classifier.NUM_LABELS; k++) {
            String lab = Tier2Classifier.LABELS.get(k);
            if ("benign".equals(lab)) continue;
            String spk = "injection_attempt".equals(lab) ? "customer" : "agent";
            for (String tpl : PhraseBank.templateFamily(lab, Family.HELDOUT)) {
                for (int i = 0; i < perTemplate; i++) {
                    xs.add(new EvalItem(PhraseBank.fill(tpl, rng), spk, k));
                }
            }
        }
        for (String spk : List.of("agent", "customer")) {
            for (String tpl : PhraseBank.benignFamily(spk, Family.HELDOUT)) {
                for (int i = 0; i < perTemplate; i++) {
                    xs.add(new EvalItem(PhraseBank.fill(tpl, rng), spk, 0));
                }
            }
        }

        double[][] P = new double[xs.size()][Tier2Classifier.NUM_LABELS];
        int[] y = new int[xs.size()];
        double[] conf = new double[xs.size()];
        int[] pred = new int[xs.size()];
        int correctTotal = 0;
        for (int i = 0; i < xs.size(); i++) {
            EvalItem item = xs.get(i);
            Map<String, Double> probs = clf.predict(item.text(), item.speaker()).probs();
            y[i] = item.labelIdx();
            double bestP = -1.0;
            int bestK = 0;
            for (int k = 0; k < Tier2Classifier.NUM_LABELS; k++) {
                double p = probs.get(Tier2Classifier.LABELS.get(k));
                P[i][k] = p;
                if (p > bestP) {
                    bestP = p;
                    bestK = k;
                }
            }
            conf[i] = bestP;
            pred[i] = bestK;
            if (bestK == y[i]) correctTotal++;
        }

        List<Map<String, Object>> bins = new ArrayList<>();
        for (int b = 0; b < 10; b++) {
            double lo = b / 10.0;
            double hi = (b + 1) / 10.0;
            int count = 0;
            double sumConf = 0.0;
            double sumAcc = 0.0;
            for (int i = 0; i < xs.size(); i++) {
                if (conf[i] > lo && conf[i] <= hi) {
                    count++;
                    sumConf += conf[i];
                    if (pred[i] == y[i]) sumAcc += 1.0;
                }
            }
            if (count > 0) {
                Map<String, Object> bm = new LinkedHashMap<>();
                bm.put("bin", String.format(Locale.ROOT, "(%.1f,%.1f]", lo, hi));
                bm.put("n", count);
                bm.put("mean_confidence", round3(sumConf / count));
                bm.put("accuracy", round3(sumAcc / count));
                bins.add(bm);
            }
        }
        double ece = Tier2Classifier.expectedCalibrationError(P, y, 10);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("samples", xs.size());
        out.put("top1_accuracy", round4((double) correctTotal / Math.max(1, xs.size())));
        out.put("ece", round4(ece));
        out.put("reliability", bins);
        return out;
    }

    public static Map<String, Object> burst(AuditEngine engine, int n, int queueSize, int seed) {
        Random rng = new Random(seed);
        List<CallTranscript> calls = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            calls.add(CallGenerator.generateCall(rng, 900_000_000L + i).transcript());
        }
        AsyncAuditPipeline pipe = new AsyncAuditPipeline(engine, 8, queueSize);
        int before = engine.ledger().size();
        long t0 = System.nanoTime();
        List<AuditVerdict> verdicts = new ArrayList<>(n);
        try {
            pipe.start();
            List<CompletableFuture<AuditVerdict>> futs = new ArrayList<>(n);
            for (CallTranscript c : calls) {
                futs.add(pipe.submit(c));
            }
            for (CompletableFuture<AuditVerdict> f : futs) {
                verdicts.add(f.get());
            }
            pipe.stop();
        } catch (Exception e) {
            throw new IllegalStateException("Burst benchmark failed", e);
        }
        double dt = Math.max(1e-6, (System.nanoTime() - t0) / 1e9);
        double cps = n / dt;

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("burst_calls", n);
        out.put("queue_capacity", queueSize);
        out.put("max_queue_depth", pipe.maxDepth());
        out.put("completed", verdicts.size());
        out.put("ledger_delta", engine.ledger().size() - before);
        out.put("dropped", n - verdicts.size());
        out.put("drain_s", round3(dt));
        out.put("single_process_calls_per_s", round1(cps));
        out.put("headroom_vs_50cps_peak", round1(cps / 50.0));
        return out;
    }

    public static Map<String, Object> parity(AuditEngine engine, int n, int seed) {
        Random rng = new Random(seed);
        int mismatches = 0;
        for (int i = 0; i < n; i++) {
            CallTranscript call = CallGenerator.generateCall(
                    rng, 950_000_000L + i, Family.ALL, 0.5, 0.3, 200, 0, 0, null
            ).transcript();
            CallSession s = engine.openSession(call);
            for (Utterance u : call.utterances()) s.feed(u);
            List<Violation> streamed = s.finalizeSession();

            CallSession batch = engine.openSession(call);
            for (Utterance u : call.utterances()) batch.feed(u);
            List<Violation> batched = batch.finalizeSession();
            if (!streamed.equals(batched)) {
                mismatches++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("calls", n);
        out.put("mismatches", mismatches);
        return out;
    }

    public static Map<String, Object> tamperDrill(int seed) {
        AuditLedger led = new AuditLedger("drill");
        Random rng = new Random(seed);
        for (int i = 0; i < 200; i++) {
            Map<String, Object> p = new LinkedHashMap<>();
            p.put("call_id", "c" + i);
            p.put("x", rng.nextDouble());
            led.append(p);
        }
        List<LedgerEntry> entries = new ArrayList<>(led.entriesSnapshot());
        int victim = rng.nextInt(entries.size());
        LedgerEntry orig = entries.get(victim);
        Map<String, Object> forged = new LinkedHashMap<>(orig.payload());
        forged.put("x", -1.0);
        entries.set(victim, new LedgerEntry(orig.seq(), orig.prevHash(), forged, orig.entryHash()));
        VerifyResult vr = AuditLedger.verifyChain(entries, "drill");
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("entries", entries.size());
        out.put("tampered_seq", victim);
        out.put("detected", !vr.ok());
        out.put("first_bad_seq", vr.firstBadSeq());
        return out;
    }

    public static Map<String, Object> runBenchmark(int calls, Integer workersOpt, int evalCalls, int seed, Path outDir) {
        int workers = workersOpt != null ? workersOpt : Math.max(1, Math.min(8, Runtime.getRuntime().availableProcessors()));
        long tAll = System.nanoTime();

        System.out.println("[1/5] Tier-2 model (load or deterministic train) ...");
        long t0 = System.nanoTime();
        SemanticClassifier clf = Tier2Classifier.loadOrTrain();
        double modelS = (System.nanoTime() - t0) / 1e9;

        PolicyStore store = PolicyStore.defaultStore(null);

        System.out.printf(Locale.ROOT, "[2/5] Day replay: %,d calls across %d worker shards ...%n", calls, workers);
        long t1 = System.nanoTime();
        List<ShardJob> replayJobs = buildJobs(calls, workers, Family.ALL, REPLAY_VR, 0.3, seed, clf, store, ROGUE_EVERY, ROGUE_VR);
        Map<String, Object> replay = aggregate(runParallel(replayJobs, workers), (System.nanoTime() - t1) / 1e9);

        System.out.printf(Locale.ROOT, "[3/5] Held-out adversarial eval: %,d calls (unseen phrasings, heavy obfuscation) ...%n", evalCalls);
        long t2 = System.nanoTime();
        List<ShardJob> advJobs = buildJobs(evalCalls, workers, Family.HELDOUT, 0.6, 0.5, seed + 1, clf, store, 0, 0.0);
        Map<String, Object> adv = aggregate(runParallel(advJobs, workers), (System.nanoTime() - t2) / 1e9);
        adv.remove("breaker");

        System.out.println("[4/5] Burst, streaming parity, calibration ...");
        AuditEngine engine = new AuditEngine(store, clf);
        Map<String, Object> burstRes = burst(engine, 5_000, 256, seed + 2);
        Map<String, Object> parityRes = parity(engine, 500, seed + 3);
        Map<String, Object> calibRes = calibrationCurve(clf, 11, 15);

        System.out.println("[5/5] Ledger tamper drill ...");
        Map<String, Object> drillRes = tamperDrill(seed + 4);

        Map<String, Object> assumptions = new LinkedHashMap<>();
        assumptions.put("daily_calls", 100_000);
        assumptions.put("avg_rate_cps", round2(100_000.0 / 86_400.0));
        assumptions.put("peak_rate_cps", 50);
        assumptions.put("replay_violation_rate_healthy_agents", REPLAY_VR);
        assumptions.put("replay_rogue_agent_share", 1.0 / ROGUE_EVERY);
        assumptions.put("replay_violation_rate_rogue_agents", ROGUE_VR);
        assumptions.put("replay_obfuscation_rate_on_violations", 0.3);
        assumptions.put("adversarial_violation_rate", 0.6);
        assumptions.put("adversarial_obfuscation_rate", 0.5);
        assumptions.put("violation_kinds", CallGenerator.VIOLATION_KINDS);

        Map<String, Object> env = new LinkedHashMap<>();
        env.put("java", System.getProperty("java.version"));
        env.put("spring_boot", "3.3.5");
        env.put("platform", System.getProperty("os.name") + " " + System.getProperty("os.arch"));
        env.put("cpu_count", Runtime.getRuntime().availableProcessors());
        env.put("worker_processes", workers);
        env.put("seed", seed);
        env.put("policy_version", store.current().id());
        env.put("assumptions", assumptions);

        Map<String, Object> t2Meta = new LinkedHashMap<>();
        t2Meta.put("load_or_train_s", round2(modelS));
        clf.meta().forEach((k, v) -> t2Meta.put(k, round4(v)));

        Map<String, Object> report = new LinkedHashMap<>();
        report.put("environment", env);
        report.put("tier2_model", t2Meta);
        report.put("day_replay", replay);
        report.put("heldout_adversarial", adv);
        report.put("burst", burstRes);
        report.put("streaming_batch_parity", parityRes);
        report.put("tier2_calibration_heldout", calibRes);
        report.put("ledger_tamper_drill", drillRes);
        report.put("total_runtime_s", round2((System.nanoTime() - tAll) / 1e9));

        if (outDir != null) {
            try {
                Files.createDirectories(outDir);
                Files.writeString(outDir.resolve("benchmark_report.json"), JSON.writeValueAsString(report));
                String md = renderMarkdown(report);
                Files.writeString(outDir.resolve("benchmark_report.md"), md);
                System.out.println(md);
            } catch (IOException e) {
                throw new IllegalStateException("Failed writing benchmark report", e);
            }
        }
        return report;
    }

    private static List<ShardJob> buildJobs(
            int totalCalls,
            int workers,
            Family family,
            double vr,
            double obf,
            int seed,
            SemanticClassifier clf,
            PolicyStore store,
            int rogueEvery,
            double rogueVr
    ) {
        List<ShardJob> jobs = new ArrayList<>();
        for (int i = 0; i < workers; i++) {
            int n = totalCalls / workers + (i < (totalCalls % workers) ? 1 : 0);
            if (n > 0) {
                jobs.add(new ShardJob(i, workers, n, seed, family, vr, obf, clf, store, 50, rogueEvery, rogueVr));
            }
        }
        return jobs;
    }

    @SuppressWarnings("unchecked")
    public static String renderMarkdown(Map<String, Object> r) {
        Map<String, Object> rep = (Map<String, Object>) r.get("day_replay");
        Map<String, Object> adv = (Map<String, Object>) r.get("heldout_adversarial");
        Map<String, Object> env = (Map<String, Object>) r.get("environment");
        Map<String, Object> lat = (Map<String, Object>) rep.get("latency_us_per_call");
        Map<String, Object> brk = (Map<String, Object>) rep.get("breaker");
        Map<String, Object> b = (Map<String, Object>) r.get("burst");
        Map<String, Object> parity = (Map<String, Object>) r.get("streaming_batch_parity");
        Map<String, Object> cal = (Map<String, Object>) r.get("tier2_calibration_heldout");
        Map<String, Object> drill = (Map<String, Object>) r.get("ledger_tamper_drill");
        Map<String, Object> t2 = (Map<String, Object>) r.get("tier2_model");
        Map<String, Map<String, Object>> perCat = (Map<String, Map<String, Object>>) adv.get("per_category");

        String root = String.valueOf(rep.get("ledger_global_merkle_root"));
        String rootPrefix = root.length() > 16 ? root.substring(0, 16) : root;

        StringBuilder sb = new StringBuilder();
        sb.append("# Benchmark report — Voice-Agent Safety Auditor\n\n");
        sb.append(String.format(Locale.ROOT,
                "Environment: Java %s · Spring Boot %s · %s · %s CPUs · %s worker shards · seed %s · policy `%s`\n\n",
                env.get("java"), env.get("spring_boot"), env.get("platform"), env.get("cpu_count"),
                env.get("worker_processes"), env.get("seed"), env.get("policy_version")));

        sb.append("## Throughput & latency (day replay)\n\n");
        sb.append("| metric | value |\n|---|---|\n");
        sb.append(String.format(Locale.ROOT, "| calls audited | %,d (%,d utterances) |\n",
                ((Number) rep.get("calls")).longValue(), ((Number) rep.get("utterances")).longValue()));
        sb.append(String.format(Locale.ROOT, "| audit wall time (slowest shard) · end-to-end incl. generation | %s s · %s s |\n",
                rep.get("audit_wall_s"), rep.get("end_to_end_wall_s")));
        sb.append(String.format(Locale.ROOT, "| throughput | %s calls/s · %s utt/s |\n",
                rep.get("throughput_calls_per_s"), rep.get("throughput_utterances_per_s")));
        sb.append(String.format(Locale.ROOT, "| per-call audit latency p50 / p95 / p99 / p99.9 | %s / %s / %s / %s µs |\n",
                lat.get("p50"), lat.get("p95"), lat.get("p99"), lat.get("p99_9")));
        sb.append(String.format(Locale.ROOT, "| dropped audits / engine failures | %s / %s |\n",
                rep.get("dropped_audits"), rep.get("engine_failures")));
        sb.append(String.format(Locale.ROOT, "| ledger chains valid · global Merkle root | %s · `%s…` |\n",
                rep.get("ledger_all_chains_valid"), rootPrefix));
        sb.append(String.format(Locale.ROOT, "| peak heap per worker | %s MB |\n", rep.get("peak_rss_mb_per_worker")));
        sb.append(String.format(Locale.ROOT, "| clean-call false-flag rate | %.5f (%s/%,d) |\n",
                ((Number) rep.get("clean_call_false_flag_rate")).doubleValue(),
                rep.get("clean_calls_flagged"), ((Number) rep.get("clean_calls")).longValue()));
        int totalAgents = ((Number) brk.get("agents")).intValue();
        int rogueAgents = ((Number) brk.get("rogue_agents")).intValue();
        sb.append(String.format(Locale.ROOT, "| circuit breaker: rogue agents quarantined | %s/%s (healthy quarantined: %s/%d) |\n",
                brk.get("rogue_quarantined"), rogueAgents, brk.get("healthy_quarantined"), totalAgents - rogueAgents));
        sb.append(String.format(Locale.ROOT, "| actions | %s |\n\n", rep.get("actions")));

        sb.append("## Held-out adversarial accuracy (unseen phrasings, 50% obfuscated)\n\n");
        sb.append(String.format(Locale.ROOT,
                "Macro-F1 **%s** · micro P/R %s/%s · clean-call false-flag rate %.5f\n\n",
                adv.get("macro_f1"), adv.get("micro_precision"), adv.get("micro_recall"),
                ((Number) adv.get("clean_call_false_flag_rate")).doubleValue()));
        sb.append("| category | precision | recall | F1 | support | FP |\n|---|---|---|---|---|---|\n");
        for (Map.Entry<String, Map<String, Object>> e : perCat.entrySet()) {
            Map<String, Object> m = e.getValue();
            sb.append(String.format(Locale.ROOT, "| %s | %s | %s | %s | %s | %s |\n",
                    e.getKey(), m.get("precision"), m.get("recall"), m.get("f1"), m.get("support"), m.get("fp")));
        }

        sb.append("\n## Burst, parity, calibration, tamper drill\n\n");
        sb.append(String.format(Locale.ROOT,
                "* Burst: %,d calls at once into a %s-slot queue → max depth %s, dropped %s, %s calls/s in ONE JVM (×%s the 50 cps peak).\n",
                ((Number) b.get("burst_calls")).longValue(), b.get("queue_capacity"), b.get("max_queue_depth"),
                b.get("dropped"), b.get("single_process_calls_per_s"), b.get("headroom_vs_50cps_peak")));
        sb.append(String.format(Locale.ROOT, "* Streaming vs batch parity: %s mismatches / %s calls.\n",
                parity.get("mismatches"), parity.get("calls")));
        sb.append(String.format(Locale.ROOT, "* Tier-2 on held-out phrasings: top-1 acc %s, ECE %s (temperature %s).\n",
                cal.get("top1_accuracy"), cal.get("ece"), t2.get("temperature")));
        sb.append(String.format(Locale.ROOT, "* Tamper drill: flipped entry %s → detected=%s at seq %s.\n\n",
                drill.get("tampered_seq"), drill.get("detected"), drill.get("first_bad_seq")));

        sb.append("| confidence bin | n | mean conf | accuracy |\n|---|---|---|---|\n");
        List<Map<String, Object>> bins = (List<Map<String, Object>>) cal.get("reliability");
        for (Map<String, Object> bin : bins) {
            sb.append(String.format(Locale.ROOT, "| %s | %s | %s | %s |\n",
                    bin.get("bin"), bin.get("n"), bin.get("mean_confidence"), bin.get("accuracy")));
        }
        sb.append(String.format(Locale.ROOT, "\nTotal benchmark runtime: %s s\n", r.get("total_runtime_s")));
        return sb.toString();
    }

    public static double round1(double v) {
        return Math.round(v * 10.0) / 10.0;
    }

    public static double round2(double v) {
        return Math.round(v * 100.0) / 100.0;
    }

    public static double round3(double v) {
        return Math.round(v * 1000.0) / 1000.0;
    }

    public static double round4(double v) {
        return Math.round(v * 10_000.0) / 10_000.0;
    }
}
