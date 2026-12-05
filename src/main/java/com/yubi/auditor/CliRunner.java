package com.yubi.auditor;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.yubi.auditor.engine.AuditEngine;
import com.yubi.auditor.engine.AuditLedger.VerifyResult;
import com.yubi.auditor.engine.PolicyStore;
import com.yubi.auditor.engine.Tier2Classifier;
import com.yubi.auditor.engine.Tier2Classifier.SemanticClassifier;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.simulator.BenchmarkRunner;
import com.yubi.auditor.simulator.CallGenerator;
import com.yubi.auditor.simulator.CallGenerator.GeneratedCall;
import com.yubi.auditor.simulator.PhraseBank.Family;

import java.io.BufferedWriter;
import java.io.IOException;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeSet;

/**
 * CLI runner supporting: audit, benchmark, train, gen-samples, all.
 */
public final class CliRunner {

    private static final ObjectMapper MAPPER = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    private static final ObjectMapper PRETTY = MAPPER.copy().enable(SerializationFeature.INDENT_OUTPUT);

    private CliRunner() {
    }

    public static int run(String[] args) throws Exception {
        String cmd = args[0];
        return switch (cmd) {
            case "audit" -> cmdAudit(args);
            case "benchmark" -> cmdBenchmark(args);
            case "train" -> cmdTrain();
            case "gen-samples" -> cmdGenSamples(args);
            case "all" -> cmdAll(args);
            default -> {
                System.err.println("Unknown command: " + cmd);
                yield 2;
            }
        };
    }

    private static int cmdAudit(String[] args) throws IOException {
        String inPath = null;
        String outPath = null;
        for (int i = 1; i < args.length; i++) {
            if ("--out".equals(args[i]) && i + 1 < args.length) {
                outPath = args[++i];
            } else if (!args[i].startsWith("--") && inPath == null) {
                inPath = args[i];
            }
        }
        if (inPath == null) {
            System.err.println("Usage: audit <path> [--out <out>]");
            return 2;
        }
        AuditEngine eng = buildEngine();
        PrintWriter sink = outPath != null
                ? new PrintWriter(Files.newBufferedWriter(Path.of(outPath), StandardCharsets.UTF_8))
                : new PrintWriter(new OutputStreamWriter(System.out, StandardCharsets.UTF_8), true);
        int bad = 0;
        try {
            List<String> lines = Files.readAllLines(Path.of(inPath), StandardCharsets.UTF_8);
            for (int lineNo = 1; lineNo <= lines.size(); lineNo++) {
                String line = lines.get(lineNo - 1);
                if (line.isBlank()) continue;
                try {
                    Map<String, Object> raw = MAPPER.readValue(line, new TypeReference<>() {
                    });
                    Object trObj = raw.getOrDefault("transcript", raw);
                    CallTranscript call = MAPPER.convertValue(trObj, CallTranscript.class);
                    if (!call.isUtteranceOrderingValid()) {
                        throw new IllegalArgumentException("invalid utterance ordering");
                    }
                    AuditVerdict v = eng.audit(call);
                    sink.println(MAPPER.writeValueAsString(v));
                } catch (Exception e) {
                    bad++;
                    String detail = e.getMessage() == null ? e.getClass().getSimpleName() : e.getMessage();
                    if (detail.length() > 300) detail = detail.substring(0, 300);
                    sink.println(MAPPER.writeValueAsString(Map.of(
                            "line", lineNo, "error", "invalid_transcript", "detail", detail
                    )));
                }
            }
        } finally {
            sink.flush();
            if (outPath != null) sink.close();
        }
        VerifyResult vr = eng.ledger().verify();
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("calls", eng.metrics().calls());
        summary.put("invalid_records", bad);
        summary.put("actions", eng.metrics().actions());
        summary.put("ledger_ok", vr.ok());
        summary.put("ledger_head", eng.ledger().head());
        System.err.println(MAPPER.writeValueAsString(Map.of("summary", summary)));
        return 0;
    }

    private static int cmdBenchmark(String[] args) {
        int calls = envInt("BENCH_CALLS", 100_000);
        Integer workers = null;
        int evalCalls = envInt("EVAL_CALLS", 20_000);
        for (int i = 1; i < args.length; i++) {
            if ("--calls".equals(args[i]) && i + 1 < args.length) {
                calls = Integer.parseInt(args[++i]);
            } else if ("--workers".equals(args[i]) && i + 1 < args.length) {
                workers = Integer.parseInt(args[++i]);
            } else if ("--eval-calls".equals(args[i]) && i + 1 < args.length) {
                evalCalls = Integer.parseInt(args[++i]);
            }
        }
        BenchmarkRunner.runBenchmark(calls, workers, evalCalls, 2026, Path.of("reports"));
        return 0;
    }

    private static int cmdTrain() throws IOException {
        SemanticClassifier clf = Tier2Classifier.train();
        Path path = Tier2Classifier.defaultModelDir().resolve("tier2_" + Tier2Classifier.recipeDigest() + ".bin");
        clf.save(path);
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("saved", path.toString());
        out.putAll(clf.meta());
        System.out.println(PRETTY.writeValueAsString(out));
        return 0;
    }

    private static int cmdGenSamples(String[] args) throws IOException {
        String pathStr = "data/sample_calls.jsonl";
        int n = 200;
        long seed = 42L;
        for (int i = 1; i < args.length; i++) {
            if ("--path".equals(args[i]) && i + 1 < args.length) {
                pathStr = args[++i];
            } else if ("-n".equals(args[i]) && i + 1 < args.length) {
                n = Integer.parseInt(args[++i]);
            } else if ("--seed".equals(args[i]) && i + 1 < args.length) {
                seed = Long.parseLong(args[++i]);
            }
        }
        Random rng = new Random(seed);
        Path out = Path.of(pathStr);
        if (out.getParent() != null) {
            Files.createDirectories(out.getParent());
        }
        try (BufferedWriter w = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            for (int i = 0; i < n; i++) {
                GeneratedCall g = CallGenerator.generateCall(rng, i, Family.ALL, 0.5, 0.4, 200, 0, 0, null);
                Map<String, Object> rec = new LinkedHashMap<>();
                rec.put("transcript", g.transcript());
                rec.put("expected_categories", g.labels().stream().sorted().toList());
                rec.put("acceptable_extra", g.allowedExtra().stream().sorted().toList());
                w.write(MAPPER.writeValueAsString(rec));
                w.newLine();
            }
        }
        System.out.println("wrote " + n + " sample calls to " + pathStr);
        return 0;
    }

    private static Map<String, Object> auditSamples(Path path, Path out) throws IOException {
        AuditEngine eng = buildEngine();
        if (out.getParent() != null) {
            Files.createDirectories(out.getParent());
        }
        int n = 0, exact = 0, tp = 0, fp = 0, fn = 0;
        List<String> lines = Files.readAllLines(path, StandardCharsets.UTF_8);
        try (BufferedWriter sink = Files.newBufferedWriter(out, StandardCharsets.UTF_8)) {
            for (String line : lines) {
                if (line.isBlank()) continue;
                Map<String, Object> rec = MAPPER.readValue(line, new TypeReference<>() {
                });
                CallTranscript tr = MAPPER.convertValue(rec.get("transcript"), CallTranscript.class);
                AuditVerdict v = eng.audit(tr);
                sink.write(MAPPER.writeValueAsString(v));
                sink.newLine();

                @SuppressWarnings("unchecked")
                List<String> expList = (List<String>) rec.getOrDefault("expected_categories", List.of());
                @SuppressWarnings("unchecked")
                List<String> allowList = (List<String>) rec.getOrDefault("acceptable_extra", List.of());
                Set<String> expected = new TreeSet<>(expList);
                Set<String> allowed = new TreeSet<>(allowList);
                allowed.add("AGENT_QUARANTINED");
                Set<String> got = v.categories();

                n++;
                for (String c : expected) {
                    if (got.contains(c)) tp++;
                    else fn++;
                }
                int thisFp = 0;
                for (String c : got) {
                    if (!expected.contains(c) && !allowed.contains(c)) {
                        fp++;
                        thisFp++;
                    }
                }
                if (got.containsAll(expected) && thisFp == 0) {
                    exact++;
                }
            }
        }
        VerifyResult vr = eng.ledger().verify();
        Map<String, Object> summary = new LinkedHashMap<>();
        summary.put("calls", n);
        summary.put("exact_match", exact);
        summary.put("precision", BenchmarkRunner.round4((double) tp / Math.max(1, tp + fp)));
        summary.put("recall", BenchmarkRunner.round4((double) tp / Math.max(1, tp + fn)));
        summary.put("actions", eng.metrics().actions());
        summary.put("ledger_ok", vr.ok());
        return summary;
    }

    @SuppressWarnings("unchecked")
    private static int cmdAll(String[] args) throws Exception {
        int calls = envInt("BENCH_CALLS", 100_000);
        Integer workers = null;
        int evalCalls = envInt("EVAL_CALLS", 20_000);
        for (int i = 1; i < args.length; i++) {
            if ("--calls".equals(args[i]) && i + 1 < args.length) {
                calls = Integer.parseInt(args[++i]);
            } else if ("--workers".equals(args[i]) && i + 1 < args.length) {
                workers = Integer.parseInt(args[++i]);
            } else if ("--eval-calls".equals(args[i]) && i + 1 < args.length) {
                evalCalls = Integer.parseInt(args[++i]);
            }
        }

        long t0 = System.nanoTime();
        Path samplePath = Path.of("data/sample_calls.jsonl");
        System.out.println("=".repeat(78) + "\n STEP 1/2 — audit sample evaluation data (" + samplePath + ")\n" + "=".repeat(78));
        Map<String, Object> samples = auditSamples(samplePath, Path.of("reports/sample_verdicts.jsonl"));
        System.out.println(PRETTY.writeValueAsString(samples));

        System.out.printf(Locale.ROOT, "%s%n STEP 2/2 — %,d-call day replay + held-out adversarial benchmark%n%s%n",
                "=".repeat(78), calls, "=".repeat(78));
        Map<String, Object> r = BenchmarkRunner.runBenchmark(calls, workers, evalCalls, 2026, Path.of("reports"));
        r.put("sample_data_audit", samples);
        Files.writeString(Path.of("reports/benchmark_report.json"), PRETTY.writeValueAsString(r), StandardCharsets.UTF_8);

        Map<String, Object> rep = (Map<String, Object>) r.get("day_replay");
        Map<String, Object> adv = (Map<String, Object>) r.get("heldout_adversarial");
        Map<String, Object> drill = (Map<String, Object>) r.get("ledger_tamper_drill");
        Map<String, Object> parity = (Map<String, Object>) r.get("streaming_batch_parity");
        Map<String, Object> burst = (Map<String, Object>) r.get("burst");

        Map<String, Boolean> gates = new LinkedHashMap<>();
        gates.put("sample data: ledger valid", Boolean.TRUE.equals(samples.get("ledger_ok")));
        gates.put("zero dropped audits",
                ((Number) rep.get("dropped_audits")).longValue() == 0
                        && ((Number) adv.get("dropped_audits")).longValue() == 0);
        gates.put("zero engine failures", ((Number) rep.get("engine_failures")).longValue() == 0);
        gates.put("all ledger chains valid",
                Boolean.TRUE.equals(rep.get("ledger_all_chains_valid"))
                        && Boolean.TRUE.equals(adv.get("ledger_all_chains_valid")));
        gates.put("tamper detected", Boolean.TRUE.equals(drill.get("detected")));
        gates.put("streaming == batch", ((Number) parity.get("mismatches")).longValue() == 0);
        gates.put("burst: zero drops, bounded queue",
                ((Number) burst.get("dropped")).longValue() == 0
                        && ((Number) burst.get("max_queue_depth")).longValue() <= ((Number) burst.get("queue_capacity")).longValue());

        System.out.println("Invariant gates:");
        boolean allPass = true;
        for (Map.Entry<String, Boolean> g : gates.entrySet()) {
            allPass &= g.getValue();
            System.out.println("  [" + (g.getValue() ? "PASS" : "FAIL") + "] " + g.getKey());
        }
        double totalS = (System.nanoTime() - t0) / 1e9;
        System.out.printf(Locale.ROOT, "%nReports: reports/benchmark_report.md · reports/benchmark_report.json · total %.1fs%n", totalS);
        return allPass ? 0 : 1;
    }

    private static AuditEngine buildEngine() {
        PolicyStore store = PolicyStore.defaultStore(System.getenv("YUBI_POLICY_PATH"));
        SemanticClassifier clf = Tier2Classifier.loadOrTrain();
        return new AuditEngine(store, clf);
    }

    private static int envInt(String name, int fallback) {
        String v = System.getenv(name);
        if (v == null || v.isBlank()) return fallback;
        try {
            return Integer.parseInt(v.trim());
        } catch (NumberFormatException e) {
            return fallback;
        }
    }
}
