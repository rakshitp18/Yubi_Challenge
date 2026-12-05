package com.yubi.auditor.service;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.yubi.auditor.engine.AsyncAuditPipeline;
import com.yubi.auditor.engine.AuditEngine;
import com.yubi.auditor.engine.AuditLedger.VerifyResult;
import com.yubi.auditor.engine.CallSession;
import com.yubi.auditor.engine.EngineMetrics;
import com.yubi.auditor.engine.FlowVerifier.TraceEntry;
import com.yubi.auditor.engine.PolicyStore;
import com.yubi.auditor.engine.TextNormalizer;
import com.yubi.auditor.engine.Tier2Classifier;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.service.ConsoleService.CallForensicsResult;
import com.yubi.auditor.service.ConsoleService.InAppBenchmarkRunner;
import com.yubi.auditor.service.ConsoleService.TrafficStreamController;
import com.yubi.auditor.simulator.BenchmarkRunner;
import jakarta.annotation.PostConstruct;
import jakarta.annotation.PreDestroy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;

@Service
public class AuditorRuntime {

    public static final int MAX_OPEN_SESSIONS = 10_000;
    public static final int MAX_STORED_VERDICTS = 2_000;

    public static final class SessionRecord {
        public final CallSession session;
        public final Map<String, Object> cleanMeta;
        public final List<Utterance> utts = new ArrayList<>();
        public final long t0Open;
        public long activeNs;
        public final List<Map<String, Object>> turnLogs = new ArrayList<>();

        public SessionRecord(CallSession session, Map<String, Object> cleanMeta, long t0Open) {
            this.session = session;
            this.cleanMeta = cleanMeta;
            this.t0Open = t0Open;
        }
    }

    private final ObjectMapper mapper = new ObjectMapper()
            .registerModule(new JavaTimeModule())
            .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS)
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);

    private final AuditEngine engine;
    private final AsyncAuditPipeline pipe;
    private final TelemetryTracker telemetry = new TelemetryTracker();
    private final TrafficStreamController traffic = new TrafficStreamController();
    private final InAppBenchmarkRunner bench;
    private volatile String liveYaml;

    private final Map<String, SessionRecord> sessions = Collections.synchronizedMap(new LinkedHashMap<>());
    private final Map<String, Map<String, Object>> verdicts = Collections.synchronizedMap(
            new LinkedHashMap<>(256, 0.75f, false) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<String, Map<String, Object>> eldest) {
                    return size() > MAX_STORED_VERDICTS;
                }
            }
    );
    private ScheduledExecutorService policyWatcher;

    @Autowired
    public AuditorRuntime(
            @Value("${yubi.policy-path:}") String policyPath,
            @Value("${yubi.model-dir:artifacts}") String modelDir,
            @Value("${yubi.reports-dir:reports}") String reportsDir
    ) {
        PolicyStore store = PolicyStore.defaultStore(policyPath);
        Tier2Classifier.SemanticClassifier clf = Tier2Classifier.loadOrTrain(Path.of(modelDir));
        this.engine = new AuditEngine(store, clf);
        this.pipe = new AsyncAuditPipeline(engine, 4, 1024);
        this.bench = new InAppBenchmarkRunner(Path.of(reportsDir));
        this.liveYaml = store.rawText();
    }

    public AuditorRuntime(AuditEngine customEngine, Path reportsDir) {
        this.engine = customEngine;
        this.pipe = new AsyncAuditPipeline(customEngine, 4, 1024);
        this.bench = new InAppBenchmarkRunner(reportsDir);
        this.liveYaml = customEngine.store().rawText();
    }

    @PostConstruct
    public void start() {
        pipe.start();
        policyWatcher = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "policy-watcher");
            t.setDaemon(true);
            return t;
        });
        policyWatcher.scheduleWithFixedDelay(() -> {
            try {
                if (engine.store().reloadIfChanged()) {
                    liveYaml = engine.store().rawText();
                }
            } catch (Exception ignored) {
                // fail-safe
            }
        }, 2, 2, TimeUnit.SECONDS);
    }

    @PreDestroy
    public void stop() {
        if (policyWatcher != null) {
            policyWatcher.shutdownNow();
        }
        traffic.stop();
        bench.stop();
        try {
            pipe.stop();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    public AuditEngine engine() {
        return engine;
    }

    public AsyncAuditPipeline pipe() {
        return pipe;
    }

    public TelemetryTracker telemetry() {
        return telemetry;
    }

    public TrafficStreamController traffic() {
        return traffic;
    }

    public InAppBenchmarkRunner bench() {
        return bench;
    }

    public String liveYaml() {
        return liveYaml;
    }

    public void setLiveYaml(String liveYaml) {
        this.liveYaml = liveYaml;
    }

    public Map<String, SessionRecord> sessions() {
        return sessions;
    }

    public Map<String, Map<String, Object>> verdicts() {
        return verdicts;
    }

    public ObjectMapper mapper() {
        return mapper;
    }

    public void remember(
            CallTranscript call,
            AuditVerdict v,
            List<TraceEntry> trace,
            boolean detailed,
            Map<String, Object> extraMeta
    ) {
        telemetry.record(v);
        List<TraceEntry> effectiveTrace = trace;
        Map<String, Object> forensics = null;
        if (detailed) {
            CallForensicsResult cfr = ConsoleService.buildCallForensics(engine, call, v, extraMeta);
            forensics = cfr.forensics();
            if (effectiveTrace == null) {
                effectiveTrace = cfr.trace();
            }
        }
        Map<String, Object> verdictMap = mapper.convertValue(v, new TypeReference<>() {
        });
        List<Map<String, Object>> redactedUtts = new ArrayList<>(call.utterances().size());
        for (Utterance u : call.utterances()) {
            String red = TextNormalizer.redact(u.text());
            if (red.length() > 400) red = red.substring(0, 400);
            Map<String, Object> um = new LinkedHashMap<>();
            um.put("idx", u.indexValue());
            um.put("speaker", u.speaker().getValue());
            um.put("text", red);
            redactedUtts.add(um);
        }
        Map<String, Object> rec = new LinkedHashMap<>();
        rec.put("verdict", verdictMap);
        rec.put("utterances", redactedUtts);
        rec.put("fsm_trace", effectiveTrace != null ? effectiveTrace : List.of());
        rec.put("forensics", forensics);
        verdicts.put(call.callId(), rec);
    }

    public Map<String, Object> metricsPayload() {
        EngineMetrics m = engine.metrics();
        long calls = m.calls();
        double up = Math.max(1e-9, (System.currentTimeMillis() / 1000.0) - m.startedSeconds());

        Map<String, Object> q = new LinkedHashMap<>();
        q.put("submitted", pipe.submitted());
        q.put("completed", pipe.completed());
        q.put("max_depth", pipe.maxDepth());
        q.put("depth", pipe.depth());
        q.put("capacity", pipe.capacity());

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("calls", calls);
        out.put("utterances", m.utterances());
        out.put("uptime_s", BenchmarkRunner.round1(up));
        out.put("calls_per_s", BenchmarkRunner.round2(calls / up));
        out.put("actions", m.actions());
        out.put("categories", m.categories());
        out.put("tiers", m.tiers());
        out.put("latency_us", m.latencyPercentiles());
        out.put("failures", m.failures());
        out.put("breaker_open", engine.breaker().snapshot());
        out.put("breaker_trips", engine.breaker().trips());
        out.put("policy", engine.store().current().id());
        out.put("policy_reloads", engine.store().reloadCount());
        out.put("policy_last_error", engine.store().lastError());
        out.put("ledger_length", engine.ledger().size());
        out.put("ledger_head", engine.ledger().head());
        out.put("queue", q);
        out.put("open_sessions", sessions.size());
        out.put("tier2_meta", engine.classifier() != null ? engine.classifier().meta() : Map.of());
        return out;
    }

    @SuppressWarnings("unchecked")
    public Map<String, Object> overviewPayload() {
        int ledgerSize = engine.ledger().size();
        VerifyResult vr = ledgerSize <= 2_000 ? engine.ledger().verify() : new VerifyResult(true, null);
        Map<String, Object> fleet = ConsoleService.breakerFleetSnapshot(engine, telemetry);

        Map<String, Object> benchMap = new LinkedHashMap<>();
        benchMap.put("running", bench.isRunning());
        benchMap.put("phase", bench.phase());
        benchMap.put("progress_pct", bench.total() > 0 ? BenchmarkRunner.round1((100.0 * bench.completed()) / bench.total()) : 0.0);
        benchMap.put("live_cps", BenchmarkRunner.round1(bench.liveCps()));
        benchMap.put("has_report", bench.liveReport() != null || bench.diskReport() != null);

        Map<String, Object> ledgerSummary = new LinkedHashMap<>();
        ledgerSummary.put("segment_id", engine.ledger().segmentId());
        ledgerSummary.put("length", ledgerSize);
        ledgerSummary.put("head", engine.ledger().head());
        ledgerSummary.put("merkle_root", ledgerSize <= 2_000 ? engine.ledger().merkleRoot() : "");
        ledgerSummary.put("ok", vr.ok());
        ledgerSummary.put("first_bad_seq", vr.firstBadSeq());

        List<Map<String, Object>> recent = engine.metrics().recentSnapshot();
        int from = Math.max(0, recent.size() - 80);
        List<Map<String, Object>> recentTailRev = new ArrayList<>(recent.subList(from, recent.size()));
        Collections.reverse(recentTailRev);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("metrics", metricsPayload());
        out.put("series", telemetry.series(60));
        out.put("breakers_summary", fleet.get("summary"));
        out.put("breaker_config", fleet.get("config"));
        out.put("traffic", traffic.status());
        out.put("benchmark", benchMap);
        out.put("ledger_summary", ledgerSummary);
        out.put("recent", recentTailRev);
        return out;
    }
}
