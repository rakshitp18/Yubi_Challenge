package com.yubi.auditor.web;

import com.fasterxml.jackson.annotation.JsonProperty;
import com.yubi.auditor.engine.AuditLedger.VerifyResult;
import com.yubi.auditor.engine.PolicyModels.CompiledEvent;
import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.CallTranscript;
import com.yubi.auditor.model.StreamDecision;
import com.yubi.auditor.model.Utterance;
import com.yubi.auditor.service.AuditorRuntime;
import com.yubi.auditor.service.AuditorRuntime.SessionRecord;
import com.yubi.auditor.service.ConsoleService;
import com.yubi.auditor.service.ConsoleService.TurnForensicsResult;
import com.yubi.auditor.simulator.BenchmarkRunner;
import com.yubi.auditor.simulator.CallGenerator;
import com.yubi.auditor.simulator.CallGenerator.GeneratedCall;
import com.yubi.auditor.simulator.PhraseBank.Family;
import com.yubi.auditor.web.ApiExceptionHandler.ApiStatusException;
import jakarta.validation.ConstraintViolation;
import jakarta.validation.Valid;
import jakarta.validation.Validator;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.servlet.mvc.method.annotation.SseEmitter;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

@RestController
public class AuditorController {

    private final AuditorRuntime runtime;
    private final Validator validator;

    public AuditorController(AuditorRuntime runtime, Validator validator) {
        this.runtime = runtime;
        this.validator = validator;
    }

    public record UtteranceInspectReq(
            @NotNull @Size(max = 10_000) String text,
            String speaker,
            String product,
            @JsonProperty("call_type") String callType
    ) {
    }

    public record YamlReq(
            @NotBlank @Size(min = 1, max = 200_000) @JsonProperty("yaml_text") String yamlText
    ) {
    }

    public record BreakerDrillReq(
            @NotBlank @Size(min = 1, max = 128)
            @Pattern(regexp = "^[A-Za-z0-9_\\-:.]+$")
            @JsonProperty("agent_id") String agentId,
            String mode,
            @Min(1) @Max(600) Integer count
    ) {
    }

    public record TamperReq(Integer seq) {
    }

    public record TrafficReq(
            @JsonProperty("rate_cps") Double rateCps,
            @JsonProperty("violation_rate") Double violationRate,
            @JsonProperty("obfuscation_rate") Double obfuscationRate,
            @JsonProperty("rogue_share") Double rogueShare
    ) {
    }

    public record BenchmarkRunReq(
            @Min(500) @Max(50_000) Integer calls,
            @Min(200) @Max(20_000) @JsonProperty("eval_calls") Integer evalCalls,
            @Min(200) @Max(5_000) @JsonProperty("burst_calls") Integer burstCalls
    ) {
    }

    @GetMapping("/healthz")
    public Map<String, Object> healthz() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("ok", true);
        m.put("policy", runtime.engine().store().current().id());
        m.put("tier2", runtime.engine().classifier() != null);
        return m;
    }

    @GetMapping("/v1/overview")
    public Map<String, Object> overview() {
        return runtime.overviewPayload();
    }

    @GetMapping(value = "/v1/stream/events", produces = MediaType.TEXT_EVENT_STREAM_VALUE)
    public ResponseEntity<SseEmitter> streamEvents() {
        SseEmitter emitter = new SseEmitter(0L);
        AtomicBoolean active = new AtomicBoolean(true);
        ScheduledExecutorService exec = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "sse-overview");
            t.setDaemon(true);
            return t;
        });

        Runnable cleanup = () -> {
            if (active.compareAndSet(true, false)) {
                exec.shutdownNow();
            }
        };
        emitter.onCompletion(cleanup);
        emitter.onTimeout(cleanup);
        emitter.onError(err -> cleanup.run());

        exec.scheduleWithFixedDelay(() -> {
            if (!active.get()) {
                return;
            }
            try {
                String json = runtime.mapper().writeValueAsString(runtime.overviewPayload());
                emitter.send(SseEmitter.event().name("snapshot").data(json));
            } catch (IOException | IllegalStateException e) {
                cleanup.run();
                try {
                    emitter.complete();
                } catch (Exception ignored) {
                    // ignore
                }
            }
        }, 0, 750, TimeUnit.MILLISECONDS);

        HttpHeaders headers = new HttpHeaders();
        headers.setCacheControl("no-cache");
        headers.set("X-Accel-Buffering", "no");
        return new ResponseEntity<>(emitter, headers, HttpStatus.OK);
    }

    @PostMapping("/v1/audit")
    public AuditVerdict audit(@Valid @RequestBody CallTranscript call) throws Exception {
        AuditVerdict v = runtime.pipe().audit(call);
        runtime.remember(call, v, null, true, null);
        return v;
    }

    @PostMapping("/v1/audit/parity")
    public Map<String, Object> auditParity(@Valid @RequestBody CallTranscript call) {
        return ConsoleService.checkParityEphemeral(runtime.engine(), call);
    }

    @PostMapping("/v1/inspect/utterance")
    public Map<String, Object> inspectUtterance(@Valid @RequestBody UtteranceInspectReq req) {
        String spk = req.speaker() == null ? "agent" : req.speaker();
        String prod = req.product() == null ? "personal_loan" : req.product();
        String ct = req.callType() == null ? "sales" : req.callType();
        try {
            return ConsoleService.inspectSingleUtterance(runtime.engine(), req.text(), spk, prod, ct);
        } catch (IllegalArgumentException e) {
            throw new ApiStatusException(HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage());
        }
    }

    @GetMapping("/v1/presets")
    public List<Map<String, Object>> presets(@RequestParam(required = false) Long seed) {
        return ConsoleService.buildPresets(seed);
    }

    @GetMapping("/v1/sessions")
    public List<Map<String, Object>> listSessions() {
        List<Map<String, Object>> out = new ArrayList<>();
        synchronized (runtime.sessions()) {
            for (Map.Entry<String, SessionRecord> e : runtime.sessions().entrySet()) {
                SessionRecord rec = e.getValue();
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("call_id", e.getKey());
                row.put("agent_id", rec.session.agentId());
                row.put("product", rec.session.product());
                row.put("call_type", rec.cleanMeta.getOrDefault("call_type", "service"));
                row.put("policy", rec.session.policy().id());
                row.put("utterances_seen", rec.session.utterancesSeen());
                row.put("halted_at", rec.session.haltedAt());
                row.put("strict_halt", rec.session.strictHalt());
                row.put("fsm_trace", rec.session.fsmTrace());
                out.add(row);
            }
        }
        Collections.reverse(out);
        return out;
    }

    @PostMapping("/v1/sessions")
    public Map<String, Object> openSession(
            @RequestBody Map<String, Object> meta,
            @RequestParam(name = "strict_halt", defaultValue = "true") boolean strictHaltParam
    ) {
        if (runtime.sessions().size() >= AuditorRuntime.MAX_OPEN_SESSIONS) {
            throw new ApiStatusException(HttpStatus.TOO_MANY_REQUESTS, "too many open sessions");
        }
        Map<String, Object> cleanMeta = new LinkedHashMap<>(meta);
        Object strictObj = cleanMeta.remove("strict_halt");
        boolean strict = strictObj instanceof Boolean b ? b : strictHaltParam;

        Map<String, Object> headerMap = new LinkedHashMap<>(cleanMeta);
        headerMap.put("utterances", List.of());
        CallTranscript header;
        try {
            header = runtime.mapper().convertValue(headerMap, CallTranscript.class);
        } catch (IllegalArgumentException e) {
            throw new ApiStatusException(HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage());
        }
        Set<ConstraintViolation<CallTranscript>> violations = validator.validate(header);
        if (!violations.isEmpty()) {
            String msg = violations.iterator().next().getMessage();
            throw new ApiStatusException(HttpStatus.UNPROCESSABLE_ENTITY, msg);
        }

        synchronized (runtime.sessions()) {
            if (runtime.sessions().containsKey(header.callId())) {
                throw new ApiStatusException(HttpStatus.CONFLICT, "session already open");
            }
            var session = runtime.engine().openSession(header, strict);
            runtime.sessions().put(header.callId(), new SessionRecord(session, cleanMeta, runtime.engine().nowNanos()));
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("call_id", header.callId());
            out.put("policy", session.policy().id());
            out.put("strict_halt", strict);
            return out;
        }
    }

    @GetMapping("/v1/sessions/{callId}")
    public Map<String, Object> getSession(@PathVariable String callId) {
        SessionRecord rec = runtime.sessions().get(callId);
        if (rec == null) {
            throw new ApiStatusException(HttpStatus.NOT_FOUND, "unknown session");
        }
        long mask = rec.session.fsmState().milestones();
        List<String> milestones = rec.session.policy().events().values().stream()
                .sorted(Comparator.comparingLong(CompiledEvent::bit))
                .filter(ev -> (mask & ev.bit()) != 0L)
                .map(CompiledEvent::name)
                .toList();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("call_id", callId);
        out.put("agent_id", rec.session.agentId());
        out.put("product", rec.session.product());
        out.put("call_type", rec.cleanMeta.getOrDefault("call_type", "service"));
        out.put("policy", rec.session.policy().id());
        out.put("strict_halt", rec.session.strictHalt());
        out.put("utterances_seen", rec.session.utterancesSeen());
        out.put("halted_at", rec.session.haltedAt());
        out.put("fsm_trace", rec.session.fsmTrace());
        out.put("milestones", milestones);
        out.put("turns", List.copyOf(rec.turnLogs));
        return out;
    }

    @DeleteMapping("/v1/sessions/{callId}")
    public Map<String, Object> deleteSession(@PathVariable String callId) {
        SessionRecord removed = runtime.sessions().remove(callId);
        if (removed == null) {
            throw new ApiStatusException(HttpStatus.NOT_FOUND, "unknown session");
        }
        return Map.of("deleted", true, "call_id", callId);
    }

    @PostMapping("/v1/sessions/{callId}/utterances")
    public StreamDecision feed(@PathVariable String callId, @Valid @RequestBody Utterance utt) {
        SessionRecord rec = runtime.sessions().get(callId);
        if (rec == null) {
            throw new ApiStatusException(HttpStatus.NOT_FOUND, "unknown session");
        }
        synchronized (rec) {
            if (rec.session.strictHalt() && rec.session.haltedAt() != null) {
                throw new ApiStatusException(
                        HttpStatus.CONFLICT,
                        "session " + rec.session.callId() + " halted at utterance " + rec.session.haltedAt()
                );
            }
            long tStep = runtime.engine().nowNanos();
            TurnForensicsResult res;
            try {
                res = ConsoleService.feedTurnForensics(rec.session, utt);
            } catch (IllegalArgumentException e) {
                throw new ApiStatusException(HttpStatus.UNPROCESSABLE_ENTITY, e.getMessage());
            }
            rec.activeNs += Math.max(0L, runtime.engine().nowNanos() - tStep);
            rec.utts.add(utt);
            rec.turnLogs.add(res.turnInfo());
            return res.decision();
        }
    }

    @PostMapping("/v1/sessions/{callId}/close")
    public AuditVerdict close(@PathVariable String callId) {
        SessionRecord rec = runtime.sessions().remove(callId);
        if (rec == null) {
            throw new ApiStatusException(HttpStatus.NOT_FOUND, "unknown session");
        }
        Map<String, Object> fullMap = new LinkedHashMap<>(rec.cleanMeta);
        fullMap.put("utterances", rec.utts);
        CallTranscript call = runtime.mapper().convertValue(fullMap, CallTranscript.class);
        long t0 = rec.activeNs > 0 ? (runtime.engine().nowNanos() - rec.activeNs) : rec.t0Open;
        AuditVerdict v = runtime.engine().closeSession(rec.session, call, t0);
        runtime.remember(call, v, rec.session.fsmTrace(), true, null);
        return v;
    }

    @GetMapping("/v1/metrics")
    public Map<String, Object> metrics() {
        return runtime.metricsPayload();
    }

    @GetMapping("/v1/verdicts/recent")
    public List<Map<String, Object>> recent(
            @RequestParam(defaultValue = "50") int limit,
            @RequestParam(defaultValue = "") String action,
            @RequestParam(defaultValue = "") String q
    ) {
        List<Map<String, Object>> rows = runtime.engine().metrics().recentSnapshot();
        Collections.reverse(rows);
        String actF = action.trim().toUpperCase(Locale.ROOT);
        String qF = q.trim().toLowerCase(Locale.ROOT);
        if (!actF.isEmpty() || !qF.isEmpty()) {
            List<Map<String, Object>> filtered = new ArrayList<>();
            for (Map<String, Object> r : rows) {
                if (!actF.isEmpty() && !String.valueOf(r.getOrDefault("action", "")).toUpperCase(Locale.ROOT).equals(actF)) {
                    continue;
                }
                if (!qF.isEmpty()) {
                    @SuppressWarnings("unchecked")
                    List<String> cats = (List<String>) r.getOrDefault("categories", List.of());
                    String blob = (r.getOrDefault("call_id", "") + " " + r.getOrDefault("agent_id", "") + " "
                            + String.join(" ", cats)).toLowerCase(Locale.ROOT);
                    if (!blob.contains(qF)) {
                        continue;
                    }
                }
                filtered.add(r);
            }
            rows = filtered;
        }
        int cap = Math.max(1, Math.min(limit, 200));
        return rows.size() > cap ? rows.subList(0, cap) : rows;
    }

    @GetMapping("/v1/verdicts/{callId}")
    public Map<String, Object> verdict(@PathVariable String callId) {
        Map<String, Object> found = runtime.verdicts().get(callId);
        if (found == null) {
            throw new ApiStatusException(
                    HttpStatus.NOT_FOUND,
                    "unknown call (only the most recent verdicts are retained in memory)"
            );
        }
        return found;
    }

    @GetMapping("/v1/ledger/verify")
    public Map<String, Object> ledgerVerify() {
        VerifyResult vr = runtime.engine().ledger().verify();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("ok", vr.ok());
        out.put("first_bad_seq", vr.firstBadSeq());
        out.put("length", runtime.engine().ledger().size());
        out.put("head", runtime.engine().ledger().head());
        out.put("merkle_root", runtime.engine().ledger().merkleRoot());
        return out;
    }

    @GetMapping("/v1/ledger/entries")
    public Map<String, Object> ledgerEntries(
            @RequestParam(defaultValue = "50") int limit,
            @RequestParam(defaultValue = "0") int offset,
            @RequestParam(defaultValue = "") String action,
            @RequestParam(defaultValue = "") String q
    ) {
        return ConsoleService.ledgerEntriesPage(runtime.engine().ledger(), limit, offset, action, q);
    }

    @GetMapping("/v1/ledger/proof/{seq}")
    public Map<String, Object> ledgerProof(@PathVariable int seq) {
        try {
            return ConsoleService.ledgerInclusionProof(runtime.engine().ledger(), seq);
        } catch (IndexOutOfBoundsException e) {
            throw new ApiStatusException(HttpStatus.NOT_FOUND, e.getMessage());
        }
    }

    @PostMapping("/v1/ledger/tamper-drill")
    public Map<String, Object> ledgerTamperDrill(@RequestBody(required = false) TamperReq req) {
        return ConsoleService.runLedgerTamperDrill(runtime.engine().ledger(), req != null ? req.seq() : null);
    }

    @PostMapping("/v1/ledger/checkpoint")
    public Map<String, Object> ledgerCheckpoint() {
        return runtime.engine().ledger().checkpoint("yubi-p4-worm-anchor-key".getBytes(StandardCharsets.UTF_8));
    }

    @GetMapping("/v1/policy")
    public Map<String, Object> policyInfo() {
        return ConsoleService.policySnapshotPayload(runtime.engine(), runtime.liveYaml());
    }

    @PostMapping("/v1/policy/validate")
    public Map<String, Object> policyValidate(@Valid @RequestBody YamlReq req) {
        return ConsoleService.validatePolicyYaml(req.yamlText());
    }

    @PostMapping("/v1/policy/publish")
    public Map<String, Object> policyPublish(@Valid @RequestBody YamlReq req) {
        boolean ok = runtime.engine().store().publishText(req.yamlText());
        if (ok) {
            runtime.setLiveYaml(req.yamlText());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("published", ok);
        out.put("policy", runtime.engine().store().current().id());
        out.put("reload_count", runtime.engine().store().reloadCount());
        out.put("last_error", runtime.engine().store().lastError());
        return out;
    }

    @PostMapping("/v1/policy/reload")
    public Map<String, Object> policyReload() {
        boolean changed = runtime.engine().store().reloadIfChanged();
        if (changed) {
            runtime.setLiveYaml(runtime.engine().store().rawText());
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reloaded", changed);
        out.put("policy", runtime.engine().store().current().id());
        out.put("last_error", runtime.engine().store().lastError());
        return out;
    }

    @PostMapping("/v1/policy/reset")
    public Map<String, Object> policyReset() {
        String diskText = runtime.engine().store().rawText();
        if (diskText.isEmpty()) {
            throw new ApiStatusException(HttpStatus.NOT_FOUND, "policy store has no backing file");
        }
        boolean ok = runtime.engine().store().publishText(diskText);
        if (ok) {
            runtime.setLiveYaml(diskText);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reset", ok);
        out.put("policy", runtime.engine().store().current().id());
        out.put("reload_count", runtime.engine().store().reloadCount());
        out.put("last_error", runtime.engine().store().lastError());
        return out;
    }

    @GetMapping("/v1/breakers")
    public Map<String, Object> breakers() {
        return ConsoleService.breakerFleetSnapshot(runtime.engine(), runtime.telemetry());
    }

    @PostMapping("/v1/breakers/drill")
    public Map<String, Object> breakersDrill(@Valid @RequestBody BreakerDrillReq req) throws Exception {
        String mode = req.mode() == null ? "trip" : req.mode();
        int count = req.count() == null ? 5 : req.count();
        Random rng = new Random(System.nanoTime());
        long base = runtime.engine().metrics().calls();
        List<CallTranscript> calls = new ArrayList<>(count);
        double vr = "trip".equals(mode) ? 1.0 : 0.0;

        for (int i = 0; i < count; i++) {
            GeneratedCall g = CallGenerator.generateCall(
                    rng, base + 2_000_000L + i, Family.HELDOUT, vr, 0.25, 200, 0, 0, req.agentId()
            );
            CallTranscript tr = g.transcript();
            if ("trip".equals(mode) && !g.labels().contains("PII_LEAK") && !g.labels().contains("UNAUTHORIZED_GUARANTEE")) {
                List<Utterance> utts = new ArrayList<>(tr.utterances());
                long nextOffset = utts.isEmpty() ? 0L : utts.get(utts.size() - 1).offsetMsValue() + 1_000L;
                utts.add(new Utterance(
                        utts.size(),
                        com.yubi.auditor.model.Speaker.AGENT,
                        "Trust me, this gives 100 percent guaranteed profit with zero risk.",
                        nextOffset
                ));
                tr = CallTranscript.validated(tr.callId(), tr.agentId(), tr.product(), tr.callType(), tr.startedAt(), utts);
            }
            calls.add(tr);
        }

        List<CompletableFuture<AuditVerdict>> futs = new ArrayList<>(calls.size());
        for (CallTranscript c : calls) {
            futs.add(runtime.pipe().submit(c));
        }
        List<AuditVerdict> results = new ArrayList<>(calls.size());
        for (CompletableFuture<AuditVerdict> f : futs) {
            results.add(f.get());
        }
        for (int i = 0; i < calls.size(); i++) {
            runtime.remember(calls.get(i), results.get(i), null, i >= calls.size() - 20, null);
        }

        Map<String, Integer> actionCounts = new LinkedHashMap<>();
        for (String a : List.of("PASS", "FLAG", "ESCALATE", "HALT")) {
            actionCounts.put(a, 0);
        }
        for (AuditVerdict v : results) {
            actionCounts.merge(v.action().name(), 1, Integer::sum);
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("agent_id", req.agentId());
        out.put("mode", mode);
        out.put("audited", results.size());
        out.put("actions", actionCounts);
        out.put("fleet", ConsoleService.breakerFleetSnapshot(runtime.engine(), runtime.telemetry()));
        return out;
    }

    @PostMapping("/v1/simulate")
    public Map<String, Object> simulate(
            @RequestParam(defaultValue = "200") int n,
            @RequestParam(name = "violation_rate", defaultValue = "0.2") double violationRate,
            @RequestParam(required = false) Long seed,
            @RequestParam(defaultValue = "all") String family,
            @RequestParam(name = "obfuscation_rate", defaultValue = "0.3") double obfuscationRate
    ) throws Exception {
        int clampedN = Math.max(1, Math.min(n, 5_000));
        Family fam = Family.fromString(family);
        double clampedVr = Math.min(1.0, Math.max(0.0, violationRate));
        double clampedObf = Math.min(1.0, Math.max(0.0, obfuscationRate));
        Random rng = new Random(seed != null ? seed : System.nanoTime());
        long base = runtime.engine().metrics().calls();

        List<GeneratedCall> generated = new ArrayList<>(clampedN);
        for (int i = 0; i < clampedN; i++) {
            generated.add(CallGenerator.generateCall(
                    rng, base + 1_000_000L + i, fam, clampedVr, clampedObf, 200, 0, 0, null
            ));
        }

        long t0 = System.nanoTime();
        List<CompletableFuture<AuditVerdict>> futs = new ArrayList<>(clampedN);
        for (GeneratedCall g : generated) {
            futs.add(runtime.pipe().submit(g.transcript()));
        }
        List<AuditVerdict> results = new ArrayList<>(clampedN);
        for (CompletableFuture<AuditVerdict> f : futs) {
            results.add(f.get());
        }
        double seconds = BenchmarkRunner.round3((System.nanoTime() - t0) / 1e9);

        int detailStart = Math.max(0, generated.size() - 180);
        for (int i = 0; i < generated.size(); i++) {
            GeneratedCall g = generated.get(i);
            AuditVerdict v = results.get(i);
            Map<String, Object> meta = new LinkedHashMap<>();
            meta.put("simulator_scenario", g.scenario());
            meta.put("expected_labels", g.labels().stream().sorted().toList());
            meta.put("allowed_extra", g.allowedExtra().stream().sorted().toList());
            meta.put("obfuscated", g.obfuscated());
            runtime.remember(g.transcript(), v, null, i >= detailStart, meta);
        }

        Map<String, Integer> actionCounts = new LinkedHashMap<>();
        for (String a : List.of("PASS", "FLAG", "ESCALATE", "HALT")) {
            actionCounts.put(a, 0);
        }
        for (AuditVerdict v : results) {
            actionCounts.merge(v.action().name(), 1, Integer::sum);
        }
        int sampleFrom = Math.max(0, generated.size() - 8);
        List<String> sampleIds = new ArrayList<>();
        for (int i = sampleFrom; i < generated.size(); i++) {
            sampleIds.add(generated.get(i).transcript().callId());
        }

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("audited", clampedN);
        out.put("seconds", seconds);
        out.put("actions", actionCounts);
        out.put("sample_call_ids", sampleIds);
        return out;
    }

    @PostMapping("/v1/traffic/start")
    public Map<String, Object> trafficStart(@RequestBody(required = false) TrafficReq req) {
        double rate = req != null && req.rateCps() != null ? req.rateCps() : 20.0;
        double vr = req != null && req.violationRate() != null ? req.violationRate() : 0.2;
        double obf = req != null && req.obfuscationRate() != null ? req.obfuscationRate() : 0.35;
        double rogue = req != null && req.rogueShare() != null ? req.rogueShare() : 0.08;
        return runtime.traffic().start(
                runtime.pipe(),
                (c, v, detailed) -> runtime.remember(c, v, null, detailed, null),
                rate, vr, obf, rogue
        );
    }

    @PostMapping("/v1/traffic/stop")
    public Map<String, Object> trafficStop() {
        return runtime.traffic().stop();
    }

    @GetMapping("/v1/benchmark/report")
    public Map<String, Object> benchmarkReport() {
        return runtime.bench().status();
    }

    @PostMapping("/v1/benchmark/run")
    public Map<String, Object> benchmarkRun(@Valid @RequestBody(required = false) BenchmarkRunReq req) {
        int calls = req != null && req.calls() != null ? req.calls() : 3_000;
        int evalCalls = req != null && req.evalCalls() != null ? req.evalCalls() : 1_500;
        int burstCalls = req != null && req.burstCalls() != null ? req.burstCalls() : 1_000;
        return runtime.bench().start(runtime.engine(), calls, evalCalls, burstCalls);
    }
}
