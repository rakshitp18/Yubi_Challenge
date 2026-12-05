package com.yubi.auditor.service;

import com.yubi.auditor.engine.EngineMetrics;
import com.yubi.auditor.model.AuditVerdict;

import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Bounded per-second rolling telemetry and bounded per-agent LRU stats for the live console.
 */
public final class TelemetryTracker {

    private static final int MAX_AGENT_STATS = 5_000;
    private static final DateTimeFormatter TIME_FMT = DateTimeFormatter.ofPattern("HH:mm:ss")
            .withZone(ZoneId.systemDefault());

    private static final class Bucket {
        final long ts;
        int calls;
        final Map<String, Integer> actions = new LinkedHashMap<>();
        final List<Long> latencies = new ArrayList<>();

        Bucket(long ts) {
            this.ts = ts;
        }
    }

    private final int maxBuckets;
    private final Deque<Bucket> buckets;
    private final Map<String, Map<String, Object>> agents;

    public TelemetryTracker() {
        this(120);
    }

    public TelemetryTracker(int maxBuckets) {
        this.maxBuckets = maxBuckets;
        this.buckets = new ArrayDeque<>(maxBuckets);
        this.agents = new LinkedHashMap<>(256, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<String, Map<String, Object>> eldest) {
                return size() > MAX_AGENT_STATS;
            }
        };
    }

    public synchronized void record(AuditVerdict verdict) {
        long now = Instant.now().getEpochSecond();
        String act = verdict.action().name();
        List<String> cats = new ArrayList<>(verdict.categories());
        Collections.sort(cats);

        Bucket b = buckets.peekLast();
        if (b == null || b.ts != now) {
            b = new Bucket(now);
            if (buckets.size() >= maxBuckets) {
                buckets.removeFirst();
            }
            buckets.addLast(b);
        }
        b.calls++;
        b.actions.merge(act, 1, Integer::sum);
        if (b.latencies.size() < 2_000) {
            b.latencies.add(verdict.latencyUs());
        }

        Map<String, Object> st = agents.get(verdict.agentId());
        if (st == null) {
            st = new LinkedHashMap<>();
            st.put("agent_id", verdict.agentId());
            st.put("calls", 0);
            st.put("pass", 0);
            st.put("flag", 0);
            st.put("escalate", 0);
            st.put("halt", 0);
            st.put("last_action", act);
            st.put("last_categories", cats);
            st.put("last_seen", now);
            agents.put(verdict.agentId(), st);
        }
        st.put("calls", ((Integer) st.get("calls")) + 1);
        String key = act.toLowerCase();
        st.put(key, ((Integer) st.get(key)) + 1);
        st.put("last_action", act);
        st.put("last_categories", cats);
        st.put("last_seen", now);
    }

    public synchronized List<Map<String, Object>> series(int windowS) {
        long now = Instant.now().getEpochSecond();
        long start = now - windowS + 1;
        Map<Long, Bucket> byTs = new LinkedHashMap<>();
        for (Bucket b : buckets) {
            byTs.put(b.ts, b);
        }
        List<Map<String, Object>> out = new ArrayList<>(windowS);
        for (long ts = start; ts <= now; ts++) {
            Bucket b = byTs.get(ts);
            String label = TIME_FMT.format(Instant.ofEpochSecond(ts));
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("ts", ts);
            row.put("label", label);
            if (b == null) {
                row.put("calls", 0);
                row.put("PASS", 0);
                row.put("FLAG", 0);
                row.put("ESCALATE", 0);
                row.put("HALT", 0);
                row.put("p50_us", 0.0);
                row.put("p95_us", 0.0);
                row.put("p99_us", 0.0);
            } else {
                row.put("calls", b.calls);
                row.put("PASS", b.actions.getOrDefault("PASS", 0));
                row.put("FLAG", b.actions.getOrDefault("FLAG", 0));
                row.put("ESCALATE", b.actions.getOrDefault("ESCALATE", 0));
                row.put("HALT", b.actions.getOrDefault("HALT", 0));
                if (b.latencies.isEmpty()) {
                    row.put("p50_us", 0.0);
                    row.put("p95_us", 0.0);
                    row.put("p99_us", 0.0);
                } else {
                    long[] arr = b.latencies.stream().mapToLong(Long::longValue).toArray();
                    java.util.Arrays.sort(arr);
                    row.put("p50_us", Math.round(EngineMetrics.percentile(arr, 50.0) * 10.0) / 10.0);
                    row.put("p95_us", Math.round(EngineMetrics.percentile(arr, 95.0) * 10.0) / 10.0);
                    row.put("p99_us", Math.round(EngineMetrics.percentile(arr, 99.0) * 10.0) / 10.0);
                }
            }
            out.add(row);
        }
        return out;
    }

    public synchronized Map<String, Map<String, Object>> agentStats() {
        Map<String, Map<String, Object>> copy = new LinkedHashMap<>();
        agents.forEach((k, v) -> copy.put(k, new LinkedHashMap<>(v)));
        return copy;
    }
}
