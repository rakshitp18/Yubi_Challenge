package com.yubi.auditor.engine;

import com.yubi.auditor.model.AuditVerdict;
import com.yubi.auditor.model.Violation;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Thread-safe engine metrics with a fixed ring buffer for latency percentiles.
 */
public final class EngineMetrics {

    private final long[] lat;
    private int n;
    private long calls;
    private long utterances;
    private final AtomicLong failures = new AtomicLong();
    private final Map<String, Long> actions = new LinkedHashMap<>();
    private final Map<String, Long> categories = new LinkedHashMap<>();
    private final Map<String, Long> tiers = new LinkedHashMap<>();
    private final Deque<Map<String, Object>> recent = new ArrayDeque<>(200);
    private final long startedMs = System.currentTimeMillis();

    public EngineMetrics() {
        this(1 << 16);
    }

    public EngineMetrics(int ring) {
        this.lat = new long[ring];
    }

    public synchronized void observe(AuditVerdict v, Map<String, Object> recentRow) {
        calls++;
        utterances += v.utterancesAudited();
        actions.merge(v.action().name(), 1L, Long::sum);
        for (Violation viol : v.violations()) {
            categories.merge(viol.category(), 1L, Long::sum);
            tiers.merge(viol.tier().getValue(), 1L, Long::sum);
        }
        lat[n % lat.length] = v.latencyUs();
        n++;
        if (recentRow != null) {
            if (recent.size() >= 200) {
                recent.removeFirst();
            }
            recent.addLast(recentRow);
        }
    }

    public void incrementFailures() {
        failures.incrementAndGet();
    }

    public long failures() {
        return failures.get();
    }

    public synchronized long calls() {
        return calls;
    }

    public synchronized long utterances() {
        return utterances;
    }

    public double startedSeconds() {
        return startedMs / 1000.0;
    }

    public synchronized Map<String, Long> actions() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(actions));
    }

    public synchronized Map<String, Long> categories() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(categories));
    }

    public synchronized Map<String, Long> tiers() {
        return Collections.unmodifiableMap(new LinkedHashMap<>(tiers));
    }

    public synchronized List<Map<String, Object>> recentSnapshot() {
        return new ArrayList<>(recent);
    }

    public synchronized Map<String, Double> latencyPercentiles() {
        int count = Math.min(n, lat.length);
        if (count == 0) {
            Map<String, Double> empty = new LinkedHashMap<>();
            empty.put("p50", 0.0);
            empty.put("p95", 0.0);
            empty.put("p99", 0.0);
            empty.put("max", 0.0);
            return empty;
        }
        long[] copy = Arrays.copyOf(lat, count);
        Arrays.sort(copy);
        Map<String, Double> out = new LinkedHashMap<>();
        out.put("p50", percentile(copy, 50.0));
        out.put("p95", percentile(copy, 95.0));
        out.put("p99", percentile(copy, 99.0));
        out.put("max", (double) copy[count - 1]);
        return out;
    }

    public static double percentile(long[] sorted, double p) {
        if (sorted.length == 0) {
            return 0.0;
        }
        if (sorted.length == 1) {
            return sorted[0];
        }
        double idx = (p / 100.0) * (sorted.length - 1);
        int lo = (int) Math.floor(idx);
        int hi = (int) Math.ceil(idx);
        double frac = idx - lo;
        return sorted[lo] + frac * (sorted[hi] - sorted[lo]);
    }
}
