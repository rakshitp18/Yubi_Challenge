package com.yubi.auditor.engine;

import com.yubi.auditor.engine.PolicyModels.CompiledPolicy;
import com.yubi.auditor.engine.PolicyModels.EnforcementCfg;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Per-agent circuit breaker that quarantines builds repeatedly breaching critical rules.
 */
public final class AgentCircuitBreaker {

    public enum BreakerState {
        CLOSED, OPEN, HALF_OPEN
    }

    public record AgentBreakerSnapshot(
            String agentId,
            BreakerState state,
            int windowCriticals,
            int windowLen,
            int sinceOpen,
            int probes
    ) {
    }

    public record FleetStateSnapshot(
            int window,
            int threshold,
            int cooldown,
            int probes,
            int trips,
            Set<String> everTripped,
            List<AgentBreakerSnapshot> agents
    ) {
    }

    private static final class AgentBreaker {
        BreakerState state = BreakerState.CLOSED;
        final Deque<Boolean> window;
        int sinceOpen;
        int probes;

        AgentBreaker(int windowSize) {
            this.window = new ArrayDeque<>(Math.min(windowSize, 256));
        }

        int criticalCount() {
            int c = 0;
            for (boolean b : window) {
                if (b) c++;
            }
            return c;
        }
    }

    private final int window;
    private final int threshold;
    private final int cooldown;
    private final int probes;
    private final Map<String, AgentBreaker> agents = new LinkedHashMap<>();
    private final Set<String> everTripped = new TreeSet<>();
    private int trips;

    public AgentCircuitBreaker(int window, int threshold, int cooldown, int probes) {
        this.window = window;
        this.threshold = threshold;
        this.cooldown = cooldown;
        this.probes = probes;
    }

    public static AgentCircuitBreaker fromPolicy(CompiledPolicy p) {
        EnforcementCfg e = p.doc().enforcement();
        return new AgentCircuitBreaker(
                e.breakerWindowCalls(),
                e.derivedBreakerThreshold(),
                e.breakerCooldownCalls(),
                e.breakerHalfopenProbes()
        );
    }

    public int window() {
        return window;
    }

    public int threshold() {
        return threshold;
    }

    public int cooldown() {
        return cooldown;
    }

    public int probes() {
        return probes;
    }

    public synchronized int trips() {
        return trips;
    }

    public synchronized BreakerState gate(String agentId) {
        AgentBreaker b = agents.get(agentId);
        if (b == null) {
            return BreakerState.CLOSED;
        }
        if (b.state == BreakerState.OPEN && b.sinceOpen >= cooldown) {
            b.state = BreakerState.HALF_OPEN;
            b.probes = 0;
        }
        return b.state;
    }

    public synchronized BreakerState record(String agentId, boolean critical) {
        AgentBreaker b = agents.computeIfAbsent(agentId, k -> new AgentBreaker(window));
        if (b.state == BreakerState.CLOSED) {
            if (b.window.size() >= window) {
                b.window.removeFirst();
            }
            b.window.addLast(critical);
            if (b.criticalCount() >= threshold) {
                b.state = BreakerState.OPEN;
                b.sinceOpen = 0;
                trips++;
                everTripped.add(agentId);
            }
        } else if (b.state == BreakerState.OPEN) {
            b.sinceOpen++;
        } else {
            if (critical) {
                b.state = BreakerState.OPEN;
                b.sinceOpen = 0;
                trips++;
                everTripped.add(agentId);
            } else {
                b.probes++;
                if (b.probes >= probes) {
                    b.state = BreakerState.CLOSED;
                    b.window.clear();
                }
            }
        }
        return b.state;
    }

    public synchronized List<String> trippedAgents() {
        return new ArrayList<>(everTripped);
    }

    public synchronized Map<String, String> snapshot() {
        Map<String, String> out = new LinkedHashMap<>();
        for (Map.Entry<String, AgentBreaker> e : agents.entrySet()) {
            if (e.getValue().state != BreakerState.CLOSED) {
                out.put(e.getKey(), e.getValue().state.name());
            }
        }
        return Collections.unmodifiableMap(out);
    }

    public synchronized FleetStateSnapshot fleetSnapshot() {
        List<AgentBreakerSnapshot> list = new ArrayList<>(agents.size());
        for (Map.Entry<String, AgentBreaker> e : agents.entrySet()) {
            AgentBreaker ab = e.getValue();
            list.add(new AgentBreakerSnapshot(
                    e.getKey(),
                    ab.state,
                    ab.criticalCount(),
                    ab.window.size(),
                    ab.sinceOpen,
                    ab.probes
            ));
        }
        return new FleetStateSnapshot(window, threshold, cooldown, probes, trips, Set.copyOf(everTripped), List.copyOf(list));
    }
}
