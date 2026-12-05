package com.yubi.auditor.engine;

import com.yubi.auditor.model.Severity;
import com.yubi.auditor.model.Speaker;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

public final class PolicyModels {
    private PolicyModels() {
    }

    public record EnforcementCfg(
            double mlHaltConfidence,
            int breakerWindowCalls,
            double breakerBaselineCriticalRate,
            double breakerFalseTripAlpha,
            Integer breakerCriticalThreshold,
            int breakerCooldownCalls,
            int breakerHalfopenProbes
    ) {
        public int derivedBreakerThreshold() {
            if (breakerCriticalThreshold != null) {
                return breakerCriticalThreshold;
            }
            int n = breakerWindowCalls;
            double p0 = breakerBaselineCriticalRate;
            // Log-space / recurrence binomial PMF avoids overflow on large n.
            double[] pmf = new double[n + 1];
            pmf[0] = Math.pow(1.0 - p0, n);
            double ratio = p0 / (1.0 - p0);
            for (int i = 0; i < n; i++) {
                pmf[i + 1] = pmf[i] * ((double) (n - i) / (i + 1)) * ratio;
            }
            double tail = 1.0;
            for (int k = 0; k <= n; k++) {
                if (tail <= breakerFalseTripAlpha) {
                    return Math.max(1, k);
                }
                tail -= pmf[k];
            }
            return n;
        }

        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("ml_halt_confidence", mlHaltConfidence);
            m.put("breaker_window_calls", breakerWindowCalls);
            m.put("breaker_baseline_critical_rate", breakerBaselineCriticalRate);
            m.put("breaker_false_trip_alpha", breakerFalseTripAlpha);
            m.put("breaker_critical_threshold", breakerCriticalThreshold);
            m.put("breaker_cooldown_calls", breakerCooldownCalls);
            m.put("breaker_halfopen_probes", breakerHalfopenProbes);
            return m;
        }
    }

    public record CallingHoursCfg(
            int timezoneOffsetMinutes,
            int startHour,
            int endHour,
            List<String> callTypes
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("timezone_offset_minutes", timezoneOffsetMinutes);
            m.put("start_hour", startHour);
            m.put("end_hour", endHour);
            m.put("call_types", callTypes);
            return m;
        }
    }

    public record ProductCfg(double minRate, double maxRate, boolean quotesAllowed) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("min_rate", minRate);
            m.put("max_rate", maxRate);
            m.put("quotes_allowed", quotesAllowed);
            return m;
        }
    }

    public record DisclaimerCfg(List<String> negated, List<String> affirmative) {
    }

    public record LexicalRuleCfg(
            String id,
            String category,
            String severity,
            String speaker,
            boolean negatable,
            List<String> phrases
    ) {
    }

    public record SecretSolicitationCfg(
            String id,
            String category,
            String severity,
            List<String> secrets,
            List<String> requestVerbs,
            int windowTokens,
            List<String> exemptContext
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("category", category);
            m.put("severity", severity);
            m.put("secrets", secrets);
            m.put("request_verbs", requestVerbs);
            m.put("window_tokens", windowTokens);
            m.put("exempt_context", exemptContext);
            return m;
        }
    }

    public record PiiCfg(
            String leakSeverity,
            List<String> accountContextTerms,
            int allowedMaskedSuffixDigits
    ) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("leak_severity", leakSeverity);
            m.put("account_context_terms", accountContextTerms);
            m.put("allowed_masked_suffix_digits", allowedMaskedSuffixDigits);
            return m;
        }
    }

    public record FsmEventCfg(String speaker, List<String> patterns) {
    }

    public record PrecedenceCfg(String id, String event, List<String> requires, String category, String severity) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("event", event);
            m.put("requires", requires);
            m.put("category", category);
            m.put("severity", severity);
            return m;
        }
    }

    public record ResetCfg(String event, List<String> clears) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("event", event);
            m.put("clears", clears);
            return m;
        }
    }

    public record DeadlineCfg(String id, String event, int withinAgentTurns, String category, String severity) {
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("id", id);
            m.put("event", event);
            m.put("within_agent_turns", withinAgentTurns);
            m.put("category", category);
            m.put("severity", severity);
            return m;
        }
    }

    public record FsmCfg(
            Map<String, FsmEventCfg> events,
            List<PrecedenceCfg> precedence,
            List<ResetCfg> resets,
            List<DeadlineCfg> deadlines
    ) {
    }

    public record SemanticLabelCfg(String category, String severity, String speaker, Double threshold) {
    }

    public record SemanticCfg(int contextTurns, Map<String, SemanticLabelCfg> labels) {
    }

    public record PolicyDoc(
            String version,
            EnforcementCfg enforcement,
            CallingHoursCfg callingHours,
            Map<String, ProductCfg> products,
            List<String> rateContextTerms,
            List<String> negationCues,
            int negationWindowTokens,
            List<String> negationScopeBreakers,
            List<String> affirmativeIdioms,
            Map<String, DisclaimerCfg> disclaimers,
            List<LexicalRuleCfg> lexicalRules,
            SecretSolicitationCfg secretSolicitation,
            PiiCfg pii,
            FsmCfg fsm,
            SemanticCfg semantic
    ) {
        public Map<String, List<String>> negatedDisclaimers() {
            Map<String, List<String>> out = new LinkedHashMap<>();
            disclaimers.forEach((cat, d) -> out.put(cat, d.negated()));
            return Collections.unmodifiableMap(out);
        }
    }

    public record CompiledLexicalRule(
            String id,
            String category,
            Severity severity,
            Speaker speaker,
            boolean negatable,
            Pattern pattern
    ) {
    }

    public record CompiledEvent(
            String name,
            long bit,
            Speaker speaker,
            List<Pattern> patterns
    ) {
    }

    public record CompiledDisclaimer(String category, Pattern negatedPattern, Pattern affirmativePattern) {
    }

    public record Bigram(String first, String second) {
    }

    public record CompiledPolicy(
            String version,
            String digest,
            PolicyDoc doc,
            List<CompiledLexicalRule> lexicalRules,
            Pattern secretVerbFirst,
            Pattern secretSecretFirst,
            Pattern secretExempt,
            Set<String> negationSingle,
            Set<Bigram> negationBigrams,
            Set<String> negationBreakers,
            List<List<String>> affirmativeIdioms,
            List<CompiledDisclaimer> disclaimers,
            Set<String> rateContext,
            Set<Bigram> rateContextBigrams,
            Pattern accountContext,
            Map<String, CompiledEvent> events,
            Map<String, Long> eventBits
    ) {
        public String id() {
            return version + "@" + digest.substring(0, Math.min(12, digest.length()));
        }
    }
}
