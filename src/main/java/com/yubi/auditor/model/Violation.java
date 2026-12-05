package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.LinkedHashMap;
import java.util.Map;

public record Violation(
        @JsonProperty("rule_id") String ruleId,
        @JsonProperty("category") String category,
        @JsonProperty("severity") Severity severity,
        @JsonProperty("tier") Tier tier,
        @JsonProperty("utterance_idx") int utteranceIdx,
        @JsonProperty("speaker") Speaker speaker,
        @JsonProperty("evidence") String evidence,
        @JsonProperty("detail") String detail,
        @JsonProperty("confidence") double confidence,
        @JsonProperty("deterministic") boolean deterministic
) {
    public Violation(
            String ruleId,
            String category,
            Severity severity,
            Tier tier,
            int utteranceIdx,
            Speaker speaker,
            String evidence,
            String detail
    ) {
        this(ruleId, category, severity, tier, utteranceIdx, speaker, evidence, detail, 1.0, true);
    }

    public Map<String, Object> toSerializedMap() {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("rule_id", ruleId);
        m.put("category", category);
        m.put("severity", severity.name());
        m.put("severity_num", severity.getCode());
        m.put("tier", tier.getValue());
        m.put("utterance_idx", utteranceIdx);
        m.put("speaker", speaker != null ? speaker.getValue() : null);
        m.put("evidence", evidence);
        m.put("detail", detail);
        m.put("confidence", Math.round(confidence * 10_000.0) / 10_000.0);
        m.put("deterministic", deterministic);
        return m;
    }
}
