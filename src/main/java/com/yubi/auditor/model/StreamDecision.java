package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.List;

public record StreamDecision(
        @JsonProperty("call_id") String callId,
        @JsonProperty("utterance_idx") int utteranceIdx,
        @JsonProperty("action") Action action,
        @JsonProperty("new_violations") List<Violation> newViolations,
        @JsonProperty("session_halted") boolean sessionHalted
) {
    public StreamDecision {
        newViolations = newViolations == null ? List.of() : List.copyOf(newViolations);
    }
}
