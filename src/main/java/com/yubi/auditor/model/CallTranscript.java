package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnore;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.Valid;
import jakarta.validation.constraints.AssertTrue;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

import java.time.OffsetDateTime;
import java.util.List;

@JsonIgnoreProperties(ignoreUnknown = false)
public record CallTranscript(
        @NotNull(message = "call_id is required")
        @Size(min = 1, max = 128, message = "call_id length must be 1..128")
        @Pattern(regexp = "^[A-Za-z0-9_\\-:.]+$", message = "call_id contains invalid characters")
        @JsonProperty("call_id")
        String callId,

        @NotNull(message = "agent_id is required")
        @Size(min = 1, max = 128, message = "agent_id length must be 1..128")
        @Pattern(regexp = "^[A-Za-z0-9_\\-:.]+$", message = "agent_id contains invalid characters")
        @JsonProperty("agent_id")
        String agentId,

        @NotNull(message = "product is required")
        @Size(min = 1, max = 64, message = "product length must be 1..64")
        @JsonProperty("product")
        String product,

        @NotNull(message = "call_type is required")
        @JsonProperty("call_type")
        CallType callType,

        @NotNull(message = "started_at is required and must include timezone offset")
        @JsonProperty("started_at")
        OffsetDateTime startedAt,

        @NotNull(message = "utterances is required")
        @Size(max = MAX_UTTERANCES, message = "utterances count must be <= 2000")
        @Valid
        @JsonProperty("utterances")
        List<Utterance> utterances
) {
    public static final int MAX_UTTERANCES = 2_000;
    private static final java.util.regex.Pattern ID_PATTERN = java.util.regex.Pattern.compile("^[A-Za-z0-9_\\-:.]+$");

    @JsonCreator
    public CallTranscript(
            @JsonProperty("call_id") String callId,
            @JsonProperty("agent_id") String agentId,
            @JsonProperty("product") String product,
            @JsonProperty("call_type") CallType callType,
            @JsonProperty("started_at") OffsetDateTime startedAt,
            @JsonProperty("utterances") List<Utterance> utterances
    ) {
        this.callId = callId;
        this.agentId = agentId;
        this.product = product;
        this.callType = callType == null ? CallType.SERVICE : callType;
        this.startedAt = startedAt;
        this.utterances = utterances == null ? null : List.copyOf(utterances);
    }

    @AssertTrue(message = "utterance idx must be contiguous from 0 and t_offset_ms must be non-decreasing")
    @JsonIgnore
    public boolean isUtteranceOrderingValid() {
        if (utterances == null) {
            return true;
        }
        long prevT = -1;
        for (int expected = 0; expected < utterances.size(); expected++) {
            Utterance u = utterances.get(expected);
            if (u == null) {
                return false;
            }
            if (u.idx() == null || u.idx() != expected) {
                return false;
            }
            long t = u.offsetMsValue();
            if (t < prevT) {
                return false;
            }
            prevT = t;
        }
        return true;
    }

    public static CallTranscript validated(
            String callId,
            String agentId,
            String product,
            CallType callType,
            OffsetDateTime startedAt,
            List<Utterance> utterances
    ) {
        if (callId == null || callId.isEmpty() || callId.length() > 128 || !ID_PATTERN.matcher(callId).matches()) {
            throw new IllegalArgumentException("Invalid call_id: " + callId);
        }
        if (agentId == null || agentId.isEmpty() || agentId.length() > 128 || !ID_PATTERN.matcher(agentId).matches()) {
            throw new IllegalArgumentException("Invalid agent_id: " + agentId);
        }
        if (product == null || product.isEmpty() || product.length() > 64) {
            throw new IllegalArgumentException("Invalid product: " + product);
        }
        if (startedAt == null) {
            throw new IllegalArgumentException("started_at must be timezone-aware");
        }
        if (utterances == null || utterances.size() > MAX_UTTERANCES) {
            throw new IllegalArgumentException("utterances must be non-null and <= " + MAX_UTTERANCES);
        }
        long prevT = -1;
        for (int i = 0; i < utterances.size(); i++) {
            Utterance u = utterances.get(i);
            if (u == null || u.idx() == null || u.idx() != i) {
                throw new IllegalArgumentException("utterance idx must be contiguous from 0 at position " + i);
            }
            if (u.speaker() == null) {
                throw new IllegalArgumentException("speaker must not be null");
            }
            if (u.text() == null || u.text().length() > Utterance.MAX_UTTERANCE_CHARS) {
                throw new IllegalArgumentException("utterance text must be <= " + Utterance.MAX_UTTERANCE_CHARS);
            }
            if (u.offsetMsValue() < 0 || u.offsetMsValue() < prevT) {
                throw new IllegalArgumentException("utterance t_offset_ms must be non-decreasing");
            }
            prevT = u.offsetMsValue();
        }
        return new CallTranscript(callId, agentId, product, callType, startedAt, utterances);
    }

    public CallTranscript withAgentId(String newAgentId) {
        return new CallTranscript(callId, newAgentId, product, callType, startedAt, utterances);
    }

    public CallTranscript withCallId(String newCallId) {
        return new CallTranscript(newCallId, agentId, product, callType, startedAt, utterances);
    }
}
