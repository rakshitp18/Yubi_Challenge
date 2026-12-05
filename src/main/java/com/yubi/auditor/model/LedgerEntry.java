package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonProperty;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;

public record LedgerEntry(
        @JsonProperty("seq") int seq,
        @JsonProperty("prev_hash") String prevHash,
        @JsonProperty("payload") Map<String, Object> payload,
        @JsonProperty("entry_hash") String entryHash
) {
    public LedgerEntry {
        payload = payload == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(payload));
    }
}
