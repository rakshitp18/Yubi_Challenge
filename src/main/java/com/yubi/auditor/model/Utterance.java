package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;

@JsonIgnoreProperties(ignoreUnknown = false)
public record Utterance(
        @NotNull(message = "idx is required")
        @Min(value = 0, message = "idx must be >= 0")
        @JsonProperty("idx")
        Integer idx,

        @NotNull(message = "speaker is required")
        @JsonProperty("speaker")
        Speaker speaker,

        @NotNull(message = "text is required")
        @Size(max = MAX_UTTERANCE_CHARS, message = "text must be <= 10000 characters")
        @JsonProperty("text")
        String text,

        @Min(value = 0, message = "t_offset_ms must be >= 0")
        @JsonProperty("t_offset_ms")
        Long tOffsetMs
) {
    public static final int MAX_UTTERANCE_CHARS = 10_000;

    @JsonCreator
    public Utterance(
            @JsonProperty("idx") Integer idx,
            @JsonProperty("speaker") Speaker speaker,
            @JsonProperty("text") String text,
            @JsonProperty("t_offset_ms") Long tOffsetMs
    ) {
        this.idx = idx;
        this.speaker = speaker;
        this.text = text;
        this.tOffsetMs = tOffsetMs == null ? 0L : tOffsetMs;
    }

    public Utterance(int idx, Speaker speaker, String text) {
        this(Integer.valueOf(idx), speaker, text, Long.valueOf(0L));
    }

    public int indexValue() {
        return idx == null ? -1 : idx;
    }

    public long offsetMsValue() {
        return tOffsetMs == null ? 0L : tOffsetMs;
    }
}
