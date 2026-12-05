package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

public enum Speaker {
    AGENT("agent"),
    CUSTOMER("customer");

    private final String value;

    Speaker(String value) {
        this.value = value;
    }

    @JsonValue
    public String getValue() {
        return value;
    }

    @JsonCreator
    public static Speaker fromValue(String value) {
        if (value == null) {
            throw new IllegalArgumentException("speaker must not be null");
        }
        for (Speaker s : values()) {
            if (s.value.equals(value)) {
                return s;
            }
        }
        throw new IllegalArgumentException("Invalid speaker: " + value + " (expected 'agent' or 'customer')");
    }
}
