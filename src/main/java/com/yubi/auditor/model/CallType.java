package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

public enum CallType {
    SALES("sales"),
    SERVICE("service"),
    COLLECTIONS("collections");

    private final String value;

    CallType(String value) {
        this.value = value;
    }

    @JsonValue
    public String getValue() {
        return value;
    }

    @JsonCreator
    public static CallType fromValue(String value) {
        if (value == null) {
            throw new IllegalArgumentException("call_type must not be null");
        }
        for (CallType ct : values()) {
            if (ct.value.equals(value)) {
                return ct;
            }
        }
        throw new IllegalArgumentException("Invalid call_type: " + value);
    }
}
