package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonValue;

public enum Tier {
    T1_RULES("T1_RULES"),
    FSM("FSM"),
    T2_SEMANTIC("T2_SEMANTIC"),
    BREAKER("BREAKER");

    private final String value;

    Tier(String value) {
        this.value = value;
    }

    @JsonValue
    public String getValue() {
        return value;
    }
}
