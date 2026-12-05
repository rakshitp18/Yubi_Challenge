package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

public enum Severity {
    INFO(0),
    LOW(1),
    MEDIUM(2),
    HIGH(3),
    CRITICAL(4);

    private final int code;

    Severity(int code) {
        this.code = code;
    }

    @JsonValue
    public int getCode() {
        return code;
    }

    public static Severity fromName(String name) {
        return Severity.valueOf(name);
    }

    @JsonCreator
    public static Severity fromWire(Object wire) {
        if (wire instanceof Number n) {
            int code = n.intValue();
            for (Severity s : values()) {
                if (s.code == code) {
                    return s;
                }
            }
        } else if (wire instanceof String s) {
            return Severity.valueOf(s.toUpperCase());
        }
        throw new IllegalArgumentException("Invalid severity: " + wire);
    }
}
