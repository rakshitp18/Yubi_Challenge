package com.yubi.auditor.model;

import com.fasterxml.jackson.annotation.JsonCreator;
import com.fasterxml.jackson.annotation.JsonValue;

public enum Action {
    PASS(0),
    FLAG(1),
    ESCALATE(2),
    HALT(3);

    private final int code;

    Action(int code) {
        this.code = code;
    }

    @JsonValue
    public int getCode() {
        return code;
    }

    public static Action max(Action a, Action b) {
        if (a == null) return b;
        if (b == null) return a;
        return a.code >= b.code ? a : b;
    }

    @JsonCreator
    public static Action fromWire(Object wire) {
        if (wire instanceof Number n) {
            int code = n.intValue();
            for (Action a : values()) {
                if (a.code == code) {
                    return a;
                }
            }
        } else if (wire instanceof String s) {
            return Action.valueOf(s.toUpperCase());
        }
        throw new IllegalArgumentException("Invalid action: " + wire);
    }
}
