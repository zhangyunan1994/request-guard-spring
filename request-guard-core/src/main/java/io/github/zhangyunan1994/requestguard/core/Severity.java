package io.github.zhangyunan1994.requestguard.core;

public enum Severity {
    LOW,
    MEDIUM,
    HIGH;

    public boolean atLeast(Severity other) {
        return ordinal() >= other.ordinal();
    }
}
