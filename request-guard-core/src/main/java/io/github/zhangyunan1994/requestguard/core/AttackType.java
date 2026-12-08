package io.github.zhangyunan1994.requestguard.core;

public enum AttackType {
    SQL_INJECTION,
    XSS,
    PATH_TRAVERSAL,
    COMMAND_INJECTION,
    JNDI_INJECTION,
    DESERIALIZATION,
    SSRF,
    SCANNER,
    PROBE
}
