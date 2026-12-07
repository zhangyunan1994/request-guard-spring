package io.github.zhangyunan1994.requestguard.core;

import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A single detection rule. Rules with an empty {@code sources} set apply to every source kind.
 */
public record Rule(
        String id,
        AttackType attackType,
        Severity severity,
        Pattern pattern,
        String description,
        Set<SourceKind> sources) {

    public Rule {
        if (id == null || id.isBlank()) {
            throw new IllegalArgumentException("rule id must not be blank");
        }
        if (pattern == null) {
            throw new IllegalArgumentException("rule pattern must not be null");
        }
        sources = sources == null ? Set.of() : Set.copyOf(sources);
    }

    public static Rule of(String id, AttackType attackType, Severity severity, String regex) {
        return of(id, attackType, severity, regex, "", Set.of());
    }

    public static Rule of(String id, AttackType attackType, Severity severity, String regex,
                          String description, Set<SourceKind> sources) {
        return new Rule(id, attackType, severity, Pattern.compile(regex), description, sources);
    }

    public boolean appliesTo(SourceKind kind) {
        return sources.isEmpty() || sources.contains(kind);
    }

    public Matcher matcher(CharSequence text) {
        return pattern.matcher(text);
    }
}
