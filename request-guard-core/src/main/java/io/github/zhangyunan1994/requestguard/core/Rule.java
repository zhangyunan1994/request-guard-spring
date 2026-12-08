package io.github.zhangyunan1994.requestguard.core;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A single detection rule. Rules with an empty {@code sources} set apply to every source kind.
 */
public final class Rule {

    private final String id;
    private final AttackType attackType;
    private final Severity severity;
    private final Pattern pattern;
    private final String description;
    private final Set<SourceKind> sources;

    public Rule(String id, AttackType attackType, Severity severity, Pattern pattern,
                String description, Set<SourceKind> sources) {
        if (id == null || id.trim().isEmpty()) {
            throw new IllegalArgumentException("rule id must not be blank");
        }
        if (pattern == null) {
            throw new IllegalArgumentException("rule pattern must not be null");
        }
        this.id = id;
        this.attackType = attackType;
        this.severity = severity;
        this.pattern = pattern;
        this.description = description == null ? "" : description;
        this.sources = sources == null || sources.isEmpty()
                ? Collections.<SourceKind>emptySet()
                : Collections.unmodifiableSet(new HashSet<>(sources));
    }

    public static Rule of(String id, AttackType attackType, Severity severity, String regex) {
        return of(id, attackType, severity, regex, "");
    }

    public static Rule of(String id, AttackType attackType, Severity severity, String regex,
                          String description, SourceKind... sources) {
        return new Rule(id, attackType, severity, Pattern.compile(regex), description,
                new HashSet<>(Arrays.asList(sources)));
    }

    public String id() {
        return id;
    }

    public AttackType attackType() {
        return attackType;
    }

    public Severity severity() {
        return severity;
    }

    public Pattern pattern() {
        return pattern;
    }

    public String description() {
        return description;
    }

    public Set<SourceKind> sources() {
        return sources;
    }

    public boolean appliesTo(SourceKind kind) {
        return sources.isEmpty() || sources.contains(kind);
    }

    public Matcher matcher(CharSequence text) {
        return pattern.matcher(text);
    }

    @Override
    public String toString() {
        return "Rule[" + id + ":" + severity + " " + pattern.pattern() + "]";
    }
}
