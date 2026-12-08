package io.github.zhangyunan1994.requestguard.core;

public final class Match {

    private final Rule rule;
    private final SourceKind source;
    private final String excerpt;

    public Match(Rule rule, SourceKind source, String excerpt) {
        this.rule = rule;
        this.source = source;
        this.excerpt = excerpt;
    }

    public Rule rule() {
        return rule;
    }

    public SourceKind source() {
        return source;
    }

    public String excerpt() {
        return excerpt;
    }

    @Override
    public String toString() {
        return "Match[" + source + " " + rule.id() + " \"" + excerpt + "\"]";
    }
}
