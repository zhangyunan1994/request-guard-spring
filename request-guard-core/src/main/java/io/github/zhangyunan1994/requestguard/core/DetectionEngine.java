package io.github.zhangyunan1994.requestguard.core;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;

/**
 * Thread-safe: the engine only holds immutable rules; matchers are created per call.
 */
public final class DetectionEngine {

    private static final int MAX_MATCHES = 5;

    private final List<Rule> rules;

    private DetectionEngine(List<Rule> rules) {
        this.rules = Collections.unmodifiableList(new ArrayList<>(rules));
    }

    public static DetectionEngine of(Collection<Rule> rules) {
        return new DetectionEngine(new ArrayList<>(rules));
    }

    public static DetectionEngine defaultEngine() {
        return of(DefaultRules.all());
    }

    public DetectionEngine withExtraRules(Collection<Rule> extraRules) {
        List<Rule> combined = new ArrayList<>(this.rules);
        combined.addAll(extraRules);
        return new DetectionEngine(combined);
    }

    public List<Rule> rules() {
        return rules;
    }

    public List<Match> inspect(HttpRequestSnapshot snapshot) {
        List<Match> matches = new ArrayList<>(2);
        Set<String> seen = new HashSet<>();

        collect(snapshot.uri(), SourceKind.URI, false, matches, seen);
        collect(snapshot.rawQuery(), SourceKind.QUERY, true, matches, seen);
        collectParameters(snapshot.parameters(), matches, seen);
        collectHeaders(snapshot.headers(), matches, seen);
        collect(snapshot.body(), SourceKind.BODY, false, matches, seen);

        return Collections.unmodifiableList(new ArrayList<>(matches));
    }

    private void collectParameters(Map<String, List<String>> parameters, List<Match> matches, Set<String> seen) {
        for (Map.Entry<String, List<String>> entry : parameters.entrySet()) {
            String text = entry.getKey() + "=" + String.join(",", entry.getValue());
            collect(text, SourceKind.PARAMETER, false, matches, seen);
        }
    }

    private void collectHeaders(Map<String, String> headers, List<Match> matches, Set<String> seen) {
        for (Map.Entry<String, String> entry : headers.entrySet()) {
            String text = entry.getKey() + ": " + entry.getValue();
            collect(text, SourceKind.HEADER, false, matches, seen);
        }
    }

    private void collect(String rawText, SourceKind source, boolean plusAsSpace,
                         List<Match> matches, Set<String> seen) {
        if (rawText == null || rawText.isEmpty() || matches.size() >= MAX_MATCHES) {
            return;
        }
        addMatches(TextDecoders.stripNulls(rawText), source, matches, seen);
        String decoded = TextDecoders.urlDecodeRecursive(rawText, plusAsSpace);
        if (!decoded.equals(rawText)) {
            addMatches(TextDecoders.stripNulls(decoded), source, matches, seen);
        }
    }

    private void addMatches(String text, SourceKind source, List<Match> matches, Set<String> seen) {
        for (Rule rule : rules) {
            if (!rule.appliesTo(source) || matches.size() >= MAX_MATCHES) {
                continue;
            }
            Matcher matcher = rule.matcher(text);
            if (matcher.find() && seen.add(source + ":" + rule.id())) {
                matches.add(new Match(rule, source, excerpt(text, matcher)));
            }
        }
    }

    private static String excerpt(String text, Matcher matcher) {
        int start = Math.max(0, matcher.start() - 32);
        int end = Math.min(text.length(), matcher.end() + 48);
        StringBuilder sb = new StringBuilder(end - start);
        for (int i = start; i < end; i++) {
            char c = text.charAt(i);
            sb.append(c >= 0x20 && c != 0x7f ? c : ' ');
        }
        return sb.toString();
    }
}
