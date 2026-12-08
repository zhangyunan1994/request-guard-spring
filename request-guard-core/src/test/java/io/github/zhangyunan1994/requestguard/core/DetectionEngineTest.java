package io.github.zhangyunan1994.requestguard.core;

import org.junit.jupiter.api.Test;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class DetectionEngineTest {

    private final DetectionEngine engine = DetectionEngine.defaultEngine();

    @Test
    void detectsUrlEncodedQueryWithoutParameterMap() {
        HttpRequestSnapshot snapshot = HttpRequestSnapshot.builder("GET", "/api/search")
                .rawQuery("q=1%27%20OR%20%271%27%3D%271")
                .build();

        List<Match> matches = engine.inspect(snapshot);

        assertTrue(matches.stream().anyMatch(m -> m.rule().id().equals("sqli-tautology")),
                () -> "encoded query should decode into a tautology hit: " + matches);
        assertEquals(SourceKind.QUERY, matches.get(0).source());
    }

    @Test
    void doubleEncodedQueryIsStillDetected() {
        HttpRequestSnapshot snapshot = HttpRequestSnapshot.builder("GET", "/api/search")
                .rawQuery("q=1%2527%2520OR%2520%25271%2527%253D%25271")
                .build();

        List<Match> matches = engine.inspect(snapshot);

        assertTrue(matches.stream().anyMatch(m -> m.rule().id().equals("sqli-tautology")),
                () -> "double-encoded query should decode into a tautology hit: " + matches);
    }

    @Test
    void headerScopedRuleOnlyFiresOnHeaders() {
        HttpRequestSnapshot withQueryOnly = HttpRequestSnapshot.builder("GET", "/api/search")
                .rawQuery("q=sqlmap%20is%20a%20popular%20tool")
                .parameter("q", Arrays.asList("sqlmap is a popular tool"))
                .build();
        HttpRequestSnapshot withHeader = HttpRequestSnapshot.builder("GET", "/api/search")
                .header("User-Agent", "sqlmap/1.7")
                .build();

        List<Match> queryMatches = engine.inspect(withQueryOnly);
        List<Match> headerMatches = engine.inspect(withHeader);

        assertFalse(queryMatches.stream().anyMatch(m -> m.rule().id().equals("scanner-user-agent")),
                () -> "scanner rule must not fire on query strings: " + queryMatches);
        assertTrue(headerMatches.stream().anyMatch(m -> m.rule().id().equals("scanner-user-agent")));
    }

    @Test
    void reportHitsFromEveryMatchingSource() {
        HttpRequestSnapshot snapshot = HttpRequestSnapshot.builder("GET",
                        "/search/<script>alert(1)</script>")
                .rawQuery("q=<script>alert(1)</script>")
                .parameter("q", Arrays.asList("<script>alert(1)</script>"))
                .header("Referer", "https://x.example/<script>alert(1)</script>")
                .build();

        List<Match> matches = engine.inspect(snapshot);

        List<SourceKind> sources = matches.stream().map(Match::source).distinct()
                .collect(Collectors.toList());
        assertTrue(sources.size() >= 3,
                () -> "expected hits on uri/query/parameter/header, got " + sources);
        assertTrue(matches.stream().allMatch(m -> m.rule().id().equals("xss-script-tag")));
    }

    @Test
    void capsTotalMatches() {
        HttpRequestSnapshot snapshot = HttpRequestSnapshot.builder("GET", "/x")
                .rawQuery("a=<script>x</script>&b=1' OR '1'='1&c=${jndi:ldap://x}&d=../../etc/passwd&e=javascript:alert(1)")
                .parameter("a", Arrays.asList("<script>x</script>"))
                .parameter("b", Arrays.asList("1' OR '1'='1"))
                .parameter("c", Arrays.asList("${jndi:ldap://x}"))
                .parameter("d", Arrays.asList("../../etc/passwd"))
                .parameter("e", Arrays.asList("javascript:alert(1)"))
                .build();

        List<Match> matches = engine.inspect(snapshot);

        assertTrue(matches.size() <= 5);
    }

    @Test
    void customRulesExtendTheEngine() {
        Rule forbiddenWord = Rule.of("my-custom-word", AttackType.PROBE, Severity.HIGH,
                "(?i)\\bforbidden\\b", "custom demo rule");
        DetectionEngine custom = DetectionEngine.defaultEngine().withExtraRules(Arrays.asList(forbiddenWord));

        HttpRequestSnapshot snapshot = HttpRequestSnapshot.builder("GET", "/api/search")
                .rawQuery("q=the%20forbidden%20word")
                .parameter("q", Arrays.asList("the forbidden word"))
                .build();

        List<Match> matches = custom.inspect(snapshot);

        assertTrue(matches.stream().anyMatch(m -> m.rule().id().equals("my-custom-word")));
    }

    @Test
    void emptySnapshotYieldsNoMatches() {
        HttpRequestSnapshot snapshot = HttpRequestSnapshot.builder("GET", "/").build();

        assertTrue(engine.inspect(snapshot).isEmpty());
    }
}
