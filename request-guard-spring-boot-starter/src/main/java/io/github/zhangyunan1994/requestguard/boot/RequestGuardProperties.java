package io.github.zhangyunan1994.requestguard.boot;

import io.github.zhangyunan1994.requestguard.core.AttackType;
import io.github.zhangyunan1994.requestguard.core.Rule;
import io.github.zhangyunan1994.requestguard.core.Severity;
import io.github.zhangyunan1994.requestguard.core.SourceKind;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.core.Ordered;
import org.springframework.util.unit.DataSize;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

@ConfigurationProperties(prefix = "request-guard")
public class RequestGuardProperties {

    /** Master switch; when false no filter is registered. */
    private boolean enabled = true;

    /** BLOCK rejects qualifying requests with 403; MONITOR only logs and publishes events. */
    private Mode mode = Mode.BLOCK;

    /** In BLOCK mode only matches at or above this severity are rejected. */
    private Severity severityThreshold = Severity.HIGH;

    /** Filter registration order in the servlet chain. */
    private int order = Ordered.HIGHEST_PRECEDENCE + 20;

    /** Bodies larger than this are not buffered for inspection. */
    private DataSize maxBodySize = DataSize.ofMegabytes(1);

    /** Header names whose values are inspected. */
    private List<String> inspectHeaders = new ArrayList<>(Arrays.asList("User-Agent", "Referer", "Cookie"));

    /** Ant-style paths that bypass detection entirely. */
    private List<String> whitelistPaths = new ArrayList<>();

    /** Whether the built-in rule pack is loaded. */
    private boolean defaultRulesEnabled = true;

    /** Extra rules appended to the built-in pack. */
    private List<CustomRule> customRules = new ArrayList<>();

    public enum Mode {
        BLOCK,
        MONITOR
    }

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public Mode getMode() {
        return mode;
    }

    public void setMode(Mode mode) {
        this.mode = mode;
    }

    public Severity getSeverityThreshold() {
        return severityThreshold;
    }

    public void setSeverityThreshold(Severity severityThreshold) {
        this.severityThreshold = severityThreshold;
    }

    public int getOrder() {
        return order;
    }

    public void setOrder(int order) {
        this.order = order;
    }

    public DataSize getMaxBodySize() {
        return maxBodySize;
    }

    public void setMaxBodySize(DataSize maxBodySize) {
        this.maxBodySize = maxBodySize;
    }

    public List<String> getInspectHeaders() {
        return inspectHeaders;
    }

    public void setInspectHeaders(List<String> inspectHeaders) {
        this.inspectHeaders = inspectHeaders;
    }

    public List<String> getWhitelistPaths() {
        return whitelistPaths;
    }

    public void setWhitelistPaths(List<String> whitelistPaths) {
        this.whitelistPaths = whitelistPaths;
    }

    public boolean isDefaultRulesEnabled() {
        return defaultRulesEnabled;
    }

    public void setDefaultRulesEnabled(boolean defaultRulesEnabled) {
        this.defaultRulesEnabled = defaultRulesEnabled;
    }

    public List<CustomRule> getCustomRules() {
        return customRules;
    }

    public void setCustomRules(List<CustomRule> customRules) {
        this.customRules = customRules;
    }

    public List<Rule> customRulesAsRules() {
        List<Rule> rules = new ArrayList<>(customRules.size());
        for (CustomRule custom : customRules) {
            rules.add(custom.toRule());
        }
        return rules;
    }

    public static class CustomRule {

        private String id;
        private AttackType attackType = AttackType.PROBE;
        private Severity severity = Severity.MEDIUM;
        private String pattern;
        private String description = "";
        private List<SourceKind> sources = new ArrayList<>();

        public String getId() {
            return id;
        }

        public void setId(String id) {
            this.id = id;
        }

        public AttackType getAttackType() {
            return attackType;
        }

        public void setAttackType(AttackType attackType) {
            this.attackType = attackType;
        }

        public Severity getSeverity() {
            return severity;
        }

        public void setSeverity(Severity severity) {
            this.severity = severity;
        }

        public String getPattern() {
            return pattern;
        }

        public void setPattern(String pattern) {
            this.pattern = pattern;
        }

        public String getDescription() {
            return description;
        }

        public void setDescription(String description) {
            this.description = description;
        }

        public List<SourceKind> getSources() {
            return sources;
        }

        public void setSources(List<SourceKind> sources) {
            this.sources = sources;
        }

        Rule toRule() {
            if (id == null || id.trim().isEmpty() || pattern == null || pattern.trim().isEmpty()) {
                throw new IllegalArgumentException(
                        "request-guard.custom-rules entries require both id and pattern");
            }
            return Rule.of(id, attackType, severity, pattern, description,
                    sources.toArray(new SourceKind[0]));
        }
    }
}
