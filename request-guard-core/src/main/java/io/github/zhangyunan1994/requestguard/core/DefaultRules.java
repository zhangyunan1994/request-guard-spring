package io.github.zhangyunan1994.requestguard.core;

import java.util.List;
import java.util.Set;

/**
 * Built-in rule pack. HIGH rules are precise signatures; MEDIUM rules are noisier
 * patterns meant for monitoring (see the severity-threshold option in the starter).
 */
public final class DefaultRules {

    private DefaultRules() {
    }

    public static List<Rule> all() {
        return List.of(
                // ---------- SQL injection ----------
                Rule.of("sqli-union-select", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?is)\\bunion\\b.{0,60}?\\bselect\\b",
                        "UNION ... SELECT fingerprint", Set.of()),
                Rule.of("sqli-tautology", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)\\b(?:or|and)\\s+(?:\\d+\\s*=\\s*\\d+|'[^']{0,32}'\\s*=\\s*'[^']{0,32}'?)",
                        "boolean tautology such as OR 1=1", Set.of()),
                Rule.of("sqli-quote-keyword", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)['\\\"]\\s*(?:union\\s+(?:all\\s+)?select|insert\\s+into|drop\\s+table|delete\\s+from|update\\s+\\S{1,64}\\s+set)",
                        "quote directly followed by a SQL phrase", Set.of()),
                Rule.of("sqli-stacked-query", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)['\\\"]\\s*;\\s*(?:drop|delete|insert|update|truncate|alter|exec)\\b",
                        "stacked query such as '; DROP TABLE", Set.of()),
                Rule.of("sqli-time-based", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b",
                        "time-based blind SQL injection functions", Set.of()),
                Rule.of("sqli-select-from", AttackType.SQL_INJECTION, Severity.MEDIUM,
                        "(?is)\\bselect\\b[\\s\\S]{1,120}?\\bfrom\\b",
                        "SELECT ... FROM shape; also matches prose about SQL", Set.of()),
                Rule.of("sqli-comment-bypass", AttackType.SQL_INJECTION, Severity.MEDIUM,
                        "(?i)['\\\"]\\s*(?:--|#|/\\*)",
                        "quote followed by a SQL comment marker", Set.of()),

                // ---------- XSS ----------
                Rule.of("xss-script-tag", AttackType.XSS, Severity.HIGH,
                        "(?is)<\\s*/?\\s*script\\b",
                        "script tag in a request parameter", Set.of()),
                Rule.of("xss-tag-event-handler", AttackType.XSS, Severity.HIGH,
                        "(?is)<\\s*(?:img|svg|body|input|iframe|marquee|details|video|audio|object|embed|form|a|div|span|p|table|button|textarea|select|label)\\b[^>]{0,200}?\\bon[a-z]{3,15}\\s*=",
                        "HTML tag followed by an on* event handler", Set.of()),
                Rule.of("xss-javascript-uri", AttackType.XSS, Severity.HIGH,
                        "(?i)\\bjavascript\\s*:",
                        "javascript: pseudo-protocol URI", Set.of()),
                Rule.of("xss-data-uri", AttackType.XSS, Severity.HIGH,
                        "(?i)\\bdata\\s*:\\s*text\\s*/\\s*html",
                        "data:text/html inline payload URI", Set.of()),
                Rule.of("xss-event-handler", AttackType.XSS, Severity.MEDIUM,
                        "(?i)\\bon(?:abort|animationend|animationstart|beforetoggle|blur|click|close|contextmenu|copy|cut|dblclick|dragend|dragenter|dragleave|dragover|dragstart|drop|ended|error|focus|focusin|focusout|formdata|hashchange|input|invalid|keydown|keypress|keyup|load|loadstart|loadeddata|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|pagehide|pageshow|paste|pause|play|pointercancel|pointerdown|pointerenter|pointerleave|pointermove|pointerout|pointerover|pointerup|popstate|progress|ratechange|reset|resize|scroll|securitypolicyviolation|seeked|seeking|select|selectstart|show|stalled|submit|suspend|timeupdate|toggle|touchcancel|touchend|touchmove|touchstart|transitionend|unload|volumechange|waiting|wheel)\\s*=",
                        "bare DOM event handler assignment such as onerror=", Set.of()),
                Rule.of("xss-dangerous-tag", AttackType.XSS, Severity.MEDIUM,
                        "(?is)<\\s*(?:iframe|object|embed|base|applet|marquee)\\b",
                        "tag that can load remote content automatically", Set.of()),
                Rule.of("xss-srcdoc", AttackType.XSS, Severity.MEDIUM,
                        "(?i)\\bsrcdoc\\s*=",
                        "iframe srcdoc inline document attribute", Set.of()),

                // ---------- path traversal / LFI ----------
                Rule.of("pt-dotdot", AttackType.PATH_TRAVERSAL, Severity.HIGH,
                        "(?i)\\.\\.[\\\\/]",
                        "parent-directory sequence ../ or ..\\", Set.of()),
                Rule.of("pt-encoded", AttackType.PATH_TRAVERSAL, Severity.HIGH,
                        "(?i)(?:\\.\\.(?:%2f|%5c|%c0%af|%c1%9c)|%2e%2e|%e0%80%af|%252e%252e|%c0%af|%c1%9c)",
                        "encoded traversal attempt that survives decoding", Set.of()),
                Rule.of("pt-etc-passwd", AttackType.PATH_TRAVERSAL, Severity.HIGH,
                        "(?i)(?:etc/|proc/self/)(?:passwd|shadow|hosts|environ|status|cmdline|group|fstab)\\b",
                        "reference to a sensitive system file", Set.of()),

                // ---------- command injection ----------
                Rule.of("cmd-pipe-exec", AttackType.COMMAND_INJECTION, Severity.HIGH,
                        "(?i)(?:[;&|]|\\$\\(|`)\\s*(?:rm\\s+-\\w+|chmod\\s+777|wget|curl|nc\\s|netcat|bash\\s+-|zsh\\s+-|python\\d?\\s+-c|perl\\s+-e|powershell|whoami|uname\\s|nmap\\s|cat\\s+/)",
                        "shell metacharacter followed by a command name", Set.of()),

                // ---------- JNDI / Log4Shell ----------
                Rule.of("jndi-lookup", AttackType.JNDI_INJECTION, Severity.HIGH,
                        "(?is)\\$\\{[^}]{0,100}?jndi[^}]{0,100}?\\}",
                        "${jndi:...} lookup expression", Set.of()),
                Rule.of("jndi-evasion", AttackType.JNDI_INJECTION, Severity.HIGH,
                        "(?i)\\$\\{\\s*(?:lower|upper|env|sys|date|script|java|bundle)\\s*[:}]",
                        "log4shell evasion prefix such as ${lower:", Set.of()),

                // ---------- fastjson autotype ----------
                Rule.of("fastjson-autotype", AttackType.DESERIALIZATION, Severity.HIGH,
                        "(?i)\"@type\"\\s*:\\s*\"?\\[?\\s*\"?(?:L)?[\\w$]+(?:\\.[\\w$]+)++(?![/-])",
                        "fastjson @type gadget class; covers plain, L...; and [array] forms, rejects URI-shaped values", Set.of()),

                // ---------- scanner fingerprints ----------
                Rule.of("scanner-user-agent", AttackType.SCANNER, Severity.HIGH,
                        "(?i)\\b(?:sqlmap|nikto|nessus|acunetix|netsparker|nuclei|gobuster|dirbuster|dirsearch|feroxbuster|wpscan|hydra|masscan|zgrab|arachni|w3af|whatweb|openvas|dirb|wfuzz|ffuf|havij|burpsuite|owasp\\s*zap|xray|crawlergo)\\b",
                        "well-known security scanner User-Agent token",
                        Set.of(SourceKind.HEADER)),

                // ---------- generic probing noise ----------
                Rule.of("probe-php-files", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)\\.(?:php\\d?|phtml|asp|aspx|jsp|jspx|cgi|cfm|bat|sh|bak|sql|ini|env)\\b",
                        "request for a non-JVM script/config file extension",
                        Set.of(SourceKind.URI)),
                Rule.of("probe-common-paths", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)/(?:wp-admin|wp-login|wp-content|wp-includes|phpmyadmin|phpinfo|xmlrpc|\\.git|\\.env|\\.htaccess|\\.aws|\\.ssh|\\.ds_store|web\\.config)\\b",
                        "request for a common compromised-app path",
                        Set.of(SourceKind.URI)),
                Rule.of("ssti-math-probe", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)\\$\\{[^}]{0,32}\\s*[*+]\\s*[^}]{0,32}\\}",
                        "template arithmetic such as ${7*7} used to test SSTI", Set.of()),
                Rule.of("log-forging", AttackType.PROBE, Severity.LOW,
                        "[\\r\\n]",
                        "newline smuggled into a header or parameter",
                        Set.of(SourceKind.QUERY, SourceKind.PARAMETER, SourceKind.HEADER))
        );
    }
}
