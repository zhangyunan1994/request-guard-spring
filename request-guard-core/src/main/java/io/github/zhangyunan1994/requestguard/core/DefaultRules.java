package io.github.zhangyunan1994.requestguard.core;

import java.util.Arrays;
import java.util.List;

/**
 * Built-in rule pack. HIGH rules are precise signatures; MEDIUM rules are noisier
 * patterns meant for monitoring (see the severity-threshold option in the starter).
 */
public final class DefaultRules {

    private DefaultRules() {
    }

    public static List<Rule> all() {
        return Arrays.asList(
                // ---------- SQL injection ----------
                Rule.of("sqli-union-select", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?is)\\bunion\\b.{0,60}?\\bselect\\b",
                        "UNION ... SELECT fingerprint"),
                Rule.of("sqli-tautology", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)\\b(?:or|and)\\s+(?:\\d+\\s*=\\s*\\d+|'[^']{0,32}'\\s*=\\s*'[^']{0,32}'?)",
                        "boolean tautology such as OR 1=1"),
                Rule.of("sqli-quote-keyword", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)['\\\"]\\s*(?:union\\s+(?:all\\s+)?select|insert\\s+into|drop\\s+table|delete\\s+from|update\\s+\\S{1,64}\\s+set)",
                        "quote directly followed by a SQL phrase"),
                Rule.of("sqli-stacked-query", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)['\\\"]\\s*;\\s*(?:drop|delete|insert|update|truncate|alter|exec)\\b",
                        "stacked query such as '; DROP TABLE"),
                Rule.of("sqli-time-based", AttackType.SQL_INJECTION, Severity.HIGH,
                        "(?i)\\b(?:sleep|benchmark|pg_sleep)\\s*\\(|\\bwaitfor\\s+delay\\b",
                        "time-based blind SQL injection functions"),
                Rule.of("sqli-select-from", AttackType.SQL_INJECTION, Severity.MEDIUM,
                        "(?is)\\bselect\\b[\\s\\S]{1,120}?\\bfrom\\b",
                        "SELECT ... FROM shape; also matches prose about SQL"),
                Rule.of("sqli-comment-bypass", AttackType.SQL_INJECTION, Severity.MEDIUM,
                        "(?i)['\\\"]\\s*(?:--|#|/\\*)",
                        "quote followed by a SQL comment marker"),

                // ---------- XSS ----------
                Rule.of("xss-script-tag", AttackType.XSS, Severity.HIGH,
                        "(?is)<\\s*/?\\s*script\\b",
                        "script tag in a request parameter"),
                Rule.of("xss-tag-event-handler", AttackType.XSS, Severity.HIGH,
                        "(?is)<\\s*(?:img|svg|body|input|iframe|marquee|details|video|audio|object|embed|form|a|div|span|p|table|button|textarea|select|label)\\b[^>]{0,200}?\\bon[a-z]{3,15}\\s*=",
                        "HTML tag followed by an on* event handler"),
                Rule.of("xss-javascript-uri", AttackType.XSS, Severity.HIGH,
                        "(?i)\\bjavascript\\s*:",
                        "javascript: pseudo-protocol URI"),
                Rule.of("xss-data-uri", AttackType.XSS, Severity.HIGH,
                        "(?i)\\bdata\\s*:\\s*text\\s*/\\s*html",
                        "data:text/html inline payload URI"),
                Rule.of("xss-event-handler", AttackType.XSS, Severity.MEDIUM,
                        "(?i)\\bon(?:abort|animationend|animationstart|beforetoggle|blur|click|close|contextmenu|copy|cut|dblclick|dragend|dragenter|dragleave|dragover|dragstart|drop|ended|error|focus|focusin|focusout|formdata|hashchange|input|invalid|keydown|keypress|keyup|load|loadstart|loadeddata|mousedown|mouseenter|mouseleave|mousemove|mouseout|mouseover|mouseup|pagehide|pageshow|paste|pause|play|pointercancel|pointerdown|pointerenter|pointerleave|pointermove|pointerout|pointerover|pointerup|popstate|progress|ratechange|reset|resize|scroll|securitypolicyviolation|seeked|seeking|select|selectstart|show|stalled|submit|suspend|timeupdate|toggle|touchcancel|touchend|touchmove|touchstart|transitionend|unload|volumechange|waiting|wheel)\\s*=",
                        "bare DOM event handler assignment such as onerror="),
                Rule.of("xss-dangerous-tag", AttackType.XSS, Severity.MEDIUM,
                        "(?is)<\\s*(?:iframe|object|embed|base|applet|marquee)\\b",
                        "tag that can load remote content automatically"),
                Rule.of("xss-srcdoc", AttackType.XSS, Severity.MEDIUM,
                        "(?i)\\bsrcdoc\\s*=",
                        "iframe srcdoc inline document attribute"),

                // ---------- path traversal / LFI ----------
                Rule.of("pt-dotdot", AttackType.PATH_TRAVERSAL, Severity.HIGH,
                        "(?i)\\.\\.[\\\\/]",
                        "parent-directory sequence ../ or ..\\"),
                Rule.of("pt-encoded", AttackType.PATH_TRAVERSAL, Severity.HIGH,
                        "(?i)(?:\\.\\.(?:%2f|%5c|%c0%af|%c1%9c)|%2e%2e|%e0%80%af|%252e%252e|%c0%af|%c1%9c)",
                        "encoded traversal attempt that survives decoding"),
                Rule.of("pt-etc-passwd", AttackType.PATH_TRAVERSAL, Severity.HIGH,
                        "(?i)(?:etc/|proc/self/)(?:passwd|shadow|hosts|environ|status|cmdline|group|fstab)\\b",
                        "reference to a sensitive system file"),

                // ---------- command injection ----------
                Rule.of("cmd-pipe-exec", AttackType.COMMAND_INJECTION, Severity.HIGH,
                        "(?i)(?:[;&|]|\\$\\(|`)\\s*(?:rm\\s+-\\w+|chmod\\s+777|wget|curl|nc\\s|netcat|bash\\s+-|zsh\\s+-|python\\d?\\s+-c|perl\\s+-e|powershell|whoami|uname\\s|nmap\\s|cat\\s+/)",
                        "shell metacharacter followed by a command name"),

                // ---------- JNDI / Log4Shell ----------
                Rule.of("jndi-lookup", AttackType.JNDI_INJECTION, Severity.HIGH,
                        "(?is)\\$\\{[^}]{0,100}?jndi[^}]{0,100}?\\}",
                        "${jndi:...} lookup expression"),
                Rule.of("jndi-evasion", AttackType.JNDI_INJECTION, Severity.HIGH,
                        "(?i)\\$\\{\\s*(?:lower|upper|env|sys|date|script|java|bundle)\\s*[:}]",
                        "log4shell evasion prefix such as ${lower:"),

                // ---------- SSRF ----------
                Rule.of("ssrf-cloud-metadata", AttackType.SSRF, Severity.HIGH,
                        "(?i)169\\.254\\.169\\.254|metadata\\.google\\.internal|100\\.100\\.100\\.200|\\[fd00:ec2::254\\]",
                        "cloud instance metadata endpoint referenced in a request"),
                Rule.of("ssrf-exotic-scheme", AttackType.SSRF, Severity.HIGH,
                        "(?i)\\b(?:gopher|dict|jar|netdoc)\\s*:",
                        "non-HTTP protocol scheme used for SSRF tunneling"),
                Rule.of("ssrf-common-scheme", AttackType.SSRF, Severity.MEDIUM,
                        "(?i)\\b(?:file|ftp|ftps|ldap|ldaps|sftp)\\s*:",
                        "file/ftp/ldap scheme in request content, possible SSRF/LFI vector"),
                Rule.of("ssrf-internal-target", AttackType.SSRF, Severity.MEDIUM,
                        "(?i)(?<!\\d)(?:127\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|10\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}|192\\.168\\.\\d{1,3}\\.\\d{1,3}|172\\.(?:1[6-9]|2\\d|3[01])\\.\\d{1,3}\\.\\d{1,3}|0\\.0\\.0\\.0|\\blocalhost\\b|\\[::1\\])",
                        "RFC1918 / loopback target inside request content"),

                // ---------- fastjson autotype ----------
                Rule.of("fastjson-autotype", AttackType.DESERIALIZATION, Severity.HIGH,
                        "(?i)\"@type\"\\s*:\\s*\"?\\[?\\s*\"?(?:L)?[\\w$]+(?:\\.[\\w$]+)++(?![/-])",
                        "fastjson @type gadget class; covers plain, L...; and [array] forms, rejects URI-shaped values"),

                // ---------- JSONP callback injection ----------
                Rule.of("xss-jsonp-callback", AttackType.XSS, Severity.HIGH,
                        "(?i)\\b(?:callback|jsonp|jsonpcallback|_callback)\\b\\s*=\\s*(?:(?:window|document|self|parent|top|globalthis)\\s*\\.[\\w$]+\\s*=|[^&\\s]{0,60}[;()<>\"'])",
                        "JSONP callback parameter carrying JS injection such as window.x= or ;alert(1)",
                        SourceKind.QUERY, SourceKind.PARAMETER),

                // ---------- scanner fingerprints ----------
                Rule.of("scanner-user-agent", AttackType.SCANNER, Severity.HIGH,
                        "(?i)\\b(?:sqlmap|nikto|nessus|acunetix|netsparker|nuclei|gobuster|dirbuster|dirsearch|feroxbuster|wpscan|hydra|masscan|zgrab|arachni|w3af|whatweb|openvas|dirb|wfuzz|ffuf|havij|burpsuite|owasp\\s*zap|xray|crawlergo)\\b",
                        "well-known security scanner User-Agent token",
                        SourceKind.HEADER),

                // ---------- generic probing noise ----------
                Rule.of("probe-php-files", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)\\.(?:php\\d?|phtml|asp|aspx|jsp|jspx|cgi|cfm|bat|sh|bak|sql|ini|env)\\b",
                        "request for a non-JVM script/config file extension",
                        SourceKind.URI),
                Rule.of("probe-common-paths", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)/(?:wp-admin|wp-login|wp-content|wp-includes|phpmyadmin|phpinfo|xmlrpc|\\.git|\\.env|\\.htaccess|\\.aws|\\.ssh|\\.ds_store|web\\.config)\\b",
                        "request for a common compromised-app path",
                        SourceKind.URI),
                Rule.of("probe-management-paths", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)/(?:actuator(?:/(?:env|heapdump|prometheus|threaddump|dump|mappings|beans|configprops|loggers|info|refresh|flyway|liquibase|scheduledtasks|sessions|startup|caches|conditions))?(?:/|\\b)|heapdump\\b|druid(?:/|\\.html|\\b)|swagger(?:-ui|-resources|\\b)|v[23]/api-docs|api-docs\\b|jolokia\\b|prometheus\\b)",
                        "management console / actuator / api-docs probing",
                        SourceKind.URI),
                Rule.of("probe-bucket-enumeration", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)(?:^|&)(?:list-type=|max-keys=|continuation-token=|acl(?:=|&|$)|uploads(?:=|&|$))",
                        "S3/KS3/OSS object listing probe against an application host",
                        SourceKind.QUERY, SourceKind.PARAMETER),
                Rule.of("ssti-math-probe", AttackType.PROBE, Severity.MEDIUM,
                        "(?i)\\$\\{[^}]{0,32}\\s*[*+]\\s*[^}]{0,32}\\}",
                        "template arithmetic such as ${7*7} used to test SSTI"),
                Rule.of("log-forging", AttackType.PROBE, Severity.LOW,
                        "[\\r\\n]",
                        "newline smuggled into a header or parameter",
                        SourceKind.QUERY, SourceKind.PARAMETER, SourceKind.HEADER)
        );
    }
}
