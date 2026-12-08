package io.github.zhangyunan1994.requestguard.boot;

import io.github.zhangyunan1994.requestguard.core.Match;
import org.springframework.context.ApplicationEvent;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Published for every request that produced at least one rule match.
 * Subscribe with a plain {@code @EventListener} to forward to your alerting stack.
 */
public class RequestGuardDetectionEvent extends ApplicationEvent {

    private final String method;
    private final String uri;
    private final String clientIp;
    private final List<Match> matches;
    private final boolean blocked;

    public RequestGuardDetectionEvent(Object source, String method, String uri, String clientIp,
                                      List<Match> matches, boolean blocked) {
        super(source);
        this.method = method;
        this.uri = uri;
        this.clientIp = clientIp;
        this.matches = Collections.unmodifiableList(new ArrayList<>(matches));
        this.blocked = blocked;
    }

    public String getMethod() {
        return method;
    }

    public String getUri() {
        return uri;
    }

    public String getClientIp() {
        return clientIp;
    }

    public List<Match> getMatches() {
        return matches;
    }

    public boolean isBlocked() {
        return blocked;
    }
}
