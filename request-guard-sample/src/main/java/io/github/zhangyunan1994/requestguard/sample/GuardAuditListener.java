package io.github.zhangyunan1994.requestguard.sample;

import io.github.zhangyunan1994.requestguard.boot.RequestGuardDetectionEvent;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.stream.Collectors;

@Component
public class GuardAuditListener {

    private static final Logger log = LoggerFactory.getLogger(GuardAuditListener.class);

    @EventListener
    public void onDetection(RequestGuardDetectionEvent event) {
        String rules = event.getMatches().stream()
                .map(match -> match.rule().id())
                .distinct()
                .collect(Collectors.joining(","));

        log.warn("[audit] {} {} ip={} rules=[{}] blocked={}",
                event.getMethod(), event.getUri(), event.getClientIp(), rules, event.isBlocked());
        // forward to your alerting stack (DingTalk/email/SIEM) from here
    }
}
