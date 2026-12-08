package io.github.zhangyunan1994.requestguard.boot;

import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

@Component
public class EventCollector {

    private final List<RequestGuardDetectionEvent> events = new CopyOnWriteArrayList<>();

    @EventListener
    void on(RequestGuardDetectionEvent event) {
        events.add(event);
    }

    void reset() {
        events.clear();
    }

    List<RequestGuardDetectionEvent> events() {
        return events;
    }
}
