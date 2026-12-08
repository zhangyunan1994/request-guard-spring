package io.github.zhangyunan1994.requestguard.boot;

import io.github.zhangyunan1994.requestguard.core.DetectionEngine;
import io.github.zhangyunan1994.requestguard.core.HttpRequestSnapshot;
import io.github.zhangyunan1994.requestguard.core.Match;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;

public class RequestGuardFilter extends OncePerRequestFilter {

    private static final Logger log = LoggerFactory.getLogger(RequestGuardFilter.class);

    private final DetectionEngine engine;
    private final RequestGuardProperties properties;
    private final ApplicationEventPublisher eventPublisher;
    private final AntPathMatcher pathMatcher = new AntPathMatcher();

    public RequestGuardFilter(DetectionEngine engine, RequestGuardProperties properties,
                              ApplicationEventPublisher eventPublisher) {
        this.engine = engine;
        this.properties = properties;
        this.eventPublisher = eventPublisher;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
                                    FilterChain filterChain) throws ServletException, IOException {
        if (isWhitelisted(request)) {
            filterChain.doFilter(request, response);
            return;
        }

        Map<String, String[]> parameterMap = request.getParameterMap();

        BoundedBodyRequestWrapper wrapper = BoundedBodyRequestWrapper.wrap(request,
                properties.getMaxBodySize().toBytes(), RequestGuardFilter::isScannableContentType);
        HttpServletRequest downstream = wrapper != null ? wrapper : request;

        List<Match> matches = inspect(request, parameterMap, wrapper);

        if (matches.isEmpty()) {
            filterChain.doFilter(downstream, response);
            return;
        }

        boolean blocked = properties.getMode() == RequestGuardProperties.Mode.BLOCK
                && matches.stream().anyMatch(m -> m.rule().severity().atLeast(properties.getSeverityThreshold()));

        String clientIp = clientIp(request);
        String ruleIds = matches.stream()
                .map(m -> m.rule().id() + "@" + m.source())
                .collect(Collectors.joining(","));

        log.warn("request-guard: {} {} ip={} rules=[{}]{}",
                request.getMethod(), request.getRequestURI(), clientIp, ruleIds,
                blocked ? " -> blocked" : " (monitor)");

        eventPublisher.publishEvent(new RequestGuardDetectionEvent(this, request.getMethod(),
                request.getRequestURI(), clientIp, matches, blocked));

        if (blocked) {
            writeBlocked(response);
            return;
        }
        filterChain.doFilter(downstream, response);
    }

    private List<Match> inspect(HttpServletRequest request, Map<String, String[]> parameterMap,
                                BoundedBodyRequestWrapper wrapper) {
        HttpRequestSnapshot.Builder builder = HttpRequestSnapshot.builder(request.getMethod(),
                        request.getRequestURI())
                .rawQuery(request.getQueryString());
        if (wrapper != null) {
            builder.body(wrapper.bodyText());
        }
        parameterMap.forEach((name, values) -> builder.parameter(name, Arrays.asList(values)));
        for (String headerName : properties.getInspectHeaders()) {
            String value = request.getHeader(headerName);
            if (value != null) {
                builder.header(headerName, value);
            }
        }
        try {
            return engine.inspect(builder.build());
        } catch (RuntimeException ex) {
            log.warn("request-guard: analysis failed for {} {}; failing open",
                    request.getMethod(), request.getRequestURI(), ex);
            return Collections.emptyList();
        }
    }

    private boolean isWhitelisted(HttpServletRequest request) {
        String contextPath = request.getContextPath();
        String path = request.getRequestURI().substring(contextPath.length());
        for (String pattern : properties.getWhitelistPaths()) {
            if (pathMatcher.match(pattern, path)) {
                return true;
            }
        }
        return false;
    }

    static boolean isScannableContentType(String contentType) {
        String ct = contentType.toLowerCase(Locale.ROOT);
        return ct.startsWith("text/")
                || ct.contains("json")
                || ct.contains("xml")
                || ct.contains("x-www-form-urlencoded")
                || ct.contains("javascript")
                || ct.contains("graphql");
    }

    static String clientIp(HttpServletRequest request) {
        String forwarded = request.getHeader("X-Forwarded-For");
        if (forwarded != null && !forwarded.trim().isEmpty()) {
            int comma = forwarded.indexOf(',');
            return comma > 0 ? forwarded.substring(0, comma).trim() : forwarded.trim();
        }
        return request.getRemoteAddr();
    }

    private static void writeBlocked(HttpServletResponse response) throws IOException {
        if (response.isCommitted()) {
            return;
        }
        response.setStatus(HttpServletResponse.SC_FORBIDDEN);
        response.setContentType("application/json");
        response.setCharacterEncoding("UTF-8");
        response.getWriter().write("{\"status\":403,\"message\":\"Blocked by request-guard\"}");
    }
}
