package io.github.zhangyunan1994.requestguard.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Servlet-free view of the parts of one HTTP request that should be inspected.
 */
public final class HttpRequestSnapshot {

    private final String method;
    private final String uri;
    private final String rawQuery;
    private final Map<String, List<String>> parameters;
    private final Map<String, String> headers;
    private final String body;

    private HttpRequestSnapshot(Builder builder) {
        this.method = builder.method;
        this.uri = builder.uri;
        this.rawQuery = builder.rawQuery;
        this.parameters = Collections.unmodifiableMap(new LinkedHashMap<>(builder.parameters));
        this.headers = Collections.unmodifiableMap(new LinkedHashMap<>(builder.headers));
        this.body = builder.body;
    }

    public static Builder builder(String method, String uri) {
        return new Builder(method, uri);
    }

    public String method() {
        return method;
    }

    public String uri() {
        return uri;
    }

    public String rawQuery() {
        return rawQuery;
    }

    public Map<String, List<String>> parameters() {
        return parameters;
    }

    public Map<String, String> headers() {
        return headers;
    }

    public String body() {
        return body;
    }

    public static final class Builder {
        private final String method;
        private final String uri;
        private String rawQuery;
        private final Map<String, List<String>> parameters = new LinkedHashMap<>();
        private final Map<String, String> headers = new LinkedHashMap<>();
        private String body;

        private Builder(String method, String uri) {
            this.method = method;
            this.uri = uri;
        }

        public Builder rawQuery(String rawQuery) {
            this.rawQuery = rawQuery;
            return this;
        }

        public Builder parameter(String name, List<String> values) {
            if (name != null && values != null && !values.isEmpty()) {
                this.parameters.put(name, new ArrayList<>(values));
            }
            return this;
        }

        public Builder header(String name, String value) {
            if (name != null && value != null) {
                this.headers.put(name, value);
            }
            return this;
        }

        public Builder body(String body) {
            this.body = body;
            return this;
        }

        public HttpRequestSnapshot build() {
            return new HttpRequestSnapshot(this);
        }
    }
}
