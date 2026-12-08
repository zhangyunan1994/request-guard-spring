package io.github.zhangyunan1994.requestguard.sample;

import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.Map;

@RestController
public class DemoController {

    @GetMapping("/api/search")
    public Map<String, Object> search(@RequestParam(defaultValue = "") String q) {
        return Collections.<String, Object>singletonMap("result", "searched: " + q);
    }

    @PostMapping("/api/echo")
    public Map<String, Object> echo(@RequestBody(required = false) Map<String, Object> body) {
        return body == null ? Collections.<String, Object>singletonMap("received", true) : body;
    }

    @GetMapping("/api/health")
    public Map<String, Object> health() {
        return Collections.<String, Object>singletonMap("status", "UP");
    }
}
