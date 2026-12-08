package io.github.zhangyunan1994.requestguard.boot;

import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.Map;

@SpringBootApplication
public class TestWebApp {

    @RestController
    static class EchoController {

        @GetMapping("/api/search")
        Map<String, Object> search(@RequestParam(defaultValue = "") String q) {
            return Collections.<String, Object>singletonMap("q", q);
        }

        @PostMapping("/api/submit")
        Map<String, Object> submit(@RequestParam(defaultValue = "") String q) {
            return Collections.<String, Object>singletonMap("q", q);
        }

        @PostMapping("/api/echo")
        Map<String, Object> echo(@RequestBody(required = false) Map<String, Object> body) {
            return body == null ? Collections.<String, Object>emptyMap() : body;
        }

        @GetMapping("/public/ping")
        Map<String, Object> ping() {
            return Collections.<String, Object>singletonMap("status", "pong");
        }
    }
}
