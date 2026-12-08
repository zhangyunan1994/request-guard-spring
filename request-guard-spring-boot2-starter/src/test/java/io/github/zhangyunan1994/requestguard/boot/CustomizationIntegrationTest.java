package io.github.zhangyunan1994.requestguard.boot;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = TestWebApp.class, properties = {
        "request-guard.severity-threshold=LOW",
        "request-guard.max-body-size=10B",
        "request-guard.custom-rules[0].id=my-word",
        "request-guard.custom-rules[0].attack-type=PROBE",
        "request-guard.custom-rules[0].severity=HIGH",
        "request-guard.custom-rules[0].pattern=(?i)\\\\bsecret-project\\\\b",
        "request-guard.custom-rules[0].description=internal codename must not leak"
})
@AutoConfigureMockMvc
class CustomizationIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private EventCollector events;

    @BeforeEach
    void reset() {
        events.reset();
    }

    @Test
    void customRuleBlocksItsPattern() throws Exception {
        mockMvc.perform(get("/api/search").param("q", "see the secret-project spec"))
                .andExpect(status().isForbidden());

        assertTrue(events.events().get(0).getMatches().stream()
                .anyMatch(m -> m.rule().id().equals("my-word")));
    }

    @Test
    void lowSeverityBlocksOnceThresholdIsLowered() throws Exception {
        mockMvc.perform(get("/api/search").param("q", "line1\nline2"))
                .andExpect(status().isForbidden());

        assertTrue(events.events().get(0).getMatches().stream()
                .anyMatch(m -> m.rule().id().equals("log-forging")));
    }

    @Test
    void oversizedBodyIsPassedThroughUntouched() throws Exception {
        String body = "{\"name\":\"a-very-long-benign-value-that-exceeds-the-limit\"}";

        mockMvc.perform(post("/api/echo")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.name").value("a-very-long-benign-value-that-exceeds-the-limit"));

        assertEquals(0, events.events().size());
    }
}
