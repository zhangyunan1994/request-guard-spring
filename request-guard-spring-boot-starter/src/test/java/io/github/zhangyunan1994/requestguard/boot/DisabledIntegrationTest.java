package io.github.zhangyunan1994.requestguard.boot;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = TestWebApp.class, properties = {
        "request-guard.enabled=false"
})
@AutoConfigureMockMvc
class DisabledIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private EventCollector events;

    @BeforeEach
    void reset() {
        events.reset();
    }

    @Test
    void guardCanBeSwitchedOff() throws Exception {
        mockMvc.perform(get("/api/search").param("q", "1' OR '1'='1"))
                .andExpect(status().isOk());

        assertTrue(events.events().isEmpty());
    }
}
