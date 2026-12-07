package io.github.zhangyunan1994.requestguard.sample;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.web.servlet.MockMvc;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(classes = SampleApplication.class)
@AutoConfigureMockMvc
class SampleApplicationTest {

    @Autowired
    private MockMvc mockMvc;

    @Test
    void benignTrafficIsServed() throws Exception {
        mockMvc.perform(get("/api/search").param("q", "hello"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.result").value("searched: hello"));
    }

    @Test
    void maliciousTrafficIsBlocked() throws Exception {
        mockMvc.perform(get("/api/search").param("q", "1' OR '1'='1"))
                .andExpect(status().isForbidden());
    }

    @Test
    void customRuleFromYamlBlocks() throws Exception {
        mockMvc.perform(get("/api/search").param("q", "see project-xf-7788 docs"))
                .andExpect(status().isForbidden());
    }
}
