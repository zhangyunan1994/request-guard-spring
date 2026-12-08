package io.github.zhangyunan1994.requestguard.boot;

import io.github.zhangyunan1994.requestguard.core.DetectionEngine;
import io.github.zhangyunan1994.requestguard.core.Rule;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.autoconfigure.condition.ConditionalOnWebApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.annotation.Bean;

import java.util.List;

@AutoConfiguration
@ConditionalOnWebApplication(type = ConditionalOnWebApplication.Type.SERVLET)
@EnableConfigurationProperties(RequestGuardProperties.class)
@ConditionalOnProperty(prefix = "request-guard", name = "enabled", havingValue = "true", matchIfMissing = true)
public class RequestGuardAutoConfiguration {

    @Bean
    @ConditionalOnMissingBean(DetectionEngine.class)
    public DetectionEngine requestGuardDetectionEngine(RequestGuardProperties properties) {
        List<Rule> customRules = properties.customRulesAsRules();
        if (!properties.isDefaultRulesEnabled()) {
            return DetectionEngine.of(customRules);
        }
        return customRules.isEmpty()
                ? DetectionEngine.defaultEngine()
                : DetectionEngine.defaultEngine().withExtraRules(customRules);
    }

    @Bean
    @ConditionalOnMissingBean
    public FilterRegistrationBean<RequestGuardFilter> requestGuardFilter(
            DetectionEngine engine, RequestGuardProperties properties,
            ApplicationEventPublisher eventPublisher) {
        FilterRegistrationBean<RequestGuardFilter> registration = new FilterRegistrationBean<>(
                new RequestGuardFilter(engine, properties, eventPublisher));
        registration.setOrder(properties.getOrder());
        return registration;
    }
}
