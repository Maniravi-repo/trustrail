package com.trustrail.api.security;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.env.Environment;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.util.StringUtils;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;

@Configuration
public class ApiSecurityConfiguration {

    @Bean
    SecurityFilterChain apiSecurityFilterChain(HttpSecurity http, Environment environment) throws Exception {
        String issuer = environment.getProperty("OIDC_ISSUER_URI");
        boolean oidcConfigured = StringUtils.hasText(issuer);
        boolean localHelpersEnabled = environment.getProperty("trustrail.local-helpers.enabled", Boolean.class, false);

        http.csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(authorize -> {
                    authorize.requestMatchers("/actuator/health").permitAll();
                    if (localHelpersEnabled) {
                        authorize.requestMatchers("/local-passkey-enrollment.html").permitAll();
                        authorize.requestMatchers("/local-mandate-approval.html").permitAll();
                        authorize.requestMatchers("/local-action-approval.html").permitAll();
                    } else {
                        authorize.requestMatchers(
                                "/local-passkey-enrollment.html",
                                "/local-mandate-approval.html",
                                "/local-action-approval.html").denyAll();
                    }
                    if (oidcConfigured) {
                        authorize.anyRequest().authenticated();
                    } else {
                        authorize.anyRequest().denyAll();
                    }
                });

        if (oidcConfigured) {
            String audience = environment.getProperty("OIDC_AUDIENCE", "trustrail-api");
            NimbusJwtDecoder decoder = NimbusJwtDecoder.withIssuerLocation(issuer).build();
            OAuth2TokenValidator<Jwt> audienceValidator = jwt -> jwt.getAudience() != null
                    && jwt.getAudience().contains(audience)
                    ? OAuth2TokenValidatorResult.success()
                    : OAuth2TokenValidatorResult.failure(new OAuth2Error(
                            "invalid_token", "Token audience does not match TrustRail API", null));
            decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                    JwtValidators.createDefaultWithIssuer(issuer), audienceValidator));

            http.oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt.decoder(decoder)));
        }

        return http.build();
    }
}
