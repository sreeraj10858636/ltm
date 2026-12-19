package com.chitfund.chitfundapigateway.config;

import org.springframework.cloud.gateway.route.RouteLocator;
import org.springframework.cloud.gateway.route.builder.RouteLocatorBuilder;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class GatewayConfig {

    /**
     * Configures programmatic routing rules for the Spring Cloud Gateway.
     * Maps incoming API paths to their respective microservices registered in Eureka.
     *
     * @param builder The RouteLocatorBuilder provided by Spring Cloud Gateway to construct routes.
     * @return A configured RouteLocator containing all application route definitions.
     */
    @Bean
    public RouteLocator routes(RouteLocatorBuilder builder) {
        // Initialize the route builder to start chaining route definitions
        return builder.routes()

                // Route 1: Authentication Service
                // Matches any incoming request starting with /api/auth/ and load-balances it to 'tripzy-auth-service'
                .route("auth-service", r -> r
                        .path("/api/auth/**") //Uses Ant-style path patterns (/**) to match the base path and all nested sub-paths.

                        .uri("lb://tripzy-auth-service")) //lb:// tells Gateway to resolve the service name through Eureka and use client-side load balancing.

                // Finalize and build the immutable RouteLocator instance
                .build();
    }
}
