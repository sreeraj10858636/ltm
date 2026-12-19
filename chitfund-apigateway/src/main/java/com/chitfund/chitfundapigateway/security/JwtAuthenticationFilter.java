package com.chitfund.chitfundapigateway.security;

import org.springframework.cloud.gateway.filter.GatewayFilterChain;
import org.springframework.cloud.gateway.filter.GlobalFilter;
import org.springframework.core.Ordered;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.web.server.ServerWebExchange;
import reactor.core.publisher.Mono;

/**
 * Global filter for Spring Cloud Gateway that intercepts incoming requests
 * to validate JSON Web Tokens (JWT) before routing them to downstream microservices.
 */
@Component
public class JwtAuthenticationFilter implements GlobalFilter, Ordered {
    private final JwtUtil jwtUtil;

    public JwtAuthenticationFilter(JwtUtil jwtUtil)
    {
        this.jwtUtil = jwtUtil;
    }

    /**
     * Defines the execution priority of this filter.
     * A negative value (-1) ensures security validation runs before standard routing filters.
     * @return The order priority integer.
     */
    @Override
    public int getOrder()
    {
        // Set the order of the filter to ensure it runs before other filters
        return -1; // Run before other filters
    }

    /**
     * Intercepts every incoming HTTP request passing through the API Gateway.
     * @param exchange Represents the current server HTTP request and response.
     * @param chain Provides a way to delegate to the next filter in the chain.
     *
     * @return A {@link Mono <Void>} signaling when request processing is complete.
     */
    @Override
    public Mono<Void> filter(ServerWebExchange exchange, GatewayFilterChain chain)
    {
        // Extract the requested URI path.
        String path = exchange.getRequest()
                .getURI()
                .getPath();
        // Bypass authentication for public authentication routes (e.g., login, register).
        if (path.startsWith("/api/auth/"))
        {
            return chain.filter(exchange);
        }
        // Retrieve the Authorization header from the incoming request.
        String header = exchange.getRequest()
                .getHeaders()
                .getFirst(HttpHeaders.AUTHORIZATION);
        // Reject the request with 401 Unauthorized if the header is missing or lacks the "Bearer " prefix.
        if (header == null || !header.startsWith("Bearer "))
        {
            exchange.getResponse()
                    .setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse()
                    .setComplete();
        }
        // Strip the "Bearer " prefix (first 7 characters) to isolate the raw JWT string.
        String token = header.substring(7);
        // Validate the token's signature and expiration; reject with 401 if invalid.
        if (!jwtUtil.validateToken(token))
        {
            exchange.getResponse()
                    .setStatusCode(HttpStatus.UNAUTHORIZED);
            return exchange.getResponse()
                    .setComplete();
        }
        // Token is valid; forward the request to the next filter or target microservice.
        return chain.filter(exchange);
    }
}

