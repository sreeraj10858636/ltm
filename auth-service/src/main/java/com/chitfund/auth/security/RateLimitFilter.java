package com.chitfund.auth.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

@Component
public class RateLimitFilter extends OncePerRequestFilter {

    private static final int MAX_REQUESTS = 5;
    private static final long WINDOW_SECONDS = 60;

    private final Map<String, RequestCounter> counters =
            new ConcurrentHashMap<>();

    @Override
    protected void doFilterInternal(
            HttpServletRequest request,
            HttpServletResponse response,
            FilterChain filterChain
    ) throws ServletException, IOException {

        String path = request.getServletPath();

        if (!"POST".equalsIgnoreCase(request.getMethod())
                || (!path.equals("/api/auth/login")
                && !path.equals("/api/auth/register"))) {

            filterChain.doFilter(request, response);
            return;
        }

        String clientIp = request.getRemoteAddr();
        String key = clientIp + ":" + path;

        long now = Instant.now().getEpochSecond();

        RequestCounter counter = counters.compute(
                key,
                (k, existing) -> {

                    if (existing == null
                            || now - existing.windowStart
                            >= WINDOW_SECONDS) {

                        return new RequestCounter(now, 1);
                    }

                    return new RequestCounter(
                            existing.windowStart,
                            existing.count + 1
                    );
                }
        );

        if (counter.count > MAX_REQUESTS) {

            response.setStatus(429);
            response.setContentType("application/json");
            response.setHeader("Retry-After", "60");

            response.getWriter().write(
                    "{\"message\":\"Too many requests. Please try again later.\"}"
            );

            return;
        }

        filterChain.doFilter(request, response);
    }

    private record RequestCounter(
            long windowStart,
            int count
    ) {
    }
}
