package com.chitfund.auth.security;

import jakarta.servlet.FilterChain;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.Mockito.*;

class RateLimitFilterTest {

    private RateLimitFilter rateLimitFilter;

    @BeforeEach
    void setUp() {
        rateLimitFilter = new RateLimitFilter();
    }

    @Test
    void login_AfterFiveRequests_ShouldReturn429() throws Exception {

        FilterChain chain = mock(FilterChain.class);

        for (int i = 0; i < 6; i++) {

            MockHttpServletRequest request =
                    new MockHttpServletRequest(
                            "POST",
                            "/api/auth/login"
                    );

            request.setRemoteAddr("192.0.2.1");

            MockHttpServletResponse response =
                    new MockHttpServletResponse();

            rateLimitFilter.doFilter(request, response, chain);

            if (i < 5) {
                assertEquals(200, response.getStatus());
            } else {
                assertEquals(429, response.getStatus());
                assertEquals(
                        "60",
                        response.getHeader("Retry-After")
                );
            }
        }

        verify(chain, times(5))
                .doFilter(any(), any());
    }

    @Test
    void register_AfterFiveRequests_ShouldReturn429() throws Exception {

        FilterChain chain = mock(FilterChain.class);

        for (int i = 0; i < 6; i++) {

            MockHttpServletRequest request =
                    new MockHttpServletRequest(
                            "POST",
                            "/api/auth/register"
                    );

            request.setRemoteAddr("192.0.2.2");

            MockHttpServletResponse response =
                    new MockHttpServletResponse();

            rateLimitFilter.doFilter(request, response, chain);

            if (i == 5) {
                assertEquals(429, response.getStatus());
            }
        }

        verify(chain, times(5))
                .doFilter(any(), any());
    }

    @Test
    void otherEndpoints_ShouldNotBeRateLimited() throws Exception {

        FilterChain chain = mock(FilterChain.class);

        for (int i = 0; i < 10; i++) {

            MockHttpServletRequest request =
                    new MockHttpServletRequest(
                            "GET",
                            "/actuator/health"
                    );

            MockHttpServletResponse response =
                    new MockHttpServletResponse();

            rateLimitFilter.doFilter(request, response, chain);

            assertEquals(200, response.getStatus());
        }

        verify(chain, times(10))
                .doFilter(any(), any());
    }
}