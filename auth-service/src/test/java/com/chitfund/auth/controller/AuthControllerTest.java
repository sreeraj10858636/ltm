package com.chitfund.auth.controller;

import com.chitfund.auth.dto.*;
import com.chitfund.auth.service.AuthService;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.http.ResponseEntity;
import org.springframework.security.oauth2.jwt.Jwt;

import java.time.Instant;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthControllerTest {

    @Mock
    private AuthService authService;

    @InjectMocks
    private AuthController authController;

    @Test
    void register_ShouldReturnCreated() {

        RegisterRequest request = new RegisterRequest(
                "Sample Member",
                "member@example.com",
                "+910000000001",
                "Password123"
        );

        RegisterResponse expected = new RegisterResponse(
                "1",
                "Registration successful",
                "COMPLETE_PROFILE_AND_KYC"
        );

        when(authService.register(request))
                .thenReturn(expected);

        ResponseEntity<RegisterResponse> response =
                authController.register(request);

        assertEquals(201, response.getStatusCode().value());
        assertEquals(expected, response.getBody());
    }

    @Test
    void login_ShouldReturnTokens() {

        LoginRequest request = new LoginRequest(
                "member@example.com",
                "Password123"
        );

        LoginResponse expected = new LoginResponse(
                "access-token",
                "refresh-token",
                "Bearer",
                900
        );

        when(authService.login(request))
                .thenReturn(expected);

        ResponseEntity<LoginResponse> response =
                authController.login(request);

        assertEquals(200, response.getStatusCode().value());
        assertEquals(expected, response.getBody());
    }

    @Test
    void refresh_ShouldReturnNewTokens() {

        RefreshRequest request =
                new RefreshRequest("old-refresh-token");

        LoginResponse expected = new LoginResponse(
                "new-access-token",
                "new-refresh-token",
                "Bearer",
                900
        );

        when(authService.refresh(request))
                .thenReturn(expected);

        ResponseEntity<LoginResponse> response =
                authController.refresh(request);

        assertEquals(200, response.getStatusCode().value());
        assertEquals(expected, response.getBody());
    }

    @Test
    void logout_ShouldReturnNoContent() {

        LogoutRequest request =
                new LogoutRequest("refresh-token");

        Jwt jwt = new Jwt(
                "access-token",
                Instant.now(),
                Instant.now().plusSeconds(900),
                Map.of("alg", "RS256"),
                Map.of("sub", "1")
        );

        ResponseEntity<Void> response =
                authController.logout(request, jwt);

        assertEquals(204, response.getStatusCode().value());

        verify(authService).logout(request, 1L);
    }
}