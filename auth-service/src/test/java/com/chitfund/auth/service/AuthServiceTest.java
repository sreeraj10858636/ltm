package com.chitfund.auth.service;

import com.chitfund.auth.dto.LoginRequest;
import com.chitfund.auth.dto.LoginResponse;
import com.chitfund.auth.entity.Role;
import com.chitfund.auth.entity.User;
import com.chitfund.auth.repository.RoleRepository;
import com.chitfund.auth.repository.UserRepository;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceTest {

    @Mock
    private UserRepository userRepository;

    @Mock
    private RoleRepository roleRepository;

    @Mock
    private PasswordEncoder passwordEncoder;

    @Mock
    private JwtService jwtService;

    @Mock
    private RefreshTokenService refreshTokenService;

    @Mock
    private SecurityEventService securityEventService;

    @InjectMocks
    private AuthService authService;

    private User user;
    private LoginRequest loginRequest;

    @BeforeEach
    void setUp() {

        Role role = new Role();
        role.setId(1L);
        role.setName("CUSTOMER");

        user = new User();
        user.setId(1L);
        user.setEmail("member.demo@example.test");
        user.setPasswordHash("hashedPassword");
        user.setStatus("ACTIVE");
        user.setRoles(Set.of(role));

        loginRequest = new LoginRequest(
                "member.demo@example.test",
                "TrainingOnly-ChangeMe123!"
        );
    }

    @Test
    void login_WithValidCredentials_ShouldReturnTokens() {

        when(userRepository.findByEmail(
                "member.demo@example.test"
        )).thenReturn(Optional.of(user));

        when(passwordEncoder.matches(
                "TrainingOnly-ChangeMe123!",
                "hashedPassword"
        )).thenReturn(true);

        when(jwtService.generateAccessToken(user))
                .thenReturn("sample-access-token");

        when(refreshTokenService.createRefreshToken(user))
                .thenReturn("sample-refresh-token");

        when(jwtService.getAccessTokenExpiration())
                .thenReturn(900L);

        LoginResponse response = authService.login(loginRequest);

        assertNotNull(response);
        assertEquals("sample-access-token", response.accessToken());
        assertEquals("sample-refresh-token", response.refreshToken());
        assertEquals("Bearer", response.tokenType());
        assertEquals(900L, response.expiresIn());

        verify(securityEventService).recordEvent(
                "1",
                "LOGIN",
                "SUCCESS",
                "AUTHENTICATED"
        );
    }

    @Test
    void login_WithIncorrectPassword_ShouldThrowException() {

        when(userRepository.findByEmail(
                "member.demo@example.test"
        )).thenReturn(Optional.of(user));

        when(passwordEncoder.matches(
                "TrainingOnly-ChangeMe123!",
                "hashedPassword"
        )).thenReturn(false);

        assertThrows(
                BadCredentialsException.class,
                () -> authService.login(loginRequest)
        );

        verify(jwtService, never())
                .generateAccessToken(any());

        verify(refreshTokenService, never())
                .createRefreshToken(any(User.class));

        verify(securityEventService).recordEvent(
                "ANONYMOUS",
                "LOGIN",
                "FAILURE",
                "INVALID_CREDENTIALS"
        );
    }

    @Test
    void login_WithUnknownEmail_ShouldThrowException() {

        when(userRepository.findByEmail(
                "member.demo@example.test"
        )).thenReturn(Optional.empty());

        assertThrows(
                BadCredentialsException.class,
                () -> authService.login(loginRequest)
        );

        verify(passwordEncoder, never())
                .matches(anyString(), anyString());

        verify(jwtService, never())
                .generateAccessToken(any());

        verify(securityEventService).recordEvent(
                "ANONYMOUS",
                "LOGIN",
                "FAILURE",
                "INVALID_CREDENTIALS"
        );
    }
}