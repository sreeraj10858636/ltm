package com.chitfund.auth.service;

import com.chitfund.auth.dto.RegisterRequest;
import com.chitfund.auth.dto.RegisterResponse;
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

import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class AuthServiceRegistrationTest {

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

    private RegisterRequest request;

    @BeforeEach
    void setUp() {

        request = new RegisterRequest(
                "Sample Member",
                "MEMBER@EXAMPLE.COM",
                "+910000000001",
                "TrainingOnly-ChangeMe123!"
        );
    }

    @Test
    void register_WithValidDetails_ShouldCreateUser() {

        Role role = new Role();
        role.setId(1L);
        role.setName("CUSTOMER");

        when(roleRepository.findByName("CUSTOMER"))
                .thenReturn(Optional.of(role));

        when(passwordEncoder.encode(anyString()))
                .thenReturn("hashedPassword");

        when(userRepository.save(any(User.class)))
                .thenAnswer(invocation -> {
                    User user = invocation.getArgument(0);
                    user.setId(1L);
                    return user;
                });

        RegisterResponse response = authService.register(request);

        assertNotNull(response);
        assertEquals("1", response.userId());
        assertEquals("Registration successful", response.message());
        assertEquals("COMPLETE_PROFILE_AND_KYC", response.nextStep());

        verify(userRepository).existsByEmail(
                "member@example.com"
        );

        verify(passwordEncoder).encode(
                "TrainingOnly-ChangeMe123!"
        );

        verify(userRepository).save(argThat(user ->
                user.getEmail().equals("member@example.com")
                        && user.getPasswordHash().equals("hashedPassword")
                        && user.getRoles().contains(role)
        ));

        verify(securityEventService).recordEvent(
                "1",
                "REGISTER",
                "SUCCESS",
                "ACCOUNT_CREATED"
        );
    }

    @Test
    void register_WithDuplicateEmail_ShouldThrowException() {

        when(userRepository.existsByEmail(
                "member@example.com"
        )).thenReturn(true);

        IllegalArgumentException exception = assertThrows(
                IllegalArgumentException.class,
                () -> authService.register(request)
        );

        assertEquals(
                "Email already registered",
