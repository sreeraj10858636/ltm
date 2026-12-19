package com.chitfund.auth.service;

import com.chitfund.auth.dto.LoginRequest;
import com.chitfund.auth.dto.LoginResponse;
import com.chitfund.auth.dto.LogoutRequest;
import com.chitfund.auth.dto.RefreshRequest;
import com.chitfund.auth.dto.RegisterRequest;
import com.chitfund.auth.dto.RegisterResponse;

import com.chitfund.auth.entity.Role;
import com.chitfund.auth.entity.User;

import com.chitfund.auth.repository.RoleRepository;
import com.chitfund.auth.repository.UserRepository;

import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.crypto.password.PasswordEncoder;

import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.Locale;
import java.util.Set;

@Service
public class AuthService {

    private final UserRepository userRepository;
    private final RoleRepository roleRepository;
    private final PasswordEncoder passwordEncoder;
    private final JwtService jwtService;
    private final RefreshTokenService refreshTokenService;
    private final SecurityEventService securityEventService;

    public AuthService(
            UserRepository userRepository,
            RoleRepository roleRepository,
            PasswordEncoder passwordEncoder,
            JwtService jwtService,
            RefreshTokenService refreshTokenService,
            SecurityEventService securityEventService
    ) {
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
        this.passwordEncoder = passwordEncoder;
        this.jwtService = jwtService;
        this.refreshTokenService = refreshTokenService;
        this.securityEventService = securityEventService;
    }

    // USER REGISTRATION

    @Transactional
    public RegisterResponse register(RegisterRequest request) {

        String email = request.email()
                              .trim()
                              .toLowerCase(Locale.ROOT);

        String phone = request.phone()
                              .trim()
                              .replaceAll("[\\s()-]", "");

        if (userRepository.existsByEmail(email)) {
            throw new IllegalArgumentException(
                    "Email already registered"
            );
        }

        if (userRepository.existsByPhone(phone)) {
            throw new IllegalArgumentException(
                    "Phone number already registered"
            );
        }

        Role customerRole = roleRepository
                .findByName("CUSTOMER")
                .orElseThrow(() ->
                        new IllegalStateException(
                                "CUSTOMER role not configured"
                        )
                );

        User user = new User();

        user.setEmail(email);
        user.setPhone(phone);
        user.setPasswordHash(
                passwordEncoder.encode(request.password())
        );
        user.setStatus("ACTIVE");
        user.setRoles(Set.of(customerRole));

        User savedUser = userRepository.save(user);

        securityEventService.recordEvent(
                String.valueOf(savedUser.getId()),
                "REGISTER",
                "SUCCESS",
                "ACCOUNT_CREATED"
        );

        return new RegisterResponse(
                String.valueOf(savedUser.getId()),
                "Registration successful",
                "COMPLETE_PROFILE_AND_KYC"
        );
    }

    // USER LOGIN

    @Transactional
    public LoginResponse login(LoginRequest request) {

        String email = request.email()
                              .trim()
                              .toLowerCase(Locale.ROOT);

        User user = userRepository.findByEmail(email)
                                  .orElseThrow(this::loginFailed);

        if (!passwordEncoder.matches(
                request.password(),
                user.getPasswordHash()
        )) {
            throw loginFailed();
        }

        if (!"ACTIVE".equals(user.getStatus())) {
            throw loginFailed();
        }

        String accessToken =
                jwtService.generateAccessToken(user);

        String refreshToken =
                refreshTokenService.createRefreshToken(user);

        securityEventService.recordEvent(
                String.valueOf(user.getId()),
                "LOGIN",
                "SUCCESS",
                "AUTHENTICATED"
        );

        return new LoginResponse(
                accessToken,
                refreshToken,
                "Bearer",
                jwtService.getAccessTokenExpiration()
        );
    }

    // REFRESH TOKEN ROTATION

    public LoginResponse refresh(RefreshRequest request) {

        RefreshTokenService.RotationResult result =
                refreshTokenService.rotateRefreshToken(
                        request.refreshToken()
                );

        if (!result.successful()) {
            throw new BadCredentialsException(
                    "Invalid or expired refresh token"
            );
        }

        String accessToken =
                jwtService.generateAccessToken(result.user());

        securityEventService.recordEvent(
                String.valueOf(result.user().getId()),
                "TOKEN_REFRESH",
                "SUCCESS",
                "TOKEN_ROTATED"
        );

        return new LoginResponse(
                accessToken,
                result.refreshToken(),
                "Bearer",
                jwtService.getAccessTokenExpiration()
        );
    }

    // USER LOGOUT

    public void logout(LogoutRequest request, Long userId) {

        refreshTokenService.revokeRefreshToken(
                request.refreshToken(),
                userId
        );

        securityEventService.recordEvent(
                String.valueOf(userId),
                "LOGOUT",
                "SUCCESS",
                "SESSION_REVOKED"
        );
    }

    private BadCredentialsException loginFailed() {

        securityEventService.recordEvent(
                "ANONYMOUS",
                "LOGIN",
                "FAILURE",
                "INVALID_CREDENTIALS"
        );

        return new BadCredentialsException(
                "Invalid email or password"
        );
    }
}