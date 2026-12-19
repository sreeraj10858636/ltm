package com.chitfund.auth.service;

import com.chitfund.auth.entity.Role;
import com.chitfund.auth.entity.User;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;

import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class JwtServiceTest {

    @Mock
    private JwtEncoder jwtEncoder;

    private JwtService jwtService;

    private User user;

    @BeforeEach
    void setUp() {

        jwtService = new JwtService(
                jwtEncoder,
                "chitfund-auth",
                "chitfund-services",
                900
        );

        Role role = new Role();
        role.setName("CUSTOMER");

        user = new User();
        user.setId(1L);
        user.setRoles(Set.of(role));
    }

    @Test
    void generateAccessToken_ShouldReturnEncodedToken() {

        Jwt jwt = new Jwt(
                "signed-jwt-token",
                Instant.now(),
                Instant.now().plusSeconds(900),
                java.util.Map.of("alg", "RS256"),
                java.util.Map.of("sub", "1")
        );

        when(jwtEncoder.encode(any(JwtEncoderParameters.class)))
                .thenReturn(jwt);

        String token = jwtService.generateAccessToken(user);

        assertEquals("signed-jwt-token", token);

        verify(jwtEncoder).encode(
                any(JwtEncoderParameters.class)
        );
    }

    @Test
    void generateAccessToken_ShouldContainRequiredClaims() {

        Jwt jwt = new Jwt(
                "signed-jwt-token",
                Instant.now(),
                Instant.now().plusSeconds(900),
                java.util.Map.of("alg", "RS256"),
                java.util.Map.of("sub", "1")
        );

        when(jwtEncoder.encode(any(JwtEncoderParameters.class)))
                .thenReturn(jwt);

        jwtService.generateAccessToken(user);

        var captor = org.mockito.ArgumentCaptor.forClass(
                JwtEncoderParameters.class
        );

        verify(jwtEncoder).encode(captor.capture());

        var claims = captor.getValue().getClaims();

        assertEquals("1", claims.getSubject());
        assertEquals("chitfund-auth", claims.getIssuer().toString());

        assertEquals(
                List.of("chitfund-services"),
                claims.getAudience()
        );

        assertEquals(
                List.of("CUSTOMER"),
                claims.getClaim("roles")
        );

        assertNotNull(claims.getIssuedAt());
        assertNotNull(claims.getExpiresAt());

        assertEquals(
                900,
                claims.getExpiresAt().getEpochSecond()
                        - claims.getIssuedAt().getEpochSecond()
        );
    }

    @Test
    void getAccessTokenExpiration_ShouldReturnConfiguredValue() {

        assertEquals(
                900,
                jwtService.getAccessTokenExpiration()
        );
    }
}