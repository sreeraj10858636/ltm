package com.chitfund.auth.service;

import com.chitfund.auth.entity.RefreshToken;
import com.chitfund.auth.entity.User;

import com.chitfund.auth.repository.RefreshTokenRepository;
import com.chitfund.auth.repository.UserRepository;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import org.springframework.security.authentication.BadCredentialsException;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.*;
import static org.mockito.Mockito.*;

@ExtendWith(MockitoExtension.class)
class RefreshTokenServiceTest {

    @Mock
    private RefreshTokenRepository refreshTokenRepository;

    @Mock
    private UserRepository userRepository;

    @InjectMocks
    private RefreshTokenService refreshTokenService;

    private User user;
    private RefreshToken token;

    @BeforeEach
    void setUp() {

        user = new User();
        user.setId(1L);
        user.setStatus("ACTIVE");
        user.setRoles(new HashSet<>());

        token = new RefreshToken();
        token.setId(1L);
        token.setUser(user);
        token.setTokenHash("stored-hash");
        token.setFamilyId("family-123");

        token.setExpiresAt(
                LocalDateTime.now(ZoneOffset.UTC).plusDays(1)
        );
    }

    @Test
    void rotate_WithValidToken_ShouldCreateReplacement() {

        String hash = refreshTokenService.hashToken("raw-token");

        when(refreshTokenRepository.findByTokenHash(hash))
                .thenReturn(Optional.of(token));

        when(userRepository.findByIdForUpdate(1L))
                .thenReturn(Optional.of(user));

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(token));

        RefreshTokenService.RotationResult result =
                refreshTokenService.rotateRefreshToken("raw-token");

        assertTrue(result.successful());
        assertEquals(user, result.user());
        assertNotNull(result.refreshToken());

        assertNotNull(token.getRevokedAt());

        verify(refreshTokenRepository, atLeastOnce())
                .save(any(RefreshToken.class));
    }

    @Test
    void rotate_WithUnknownToken_ShouldFail() {

        String hash = refreshTokenService.hashToken("unknown-token");

        when(refreshTokenRepository.findByTokenHash(hash))
                .thenReturn(Optional.empty());

        RefreshTokenService.RotationResult result =
                refreshTokenService.rotateRefreshToken("unknown-token");

        assertFalse(result.successful());

        verify(refreshTokenRepository, never())
                .save(any());
    }

    @Test
    void rotate_WithExpiredToken_ShouldFail() {

        token.setExpiresAt(
                LocalDateTime.now(ZoneOffset.UTC).minusMinutes(1)
        );

        String hash = refreshTokenService.hashToken("raw-token");

        when(refreshTokenRepository.findByTokenHash(hash))
                .thenReturn(Optional.of(token));

        when(userRepository.findByIdForUpdate(1L))
                .thenReturn(Optional.of(user));

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(token));

        RefreshTokenService.RotationResult result =
                refreshTokenService.rotateRefreshToken("raw-token");

        assertFalse(result.successful());

        verify(refreshTokenRepository, never())
                .save(any());
    }

    @Test
    void rotate_WithRevokedToken_ShouldRevokeFamily() {

        token.setRevokedAt(
                LocalDateTime.now(ZoneOffset.UTC).minusMinutes(5)
        );

        RefreshToken activeFamilyToken = new RefreshToken();
        activeFamilyToken.setId(2L);
        activeFamilyToken.setUser(user);
        activeFamilyToken.setFamilyId("family-123");

        String hash = refreshTokenService.hashToken("raw-token");

        when(refreshTokenRepository.findByTokenHash(hash))
                .thenReturn(Optional.of(token));

        when(userRepository.findByIdForUpdate(1L))
                .thenReturn(Optional.of(user));

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(token));

        when(refreshTokenRepository.findByFamilyId("family-123"))
                .thenReturn(List.of(token, activeFamilyToken));

        RefreshTokenService.RotationResult result =
                refreshTokenService.rotateRefreshToken("raw-token");

        assertFalse(result.successful());
        assertNotNull(activeFamilyToken.getRevokedAt());

        verify(refreshTokenRepository)
                .saveAll(anyList());
    }

    @Test
    void logout_WithValidToken_ShouldRevokeToken() {

        String hash = refreshTokenService.hashToken("raw-token");

        when(userRepository.findByIdForUpdate(1L))
                .thenReturn(Optional.of(user));

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(token));

        refreshTokenService.revokeRefreshToken(
                "raw-token",
                1L
        );

        assertNotNull(token.getRevokedAt());

        verify(refreshTokenRepository).save(token);
    }

    @Test
    void logout_WithAnotherUsersToken_ShouldFail() {

        String hash = refreshTokenService.hashToken("raw-token");

        when(userRepository.findByIdForUpdate(2L))
                .thenReturn(Optional.of(new User()));

        when(refreshTokenRepository.findByTokenHashForUpdate(hash))
                .thenReturn(Optional.of(token));

        assertThrows(
                BadCredentialsException.class,
                () -> refreshTokenService.revokeRefreshToken(
                        "raw-token",
                        2L
                )
        );

        assertNull(token.getRevokedAt());

        verify(refreshTokenRepository, never())
                .save(any());
    }
}