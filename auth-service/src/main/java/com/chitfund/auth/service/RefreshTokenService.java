package com.chitfund.auth.service;

import com.chitfund.auth.entity.RefreshToken;
import com.chitfund.auth.entity.User;
import com.chitfund.auth.repository.RefreshTokenRepository;
import com.chitfund.auth.repository.UserRepository;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.Base64;
import java.util.HexFormat;
import java.util.List;
import java.util.UUID;
import org.springframework.security.authentication.BadCredentialsException;
import java.time.ZoneOffset;

@Service
public class RefreshTokenService {
    private final RefreshTokenRepository refreshTokenRepository;
    private final long refreshTokenExpiration;
    private final SecureRandom secureRandom = new SecureRandom();
    private final UserRepository userRepository;

    public RefreshTokenService(
            RefreshTokenRepository refreshTokenRepository,
            UserRepository userRepository,
            @Value("${app.jwt.refresh-token-expiration}")
            long refreshTokenExpiration
    ) {
        this.refreshTokenRepository = refreshTokenRepository;
        this.userRepository = userRepository;
        this.refreshTokenExpiration = refreshTokenExpiration;
    }

    @Transactional
    public String createRefreshToken(User user)
    {
        return createRefreshToken(user, UUID.randomUUID()
                                            .toString());
    }

    public String createRefreshToken(User user, String familyId)
    {
        byte[] randomBytes = new byte[32];
        secureRandom.nextBytes(randomBytes);
        String rawToken = Base64.getUrlEncoder()
                                .withoutPadding()
                                .encodeToString(randomBytes);
        RefreshToken refreshToken = new RefreshToken();
        refreshToken.setUser(user);
        refreshToken.setTokenHash(hashToken(rawToken));
        refreshToken.setExpiresAt(LocalDateTime.now(ZoneOffset.UTC)
                                               .plusSeconds(refreshTokenExpiration));
        refreshToken.setFamilyId(familyId);
        refreshTokenRepository.save(refreshToken);
        return rawToken;
    }

    public String hashToken(String token)
    {
        try
        {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(token.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of()
                            .formatHex(hash);
        }
        catch (Exception ex)
        {
            throw new IllegalStateException("Unable to hash refresh token", ex);
        }
    }

    @Transactional
    public RotationResult rotateRefreshToken(String rawToken) {

        String tokenHash = hashToken(rawToken);

        RefreshToken token = refreshTokenRepository
                .findByTokenHash(tokenHash)
                .orElse(null);

        if (token == null) {
            return new RotationResult(null, null, false);
        }

        Long userId = token.getUser().getId();

        userRepository.findByIdForUpdate(userId)
                      .orElseThrow(() ->
                              new IllegalStateException(
                                      "Token user not found"
                              )
                      );

        RefreshToken existingToken = refreshTokenRepository
                .findByTokenHashForUpdate(tokenHash)
                .orElse(null);

        if (existingToken == null) {
            return new RotationResult(null, null, false);
        }

        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);

        if (existingToken.getRevokedAt() != null) {

            revokeTokenFamily(existingToken.getFamilyId());

            return new RotationResult(null, null, false);
        }

        if (!existingToken.getExpiresAt().isAfter(now)) {
            return new RotationResult(null, null, false);
        }

        User user = existingToken.getUser();

        if (!"ACTIVE".equals(user.getStatus())) {
            return new RotationResult(null, null, false);
        }

        existingToken.setRevokedAt(now);

        refreshTokenRepository.save(existingToken);

        String newRefreshToken = createRefreshToken(
                user,
                existingToken.getFamilyId()
        );

        user.getRoles().size();

        return new RotationResult(
                user,
                newRefreshToken,
                true
        );
    }

    private void revokeTokenFamily(String familyId) {

        List<RefreshToken> tokens =
                refreshTokenRepository.findByFamilyId(familyId);

        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC);

        for (RefreshToken token : tokens) {

            if (token.getRevokedAt() == null) {
                token.setRevokedAt(now);
            }
        }

        refreshTokenRepository.saveAll(tokens);
    }

    @Transactional
    public void revokeRefreshToken(String rawToken, Long userId) {

        String tokenHash = hashToken(rawToken);

        userRepository.findByIdForUpdate(userId)
                      .orElseThrow(() ->
                              new BadCredentialsException(
                                      "Invalid refresh token"
                              )
                      );

        RefreshToken refreshToken = refreshTokenRepository
                .findByTokenHashForUpdate(tokenHash)
                .orElseThrow(() ->
                        new BadCredentialsException(
                                "Invalid refresh token"
                        )
                );

        if (!refreshToken.getUser().getId().equals(userId)) {
            throw new BadCredentialsException(
                    "Invalid refresh token"
            );
        }

        if (refreshToken.getRevokedAt() == null) {

            refreshToken.setRevokedAt(
                    LocalDateTime.now(ZoneOffset.UTC)
            );

            refreshTokenRepository.save(refreshToken);
        }
    }

    public record RotationResult(User user, String refreshToken, boolean successful) {
    }
}