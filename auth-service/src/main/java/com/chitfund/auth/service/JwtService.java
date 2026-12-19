package com.chitfund.auth.service;

import com.chitfund.auth.entity.Role;
import com.chitfund.auth.entity.User;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jose.jws.SignatureAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.util.List;

@Service
public class JwtService {

    private final JwtEncoder jwtEncoder;

    private final String issuer;
    private final String audience;
    private final long accessTokenExpiration;

    public JwtService(
            JwtEncoder jwtEncoder,
            @Value("${app.jwt.issuer}") String issuer,
            @Value("${app.jwt.audience}") String audience,
            @Value("${app.jwt.access-token-expiration}")
            long accessTokenExpiration
    ) {

        this.jwtEncoder = jwtEncoder;
        this.issuer = issuer;
        this.audience = audience;
        this.accessTokenExpiration = accessTokenExpiration;
    }

    public String generateAccessToken(User user) {

        Instant now = Instant.now();

        List<String> roles = user.getRoles()
                                 .stream()
                                 .map(Role::getName)
                                 .sorted()
                                 .toList();

        JwtClaimsSet claims = JwtClaimsSet.builder()
                                          .issuer(issuer)
                                          .subject(String.valueOf(user.getId()))
                                          .audience(List.of(audience))
                                          .issuedAt(now)
                                          .expiresAt(
                                                  now.plusSeconds(accessTokenExpiration)
                                          )
                                          .claim("roles", roles)
                                          .build();

        JwsHeader header = JwsHeader
                .with(SignatureAlgorithm.RS256)
                .build();

        return jwtEncoder.encode(
                JwtEncoderParameters.from(header, claims)
        ).getTokenValue();
    }

    public long getAccessTokenExpiration() {
        return accessTokenExpiration;
    }
}