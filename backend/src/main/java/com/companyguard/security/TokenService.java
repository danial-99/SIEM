package com.companyguard.security;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.AppUser;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.*;
import org.springframework.stereotype.Service;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.UUID;

/**
 * Issues two kinds of HS256 tokens:
 * "access" tokens for the API, and short-lived "mfa" tokens that only prove the password step passed.
 */
@Service
public class TokenService {
    private static final Logger log = LoggerFactory.getLogger(TokenService.class);
    public static final String TYP_ACCESS = "access";
    public static final String TYP_MFA = "mfa";

    private final CgProperties props;
    private final JwtEncoder encoder;
    private final JwtDecoder accessDecoder;
    private final JwtDecoder mfaDecoder;

    public TokenService(CgProperties props) {
        this.props = props;
        SecretKey key = new SecretKeySpec(resolveSecret(props.getJwt().getSecret()), "HmacSHA256");
        this.encoder = new NimbusJwtEncoder(new ImmutableSecret<>(key));
        this.accessDecoder = decoder(key, TYP_ACCESS);
        this.mfaDecoder = decoder(key, TYP_MFA);
    }

    public JwtDecoder accessDecoder() { return accessDecoder; }

    public String issueAccessToken(AppUser user) {
        return issue(user, TYP_ACCESS, Duration.ofMinutes(props.getJwt().getAccessTokenMinutes()));
    }

    public String issueMfaToken(AppUser user) {
        return issue(user, TYP_MFA, Duration.ofMinutes(props.getJwt().getMfaTokenMinutes()));
    }

    /** Returns the username inside a valid MFA token, or throws JwtException. */
    public String usernameFromMfaToken(String token) {
        return mfaDecoder.decode(token).getSubject();
    }

    public long accessTokenSeconds() {
        return props.getJwt().getAccessTokenMinutes() * 60L;
    }

    private String issue(AppUser user, String typ, Duration ttl) {
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(props.getJwt().getIssuer())
                .subject(user.getUsername())
                .id(UUID.randomUUID().toString())
                .issuedAt(now)
                .expiresAt(now.plus(ttl))
                .claim("typ", typ)
                .claim("role", user.getRole().name())
                .build();
        JwsHeader header = JwsHeader.with(MacAlgorithm.HS256).build();
        return encoder.encode(JwtEncoderParameters.from(header, claims)).getTokenValue();
    }

    private JwtDecoder decoder(SecretKey key, String expectedTyp) {
        NimbusJwtDecoder d = NimbusJwtDecoder.withSecretKey(key).macAlgorithm(MacAlgorithm.HS256).build();
        OAuth2TokenValidator<Jwt> typ = jwt -> expectedTyp.equals(jwt.getClaimAsString("typ"))
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(new OAuth2Error("invalid_token", "Wrong token type", null));
        d.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(props.getJwt().getIssuer()), typ));
        return d;
    }

    private static byte[] resolveSecret(String configured) {
        if (configured != null && !configured.isBlank()) {
            byte[] bytes = configured.getBytes(StandardCharsets.UTF_8);
            if (bytes.length < 32) {
                throw new IllegalStateException("cg.jwt.secret (CG_JWT_SECRET) must be at least 32 characters");
            }
            return bytes;
        }
        byte[] random = new byte[48];
        new SecureRandom().nextBytes(random);
        log.warn("CG_JWT_SECRET is not set: using a random secret. Logins will not survive a restart. "
                + "Set CG_JWT_SECRET for anything beyond local testing. (fingerprint {})",
                Base64.getEncoder().encodeToString(random).substring(0, 6));
        return random;
    }
}
