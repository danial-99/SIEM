package com.companyguard.service;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.AppUser;
import com.companyguard.repo.AppUserRepository;
import com.companyguard.security.TokenService;
import com.companyguard.security.TotpService;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;

@Service
public class AuthService {
    public static final int MIN_PASSWORD_LENGTH = 12;
    private static final String GENERIC_LOGIN_ERROR = "Invalid username or password";

    private final AppUserRepository users;
    private final PasswordEncoder encoder;
    private final TokenService tokens;
    private final TotpService totp;
    private final AuditService audit;
    private final CgProperties props;
    /** Hash compared against when the user does not exist, so timing does not reveal valid usernames. */
    private final String dummyHash;

    public AuthService(AppUserRepository users, PasswordEncoder encoder, TokenService tokens,
                       TotpService totp, AuditService audit, CgProperties props) {
        this.users = users;
        this.encoder = encoder;
        this.tokens = tokens;
        this.totp = totp;
        this.audit = audit;
        this.props = props;
        this.dummyHash = encoder.encode("dummy-password-for-timing");
    }

    public record LoginResult(boolean mfaRequired, String mfaToken, String accessToken, long expiresIn, AppUser user) {}

    @Transactional(noRollbackFor = ApiException.class)
    public LoginResult login(String username, String password) {
        AppUser user = users.findByUsernameIgnoreCase(username == null ? "" : username.trim()).orElse(null);
        if (user == null) {
            encoder.matches(password, dummyHash);
            audit.record(username, "LOGIN_FAILED", "Unknown user", false);
            throw new ApiException(HttpStatus.UNAUTHORIZED, GENERIC_LOGIN_ERROR);
        }
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(Instant.now())) {
            audit.record(user.getUsername(), "LOGIN_BLOCKED", "Account locked", false);
            throw new ApiException(HttpStatus.LOCKED,
                    "Too many failed attempts. The account is locked for " + props.getLockout().getMinutes() + " minutes.");
        }
        if (!encoder.matches(password, user.getPasswordHash()) || !user.isActive()) {
            registerFailure(user, "Wrong password or inactive user");
            throw new ApiException(HttpStatus.UNAUTHORIZED, GENERIC_LOGIN_ERROR);
        }
        if (user.isMfaEnabled()) {
            audit.record(user.getUsername(), "LOGIN_PASSWORD_OK", "Waiting for MFA code", true);
            return new LoginResult(true, tokens.issueMfaToken(user), null, 0, user);
        }
        return completeLogin(user, "Password only (MFA not enabled)");
    }

    @Transactional(noRollbackFor = ApiException.class)
    public LoginResult verifyMfa(String mfaToken, String code) {
        String username;
        try {
            username = tokens.usernameFromMfaToken(mfaToken);
        } catch (JwtException e) {
            throw new ApiException(HttpStatus.UNAUTHORIZED, "MFA session expired, please log in again");
        }
        AppUser user = users.findByUsernameIgnoreCase(username)
                .filter(AppUser::isActive)
                .orElseThrow(() -> new ApiException(HttpStatus.UNAUTHORIZED, GENERIC_LOGIN_ERROR));
        if (user.getLockedUntil() != null && user.getLockedUntil().isAfter(Instant.now())) {
            throw new ApiException(HttpStatus.LOCKED, "Account is locked, try again later");
        }
        if (!user.isMfaEnabled() || !totp.verify(user.getMfaSecret(), code)) {
            registerFailure(user, "Wrong MFA code");
            throw new ApiException(HttpStatus.UNAUTHORIZED, "Invalid MFA code");
        }
        return completeLogin(user, "Password + MFA");
    }

    private LoginResult completeLogin(AppUser user, String how) {
        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        user.setLastLoginAt(Instant.now());
        users.save(user);
        audit.record(user.getUsername(), "LOGIN", how, true);
        return new LoginResult(false, null, tokens.issueAccessToken(user), tokens.accessTokenSeconds(), user);
    }

    private void registerFailure(AppUser user, String reason) {
        int attempts = user.getFailedAttempts() + 1;
        user.setFailedAttempts(attempts);
        if (attempts >= props.getLockout().getMaxAttempts()) {
            user.setLockedUntil(Instant.now().plus(Duration.ofMinutes(props.getLockout().getMinutes())));
            user.setFailedAttempts(0);
            audit.record(user.getUsername(), "ACCOUNT_LOCKED", reason + " (" + attempts + " attempts)", false);
        } else {
            audit.record(user.getUsername(), "LOGIN_FAILED", reason, false);
        }
        users.save(user);
    }

    public record MfaSetup(String secret, String otpauthUri) {}

    @Transactional
    public MfaSetup startMfaSetup(String username) {
        AppUser user = require(username);
        if (user.isMfaEnabled()) throw ApiException.conflict("MFA is already enabled");
        String secret = totp.newSecret();
        user.setMfaSecret(secret);
        users.save(user);
        return new MfaSetup(secret, totp.otpauthUri("CompanyGuard", user.getUsername(), secret));
    }

    @Transactional
    public void enableMfa(String username, String code) {
        AppUser user = require(username);
        if (user.getMfaSecret() == null) throw ApiException.bad("Start MFA setup first");
        if (!totp.verify(user.getMfaSecret(), code)) throw ApiException.bad("Invalid code. Check that your phone's clock is correct.");
        user.setMfaEnabled(true);
        users.save(user);
        audit.record(username, "MFA_ENABLED", null, true);
    }

    @Transactional
    public void disableMfa(String username, String password, String code) {
        AppUser user = require(username);
        if (!user.isMfaEnabled()) throw ApiException.bad("MFA is not enabled");
        if (!encoder.matches(password, user.getPasswordHash()) || !totp.verify(user.getMfaSecret(), code)) {
            audit.record(username, "MFA_DISABLE_FAILED", null, false);
            throw ApiException.bad("Invalid password or MFA code");
        }
        user.setMfaEnabled(false);
        user.setMfaSecret(null);
        users.save(user);
        audit.record(username, "MFA_DISABLED", null, true);
    }

    @Transactional
    public void changePassword(String username, String current, String next) {
        AppUser user = require(username);
        if (!encoder.matches(current, user.getPasswordHash())) {
            audit.record(username, "PASSWORD_CHANGE_FAILED", "Wrong current password", false);
            throw ApiException.bad("Current password is incorrect");
        }
        validatePassword(next);
        user.setPasswordHash(encoder.encode(next));
        users.save(user);
        audit.record(username, "PASSWORD_CHANGED", null, true);
    }

    public static void validatePassword(String pw) {
        if (pw == null || pw.length() < MIN_PASSWORD_LENGTH) {
            throw ApiException.bad("Password must be at least " + MIN_PASSWORD_LENGTH + " characters");
        }
        if (pw.chars().noneMatch(Character::isDigit) || pw.chars().noneMatch(Character::isLetter)) {
            throw ApiException.bad("Password must contain both letters and numbers");
        }
    }

    private AppUser require(String username) {
        return users.findByUsernameIgnoreCase(username).orElseThrow(() -> ApiException.notFound("User"));
    }
}
