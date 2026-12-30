package com.companyguard.web;

import com.companyguard.repo.AppUserRepository;
import com.companyguard.service.ApiException;
import com.companyguard.service.AuthService;
import com.companyguard.web.Dtos.*;
import jakarta.validation.Valid;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

@RestController
@RequestMapping("/api/auth")
public class AuthController {
    private final AuthService auth;
    private final AppUserRepository users;

    public AuthController(AuthService auth, AppUserRepository users) {
        this.auth = auth;
        this.users = users;
    }

    @PostMapping("/login")
    public LoginResponse login(@Valid @RequestBody LoginRequest req) {
        return toResponse(auth.login(req.username(), req.password()));
    }

    @PostMapping("/mfa/verify")
    public LoginResponse verify(@Valid @RequestBody MfaVerifyRequest req) {
        return toResponse(auth.verifyMfa(req.mfaToken(), req.code()));
    }

    @GetMapping("/me")
    public UserDto me(Authentication a) {
        return UserDto.of(users.findByUsernameIgnoreCase(a.getName()).orElseThrow(() -> ApiException.notFound("User")));
    }

    @PostMapping("/mfa/setup")
    public AuthService.MfaSetup setup(Authentication a) {
        return auth.startMfaSetup(a.getName());
    }

    @PostMapping("/mfa/enable")
    public void enable(Authentication a, @Valid @RequestBody CodeRequest req) {
        auth.enableMfa(a.getName(), req.code());
    }

    @PostMapping("/mfa/disable")
    public void disable(Authentication a, @Valid @RequestBody MfaDisableRequest req) {
        auth.disableMfa(a.getName(), req.password(), req.code());
    }

    @PostMapping("/password")
    public void password(Authentication a, @Valid @RequestBody PasswordChangeRequest req) {
        auth.changePassword(a.getName(), req.currentPassword(), req.newPassword());
    }

    private static LoginResponse toResponse(AuthService.LoginResult r) {
        return new LoginResponse(r.mfaRequired(), r.mfaToken(), r.accessToken(), r.expiresIn(),
                r.mfaRequired() ? null : UserDto.of(r.user()));
    }
}
