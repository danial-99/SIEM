package com.companyguard.service;

import com.companyguard.domain.AppUser;
import com.companyguard.domain.Role;
import com.companyguard.repo.AppUserRepository;
import org.springframework.data.domain.Sort;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.util.List;

@Service
public class UserService {
    private final AppUserRepository users;
    private final PasswordEncoder encoder;
    private final AuditService audit;

    public UserService(AppUserRepository users, PasswordEncoder encoder, AuditService audit) {
        this.users = users;
        this.encoder = encoder;
        this.audit = audit;
    }

    public List<AppUser> list() {
        return users.findAll(Sort.by("username"));
    }

    @Transactional
    public AppUser create(String actor, String username, String displayName, String password, Role role) {
        String u = username == null ? "" : username.trim().toLowerCase();
        if (!u.matches("[a-z0-9._-]{3,64}")) throw ApiException.bad("Username 3-64 characters: a-z, 0-9, . _ -");
        if (users.findByUsernameIgnoreCase(u).isPresent()) throw ApiException.conflict("This username already exists");
        AuthService.validatePassword(password);
        AppUser user = users.save(new AppUser(u, displayName == null || displayName.isBlank() ? u : displayName.trim(),
                encoder.encode(password), role));
        audit.record(actor, "USER_CREATED", u + " as " + role, true);
        return user;
    }

    @Transactional
    public AppUser update(String actor, Long id, Role role, Boolean active) {
        AppUser user = users.findById(id).orElseThrow(() -> ApiException.notFound("User"));
        boolean self = user.getUsername().equalsIgnoreCase(actor);
        boolean losesAdmin = user.getRole() == Role.ADMIN && user.isActive()
                && ((role != null && role != Role.ADMIN) || Boolean.FALSE.equals(active));
        if (self && losesAdmin) throw ApiException.bad("You cannot remove your own admin role");
        if (losesAdmin && users.countByRoleAndActiveTrue(Role.ADMIN) <= 1) {
            throw ApiException.bad("At least one active admin is required");
        }
        StringBuilder change = new StringBuilder(user.getUsername());
        if (role != null && role != user.getRole()) {
            change.append(" role ").append(user.getRole()).append("->").append(role);
            user.setRole(role);
        }
        if (active != null && active != user.isActive()) {
            change.append(active ? " activated" : " deactivated");
            user.setActive(active);
        }
        audit.record(actor, "USER_UPDATED", change.toString(), true);
        return users.save(user);
    }

    @Transactional
    public void resetPassword(String actor, Long id, String password) {
        AppUser user = users.findById(id).orElseThrow(() -> ApiException.notFound("User"));
        AuthService.validatePassword(password);
        user.setPasswordHash(encoder.encode(password));
        user.setFailedAttempts(0);
        user.setLockedUntil(null);
        users.save(user);
        audit.record(actor, "PASSWORD_RESET", user.getUsername(), true);
    }

    @Transactional
    public void resetMfa(String actor, Long id) {
        AppUser user = users.findById(id).orElseThrow(() -> ApiException.notFound("User"));
        user.setMfaEnabled(false);
        user.setMfaSecret(null);
        users.save(user);
        audit.record(actor, "MFA_RESET", user.getUsername(), true);
    }
}
