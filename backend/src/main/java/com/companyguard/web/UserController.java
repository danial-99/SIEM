package com.companyguard.web;

import com.companyguard.service.UserService;
import com.companyguard.web.Dtos.*;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/users")
@PreAuthorize("hasRole('ADMIN')")
public class UserController {
    private final UserService users;

    public UserController(UserService users) {
        this.users = users;
    }

    @GetMapping
    public List<UserDto> list() {
        return users.list().stream().map(UserDto::of).toList();
    }

    @PostMapping
    public UserDto create(Authentication a, @Valid @RequestBody CreateUserRequest req) {
        return UserDto.of(users.create(a.getName(), req.username(), req.displayName(), req.password(), req.role()));
    }

    @PatchMapping("/{id}")
    public UserDto update(Authentication a, @PathVariable Long id, @RequestBody UpdateUserRequest req) {
        return UserDto.of(users.update(a.getName(), id, req.role(), req.active()));
    }

    @PostMapping("/{id}/password")
    public void resetPassword(Authentication a, @PathVariable Long id, @Valid @RequestBody ResetPasswordRequest req) {
        users.resetPassword(a.getName(), id, req.password());
    }

    @PostMapping("/{id}/mfa/reset")
    public void resetMfa(Authentication a, @PathVariable Long id) {
        users.resetMfa(a.getName(), id);
    }
}
