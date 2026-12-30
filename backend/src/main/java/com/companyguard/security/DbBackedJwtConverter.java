package com.companyguard.security;

import com.companyguard.domain.AppUser;
import com.companyguard.repo.AppUserRepository;
import org.springframework.core.convert.converter.Converter;
import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.authentication.DisabledException;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Turns a valid access token into an authentication using the user's CURRENT role from the database,
 * so a role change or deactivation takes effect immediately instead of when the token expires.
 */
@Component
public class DbBackedJwtConverter implements Converter<Jwt, AbstractAuthenticationToken> {
    private final AppUserRepository users;

    public DbBackedJwtConverter(AppUserRepository users) {
        this.users = users;
    }

    @Override
    public AbstractAuthenticationToken convert(Jwt jwt) {
        AppUser user = users.findByUsernameIgnoreCase(jwt.getSubject())
                .filter(AppUser::isActive)
                .orElseThrow(() -> new DisabledException("User disabled or removed"));
        var authorities = user.isMfaEnabled()
                ? List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name()), new SimpleGrantedAuthority(MfaRequiredFilter.MFA_ON))
                : List.of(new SimpleGrantedAuthority("ROLE_" + user.getRole().name()));
        return new JwtAuthenticationToken(jwt, authorities, user.getUsername());
    }
}
