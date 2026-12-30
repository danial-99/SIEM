package com.companyguard.security;

import com.companyguard.service.DataMode;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.web.filter.OncePerRequestFilter;

import java.io.IOException;

/**
 * Privacy policy: "Every account must turn on multi-factor authentication before it is given access to live data."
 * Once the portal is LIVE, a signed-in user without MFA can only reach their own account endpoints
 * (to set MFA up) and the system banner. Everything else answers 403 with code MFA_REQUIRED.
 */
public class MfaRequiredFilter extends OncePerRequestFilter {
    public static final String MFA_ON = "MFA_ON";
    private final DataMode mode;

    public MfaRequiredFilter(DataMode mode) {
        this.mode = mode;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest req, HttpServletResponse res, FilterChain chain)
            throws ServletException, IOException {
        Authentication auth = SecurityContextHolder.getContext().getAuthentication();
        if (auth != null && auth.isAuthenticated() && mode.isLive() && !allowed(req)
                && auth.getAuthorities().stream().noneMatch(a -> MFA_ON.equals(a.getAuthority()))) {
            res.setStatus(HttpServletResponse.SC_FORBIDDEN);
            res.setContentType("application/json");
            res.getWriter().write("{\"error\":\"Turn on MFA in Settings before using the portal with live data.\",\"code\":\"MFA_REQUIRED\"}");
            return;
        }
        chain.doFilter(req, res);
    }

    private static boolean allowed(HttpServletRequest req) {
        String p = req.getRequestURI();
        return p.startsWith("/api/auth/") || p.equals("/api/system") || p.startsWith("/actuator/");
    }
}
