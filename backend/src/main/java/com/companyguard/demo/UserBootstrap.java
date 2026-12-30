package com.companyguard.demo;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.AppUser;
import com.companyguard.domain.Role;
import com.companyguard.repo.AppUserRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.security.SecureRandom;

/**
 * On an empty database, creates the first users. Without CG_DEMO_PASSWORD a random password
 * is generated and printed once in the console.
 */
@Component
@Order(1)
public class UserBootstrap implements ApplicationRunner {
    private static final Logger log = LoggerFactory.getLogger(UserBootstrap.class);
    private final AppUserRepository users;
    private final PasswordEncoder encoder;
    private final CgProperties props;

    public UserBootstrap(AppUserRepository users, PasswordEncoder encoder, CgProperties props) {
        this.users = users;
        this.encoder = encoder;
        this.props = props;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (users.count() > 0) return;
        String configured = props.getDemo().getUserPassword();
        String pw = configured == null || configured.isBlank() ? randomPassword() : configured;
        String hash = encoder.encode(pw);
        users.save(new AppUser("admin", "SOC Admin", hash, Role.ADMIN));
        if (props.getDemo().isEnabled()) {
            users.save(new AppUser("analyst", "SOC Analyst", hash, Role.ANALYST));
            users.save(new AppUser("viewer", "Management Viewer", hash, Role.VIEWER));
        }
        String who = props.getDemo().isEnabled() ? "admin / analyst / viewer" : "admin";
        log.warn("""

                ================================================================
                  CompanyGuard: first users created ({})
                  Password: {}
                  {}
                ================================================================""",
                who, configured == null || configured.isBlank() ? pw : "(value of CG_DEMO_PASSWORD)",
                "After logging in, change the password and turn on MFA in Settings.");
    }

    private static String randomPassword() {
        String chars = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
        SecureRandom r = new SecureRandom();
        StringBuilder sb = new StringBuilder("Cg-");
        for (int i = 0; i < 14; i++) sb.append(chars.charAt(r.nextInt(chars.length())));
        return sb.append("-7").toString();
    }
}
