package com.companyguard;

import com.companyguard.security.TotpService;
import com.companyguard.service.IpRules;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class TotpAndIpRulesTests {

    @Test
    void totpMatchesRfc6238Shape() {
        TotpService t = new TotpService();
        String secret = t.newSecret();
        assertThat(secret).matches("[A-Z2-7]{32}");
        assertThat(t.verify(secret, t.currentCode(secret))).isTrue();
        assertThat(t.verify(secret, "abcdef")).isFalse();
        assertThat(t.verify(secret, null)).isFalse();
        assertThat(t.otpauthUri("CompanyGuard", "admin", secret)).startsWith("otpauth://totp/CompanyGuard:admin?secret=");
    }

    @Test
    void cidrMatching() {
        List<String> rules = List.of("10.10.0.0/24", "10.10.20.0/28", "8.8.8.8");
        assertThat(IpRules.matchesAny("10.10.0.200", rules)).isTrue();
        assertThat(IpRules.matchesAny("10.10.20.15", rules)).isTrue();
        assertThat(IpRules.matchesAny("10.10.20.16", rules)).isFalse();
        assertThat(IpRules.matchesAny("8.8.8.8", rules)).isTrue();
        assertThat(IpRules.matchesAny("203.0.113.5", rules)).isFalse();
    }

    @Test
    void onlyLiteralIps() {
        assertThat(IpRules.isIpLiteral("203.0.113.5")).isTrue();
        assertThat(IpRules.isIpLiteral("2001:db8::1")).isTrue();
        assertThat(IpRules.isIpLiteral("256.1.1.1")).isFalse();
        assertThat(IpRules.isIpLiteral("example.com")).isFalse();
        assertThat(IpRules.isIpLiteral("")).isFalse();
    }
}
