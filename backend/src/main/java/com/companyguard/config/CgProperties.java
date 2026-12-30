package com.companyguard.config;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/** All portal settings live under the "cg." prefix (see application.yml). */
@ConfigurationProperties(prefix = "cg")
public class CgProperties {

    private final Jwt jwt = new Jwt();
    private final Lockout lockout = new Lockout();
    private final Demo demo = new Demo();
    private final Response response = new Response();
    private final Wazuh wazuh = new Wazuh();

    public Wazuh getWazuh() { return wazuh; }
    public Jwt getJwt() { return jwt; }
    public Lockout getLockout() { return lockout; }
    public Demo getDemo() { return demo; }
    public Response getResponse() { return response; }

    public static class Jwt {
        /** HMAC secret, at least 32 characters. Empty = random per start (dev only). */
        private String secret = "";
        private int accessTokenMinutes = 60;
        private int mfaTokenMinutes = 5;
        private String issuer = "companyguard";
        public String getSecret() { return secret; }
        public void setSecret(String secret) { this.secret = secret; }
        public int getAccessTokenMinutes() { return accessTokenMinutes; }
        public void setAccessTokenMinutes(int v) { this.accessTokenMinutes = v; }
        public int getMfaTokenMinutes() { return mfaTokenMinutes; }
        public void setMfaTokenMinutes(int v) { this.mfaTokenMinutes = v; }
        public String getIssuer() { return issuer; }
        public void setIssuer(String issuer) { this.issuer = issuer; }
    }

    public static class Lockout {
        private int maxAttempts = 5;
        private int minutes = 15;
        public int getMaxAttempts() { return maxAttempts; }
        public void setMaxAttempts(int v) { this.maxAttempts = v; }
        public int getMinutes() { return minutes; }
        public void setMinutes(int v) { this.minutes = v; }
    }

    public static class Demo {
        /** Seed demo devices, alerts and users on an empty database. */
        private boolean enabled = true;
        /** Keep generating a new demo alert every few seconds so dashboards move. */
        private boolean liveAlerts = true;
        private int liveAlertIntervalSeconds = 20;
        /** Password for the seeded admin/analyst/viewer users. Empty = random, printed in the log. */
        private String userPassword = "";
        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public boolean isLiveAlerts() { return liveAlerts; }
        public void setLiveAlerts(boolean liveAlerts) { this.liveAlerts = liveAlerts; }
        public int getLiveAlertIntervalSeconds() { return liveAlertIntervalSeconds; }
        public void setLiveAlertIntervalSeconds(int v) { this.liveAlertIntervalSeconds = v; }
        public String getUserPassword() { return userPassword; }
        public void setUserPassword(String userPassword) { this.userPassword = userPassword; }
    }

    /** Wazuh manager API (read-only in Phase 2). */
    public static class Wazuh {
        private boolean enabled = false;
        private String url = "https://wazuh.manager:55000";
        private String user = "wazuh";
        private String password = "";
        /** PEM file of the deployment's root CA, used to verify the API certificate. */
        private String caCert = "/run/secrets/wazuh-root-ca.pem";
        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getUrl() { return url; }
        public void setUrl(String url) { this.url = url.endsWith("/") ? url.substring(0, url.length() - 1) : url; }
        public String getUser() { return user; }
        public void setUser(String user) { this.user = user; }
        public String getPassword() { return password; }
        public void setPassword(String password) { this.password = password; }
        public String getCaCert() { return caCert; }
        public void setCaCert(String caCert) { this.caCert = caCert; }
    }

    public static class Response {
        /** DEMO = simulate isolate/block/scan. LIVE = call Wazuh / firewall (Phase 6). */
        private String mode = "DEMO";
        /** IPs or CIDRs that may never be blocked from the portal (SIEM, gateways, DNS, hypervisors). */
        private List<String> protectedIps = new ArrayList<>();
        /** Where IP blocks are enforced. */
        private String blockEnforcedOn = "pfSense";
        public String getMode() { return mode; }
        public void setMode(String mode) { this.mode = mode; }
        public List<String> getProtectedIps() { return protectedIps; }
        public void setProtectedIps(List<String> protectedIps) { this.protectedIps = protectedIps; }
        public String getBlockEnforcedOn() { return blockEnforcedOn; }
        public void setBlockEnforcedOn(String v) { this.blockEnforcedOn = v; }
    }
}
