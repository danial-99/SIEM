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
    private final Indexer indexer = new Indexer();
    private final GeoIp geoip = new GeoIp();

    public GeoIp getGeoip() { return geoip; }

    public Wazuh getWazuh() { return wazuh; }
    public Indexer getIndexer() { return indexer; }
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
        /** Lowest Wazuh 5 rule level that becomes a portal alert: informational, low, medium, high, critical. */
        private String minAlertLevel = "low";
        /** Addresses agents may connect to (each must be in the manager's listener certificate). First = default. */
        private java.util.List<String> agentAddresses = new java.util.ArrayList<>();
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
        /** The addresses only (what goes into a token). Entries may be written "ip=label". */
        public java.util.List<String> getAgentAddresses() {
            return agentAddresses.stream().map(String::trim).filter(s -> !s.isEmpty()).map(s -> s.split("=", 2)[0].trim()).toList();
        }
        /** address -> label shown in the Add device form (the address itself when no label is given). */
        public java.util.Map<String, String> getAgentAddressLabels() {
            java.util.Map<String, String> m = new java.util.LinkedHashMap<>();
            for (String s : agentAddresses) {
                if (s.isBlank()) continue;
                String[] p = s.trim().split("=", 2);
                m.put(p[0].trim(), p.length > 1 && !p[1].isBlank() ? p[1].trim() : p[0].trim());
            }
            return m;
        }
        public void setAgentAddresses(java.util.List<String> agentAddresses) { this.agentAddresses = new java.util.ArrayList<>(agentAddresses); }
        public String getMinAlertLevel() { return minAlertLevel; }
        public void setMinAlertLevel(String minAlertLevel) { this.minAlertLevel = minAlertLevel.toLowerCase(java.util.Locale.ROOT); }
    }

    /** Wazuh indexer (OpenSearch) for the Search page, with a read-only user. */
    public static class Indexer {
        private boolean enabled = false;
        private String url = "https://wazuh.indexer:9200";
        private String user = "companyguard_reader";
        private String password = "";
        private String caCert = "/run/secrets/wazuh-root-ca.pem";
        /** OpenSearch returns at most 10,000 hits per request by default. */
        private int maxEvents = 10_000;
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
        public int getMaxEvents() { return maxEvents; }
        public void setMaxEvents(int maxEvents) { this.maxEvents = Math.max(100, Math.min(10_000, maxEvents)); }
    }

    /** DB-IP Lite (free, CC BY 4.0): where public IPs are. Downloaded monthly, looked up offline. */
    public static class GeoIp {
        private boolean enabled = false;
        private String dir = "/data/geoip";
        public boolean isEnabled() { return enabled; }
        public void setEnabled(boolean enabled) { this.enabled = enabled; }
        public String getDir() { return dir; }
        public void setDir(String dir) { this.dir = dir; }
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
