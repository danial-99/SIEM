package com.companyguard.wazuh;

import com.companyguard.config.CgProperties;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;

/**
 * Read-only client for the Wazuh manager API (Phase 2).
 * TLS is verified against the deployment's own root CA; there is no "trust all" option.
 */
@Component
public class WazuhClient {
    private static final Logger log = LoggerFactory.getLogger(WazuhClient.class);
    /** Wazuh tokens live 900 s by default; renew well before that. */
    private static final Duration TOKEN_TTL = Duration.ofMinutes(10);

    private final CgProperties.Wazuh cfg;
    private final ObjectMapper json = new ObjectMapper();
    private final HttpClient http;
    private String token;
    private Instant tokenExpires = Instant.EPOCH;

    public WazuhClient(CgProperties props) {
        this.cfg = props.getWazuh();
        this.http = cfg.isEnabled() ? buildClient() : null;
    }

    public boolean isEnabled() {
        return cfg.isEnabled() && http != null;
    }

    public record Status(boolean enabled, boolean connected, String version, Integer agentsTotal,
                         Integer agentsActive, Integer agentsDisconnected, String error) {}

    public Status status() {
        if (!cfg.isEnabled()) return new Status(false, false, null, null, null, null, null);
        if (http == null) return new Status(true, false, null, null, null, null, "Wazuh client not configured (check CA certificate path)");
        try {
            JsonNode info = get("/").path("data");
            JsonNode summary = get("/agents/summary/status").path("data").path("connection");
            return new Status(true, true, info.path("api_version").asString(null),
                    summary.path("total").asInt(), summary.path("active").asInt(),
                    summary.path("disconnected").asInt(), null);
        } catch (Exception e) {
            log.warn("Wazuh API not reachable: {}", e.getMessage());
            return new Status(true, false, null, null, null, null, e.getMessage());
        }
    }

    private synchronized String token() throws Exception {
        if (token != null && Instant.now().isBefore(tokenExpires)) return token;
        String basic = Base64.getEncoder().encodeToString(
                (cfg.getUser() + ":" + cfg.getPassword()).getBytes(StandardCharsets.UTF_8));
        HttpRequest req = HttpRequest.newBuilder(URI.create(cfg.getUrl() + "/security/user/authenticate?raw=true"))
                .timeout(Duration.ofSeconds(10))
                .header("Authorization", "Basic " + basic)
                .POST(HttpRequest.BodyPublishers.noBody())
                .build();
        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (res.statusCode() != 200) throw new IllegalStateException("Wazuh login failed (HTTP " + res.statusCode() + ")");
        token = res.body().trim();
        tokenExpires = Instant.now().plus(TOKEN_TTL);
        return token;
    }

    private JsonNode get(String path) throws Exception {
        HttpRequest req = HttpRequest.newBuilder(URI.create(cfg.getUrl() + path))
                .timeout(Duration.ofSeconds(10))
                .header("Authorization", "Bearer " + token())
                .GET().build();
        HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
        if (res.statusCode() == 401) {
            synchronized (this) { token = null; }
            throw new IllegalStateException("Wazuh API rejected the token (HTTP 401)");
        }
        if (res.statusCode() != 200) throw new IllegalStateException("Wazuh API " + path + " returned HTTP " + res.statusCode());
        return json.readTree(res.body());
    }

    private HttpClient buildClient() {
        try {
            if (cfg.getPassword() == null || cfg.getPassword().isBlank()) {
                log.warn("cg.wazuh.enabled=true but CG_WAZUH_PASSWORD is empty");
                return null;
            }
            KeyStore trust = KeyStore.getInstance(KeyStore.getDefaultType());
            trust.load(null, null);
            try (InputStream in = Files.newInputStream(Path.of(cfg.getCaCert()))) {
                X509Certificate ca = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
                trust.setCertificateEntry("wazuh-root-ca", ca);
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(trust);
            SSLContext ssl = SSLContext.getInstance("TLS");
            ssl.init(null, tmf.getTrustManagers(), null);
            return HttpClient.newBuilder().sslContext(ssl).connectTimeout(Duration.ofSeconds(5)).build();
        } catch (Exception e) {
            log.error("Cannot set up Wazuh TLS with CA {}: {}", cfg.getCaCert(), e.getMessage());
            return null;
        }
    }
}
