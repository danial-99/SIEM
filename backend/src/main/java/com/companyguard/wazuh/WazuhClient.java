package com.companyguard.wazuh;

import com.companyguard.config.CgProperties;
import com.companyguard.config.TlsSupport;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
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

    /** One enrolled agent, as the manager API reports it. Missing values are null. */
    public record Agent(String id, String name, String ip, String osName, String osVersion, String osPlatform,
                        String status, String version, String lastKeepAlive, java.util.List<String> groups) {}

    /** All agents except the manager itself (id 000). */
    public java.util.List<Agent> agents() throws Exception {
        if (!isEnabled()) return java.util.List.of();
        java.util.List<Agent> out = new java.util.ArrayList<>();
        int offset = 0;
        while (true) {
            JsonNode data = get("/agents?limit=500&offset=" + offset).path("data");
            JsonNode items = data.path("affected_items");
            for (JsonNode a : items) {
                String id = text(a, "id");
                if (id == null || id.equals("000")) continue;
                java.util.List<String> groups = new java.util.ArrayList<>();
                for (JsonNode g : a.path("group")) groups.add(g.asString(""));
                out.add(new Agent(id, text(a, "name"), text(a, "ip"), text(a.path("os"), "name"), text(a.path("os"), "version"),
                        text(a.path("os"), "platform"), text(a, "status"), text(a, "version"), text(a, "lastKeepAlive"), groups));
            }
            int total = data.path("total_affected_items").asInt(0);
            offset += 500;
            if (items.size() == 0 || offset >= total) break;
        }
        return out;
    }

    // ------------------------------------------------------------------ enrollment tokens and agent removal

    /** A token as the manager lists it. The token text itself is never listed. */
    public record Token(String id, String address, String created, String expires, long maxUses, long uses,
                        boolean revoked, String description) {}
    /** A freshly minted token: the text is only available here, once. */
    public record NewToken(String token, String id, String address, String expires) {}

    /** Thrown when the manager refuses a change; the message is safe to show to an admin. */
    public static class WazuhException extends RuntimeException {
        public WazuhException(String message) { super(message); }
    }

    public NewToken createToken(String address, String ttl, int maxUses, String description) {
        java.util.Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("address", address);
        body.put("ttl", ttl);
        body.put("max_uses", maxUses);
        body.put("description", description);
        JsonNode d = call("POST", "/agents/enrollment-tokens", body).path("data");
        return new NewToken(text(d, "token"), text(d, "id"), text(d, "address"), text(d, "expires"));
    }

    public java.util.List<Token> tokens() {
        java.util.List<Token> out = new java.util.ArrayList<>();
        JsonNode items = call("GET", "/agents/enrollment-tokens?limit=500", null).path("data").path("affected_items");
        for (JsonNode t : items) {
            out.add(new Token(text(t, "id"), text(t, "address"), text(t, "created"), text(t, "expires"),
                    t.path("max_uses").asLong(0), t.path("uses").asLong(0), t.path("revoked").asBoolean(false), text(t, "description")));
        }
        return out;
    }

    public void revokeToken(String id) {
        if (!id.matches("[A-Za-z0-9_-]{8,64}")) throw new WazuhException("Bad token id");
        call("DELETE", "/agents/enrollment-tokens/" + id, null);
    }

    /** Removes an agent and its key for good: the device can no longer send data or reconnect. */
    public void deleteAgent(String agentId) {
        if (!agentId.matches("\\d{3,6}") || agentId.equals("000")) throw new WazuhException("Bad agent id");
        JsonNode d = call("DELETE", "/agents?agents_list=" + agentId + "&status=all&older_than=0s&purge=true", null).path("data");
        if (d.path("total_affected_items").asInt(0) < 1) {
            String why = d.path("failed_items").path(0).path("error").path("message").asString("the manager did not remove it");
            throw new WazuhException("Agent " + agentId + " was not removed: " + why);
        }
    }

    /** Sends a request and turns Wazuh's error answers into a readable WazuhException. */
    private JsonNode call(String method, String path, Object body) {
        if (!isEnabled()) throw new WazuhException("The Wazuh connection is not configured");
        try {
            HttpRequest.Builder b = HttpRequest.newBuilder(URI.create(cfg.getUrl() + path))
                    .timeout(Duration.ofSeconds(20))
                    .header("Authorization", "Bearer " + token());
            if (body != null) {
                b.header("Content-Type", "application/json").method(method, HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)));
            } else {
                b.method(method, HttpRequest.BodyPublishers.noBody());
            }
            HttpResponse<String> res = http.send(b.build(), HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 401) synchronized (this) { token = null; }
            JsonNode root = res.body() == null || res.body().isBlank() ? json.readTree("{}") : json.readTree(res.body());
            if (res.statusCode() == 403) {
                throw new WazuhException("The portal's Wazuh API user is not allowed to do this (" + root.path("detail").asString("permission denied") + ")");
            }
            if (res.statusCode() >= 300) {
                String detail = root.path("detail").asString(root.path("title").asString("HTTP " + res.statusCode()));
                throw new WazuhException("Wazuh refused: " + detail);
            }
            return root;
        } catch (WazuhException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new WazuhException("Interrupted");
        } catch (Exception e) {
            log.warn("Wazuh API {} {} failed: {}", method, path.replaceAll("\\?.*", ""), e.getMessage());
            throw new WazuhException("The Wazuh manager is not reachable");
        }
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.path(field);
        return v.isMissingNode() || v.isNull() ? null : v.asString(null);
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
            return TlsSupport.clientTrusting(cfg.getCaCert());
        } catch (Exception e) {
            log.error("Cannot set up Wazuh TLS with CA {}: {}", cfg.getCaCert(), e.getMessage());
            return null;
        }
    }
}
