package com.companyguard.search;

import com.companyguard.config.CgProperties;
import com.companyguard.config.TlsSupport;
import com.companyguard.search.Spl.*;
import com.companyguard.service.ApiException;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import tools.jackson.databind.ObjectMapper;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.time.OffsetDateTime;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Reads events from the Wazuh indexer (OpenSearch) with a read-only user. The SPL base search is turned into
 * an OpenSearch query only where the translation can never drop a matching event; the engine then checks
 * every event against the full expression, so results follow SPL rules either way.
 */
@Component
public class IndexerEventSource implements EventSource {
    private static final Logger log = LoggerFactory.getLogger(IndexerEventSource.class);
    /** Fields the portal derives itself, so they cannot be sent to OpenSearch as-is. */
    private static final Set<String> DERIVED = Set.of("index", "source", "sourcetype", "wazuh_index", SplEngine.RAW, SplEngine.TIME);
    /**
     * Splunk-style short names (as in the CIM) for Wazuh 5's ECS fields, so the same search works on demo
     * and real data: user=, src_ip=, action=failure, EventCode=4625 ... The first field present wins.
     */
    static final Map<String, List<String>> ALIASES = new LinkedHashMap<>();
    static {
        ALIASES.put("host", List.of("wazuh.agent.name", "agent.name", "host.name", "observer.hostname"));
        ALIASES.put("user", List.of("user.name"));
        ALIASES.put("src_ip", List.of("source.ip"));
        ALIASES.put("src_port", List.of("source.port"));
        ALIASES.put("dest_ip", List.of("destination.ip"));
        ALIASES.put("dest_port", List.of("destination.port"));
        ALIASES.put("action", List.of("event.outcome"));
        ALIASES.put("EventCode", List.of("event.code"));
        ALIASES.put("signature", List.of("wazuh.rule.title"));
        ALIASES.put("severity", List.of("wazuh.rule.level"));
        ALIASES.put("rule_id", List.of("wazuh.rule.id"));
        ALIASES.put("mitre_tactic", List.of("wazuh.rule.mitre.tactic.name"));
        ALIASES.put("mitre_technique", List.of("wazuh.rule.mitre.technique.id"));
        ALIASES.put("process", List.of("process.executable"));
        ALIASES.put("process_name", List.of("process.name"));
        ALIASES.put("command", List.of("process.command_line"));
        ALIASES.put("agent_id", List.of("wazuh.agent.id"));
        ALIASES.put("os", List.of("wazuh.agent.host.os.name"));
    }
    /** Short index names, like Splunk's: what users type in index=... and the data streams behind them. */
    static final Map<String, String> INDEX_PATTERNS = new LinkedHashMap<>();
    static {
        INDEX_PATTERNS.put("wazuh", "wazuh-events-*");
        INDEX_PATTERNS.put("network", "wazuh-events-v5-network-*");
        INDEX_PATTERNS.put("findings", "wazuh-findings-*");
        INDEX_PATTERNS.put("_internal", "wazuh-metrics-*");
    }
    private static final DateTimeFormatter WAZUH_TS = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSSZ");

    private final CgProperties.Indexer cfg;
    private final ObjectMapper json = new ObjectMapper();
    private final HttpClient http;

    public IndexerEventSource(CgProperties props) {
        this.cfg = props.getIndexer();
        HttpClient c = null;
        if (cfg.isEnabled()) {
            if (cfg.getPassword() == null || cfg.getPassword().isBlank()) {
                log.warn("cg.indexer.enabled=true but CG_INDEXER_PASSWORD is empty");
            } else {
                try {
                    c = TlsSupport.clientTrusting(cfg.getCaCert());
                } catch (Exception e) {
                    log.error("Cannot set up indexer TLS with CA {}: {}", cfg.getCaCert(), e.getMessage());
                }
            }
        }
        this.http = c;
    }

    @Override public String name() { return "Wazuh indexer"; }
    @Override public Set<String> indexes() { return INDEX_PATTERNS.keySet(); }

    /** Data streams to read. Like Splunk, _internal (Wazuh's own metrics) is only searched when asked for. */
    static String patternFor(Expr filter) {
        Set<String> wanted = SearchService.requiredIndexes(filter);
        if (wanted == null) return "wazuh-events-*,wazuh-findings-*";
        LinkedHashSet<String> p = new LinkedHashSet<>();
        for (String w : wanted) {
            for (var en : INDEX_PATTERNS.entrySet()) {
                if (SplEngine.glob(w, false).matcher(en.getKey()).matches()) p.add(en.getValue());
            }
        }
        if (p.contains("wazuh-events-*")) p.remove("wazuh-events-v5-network-*");
        return p.isEmpty() ? null : String.join(",", p);
    }

    static String shortIndex(String real) {
        String r = real.replaceFirst("^\\.ds-", "").replaceFirst("-\\d{6}$", "");
        if (r.startsWith("wazuh-findings")) return "findings";
        if (r.startsWith("wazuh-events-v5-network")) return "network";
        if (r.startsWith("wazuh-events")) return "wazuh";
        if (r.startsWith("wazuh-metrics")) return "_internal";
        return r;
    }
    @Override public boolean enabled() { return cfg.isEnabled(); }

    @Override
    public Fetch fetch(Expr filter, Instant from, Instant to, int max) {
        if (http == null) throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "The Wazuh indexer is not configured. Check CG_INDEXER_PASSWORD and the CA certificate.");
        int size = Math.min(max, cfg.getMaxEvents());
        List<Object> must = new ArrayList<>();
        must.add(Map.of("range", Map.of("@timestamp", Map.of("gte", from.toString(), "lte", to.toString()))));
        Object q = filter == null ? null : translate(filter);
        if (q != null) must.add(q);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("size", size);
        body.put("track_total_hits", true);
        body.put("sort", List.of(Map.of("@timestamp", Map.of("order", "desc", "unmapped_type", "date"))));
        body.put("query", Map.of("bool", Map.of("filter", must)));
        String pattern = patternFor(filter);
        if (pattern == null) return new Fetch(List.of(), false);
        return parse(post(pattern, body), size);
    }

    /** Findings (Wazuh rule matches) at or after since, oldest first: what the alert importer reads. */
    public List<Map<String, Object>> findingsSince(Instant since, int size) {
        if (http == null) return List.of();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("size", size);
        body.put("sort", List.of(Map.of("@timestamp", Map.of("order", "asc", "unmapped_type", "date"))));
        body.put("query", Map.of("range", Map.of("@timestamp", Map.of("gte", since.toString()))));
        return parse(post("wazuh-findings-*", body), size).events();
    }

    private String post(String pattern, Map<String, Object> body) {
        String path = "/" + URLEncoder.encode(pattern, StandardCharsets.UTF_8).replace("%2C", ",").replace("%2A", "*")
                + "/_search?ignore_unavailable=true&allow_no_indices=true";
        try {
            HttpRequest req = HttpRequest.newBuilder(URI.create(cfg.getUrl() + path))
                    .timeout(Duration.ofSeconds(30))
                    .header("Authorization", "Basic " + Base64.getEncoder().encodeToString(
                            (cfg.getUser() + ":" + cfg.getPassword()).getBytes(StandardCharsets.UTF_8)))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(json.writeValueAsString(body)))
                    .build();
            HttpResponse<String> res = http.send(req, HttpResponse.BodyHandlers.ofString());
            if (res.statusCode() == 401 || res.statusCode() == 403) {
                throw new ApiException(HttpStatus.BAD_GATEWAY, "The Wazuh indexer refused the portal's read-only user (HTTP " + res.statusCode() + ")");
            }
            if (res.statusCode() != 200) {
                log.warn("Indexer search failed: HTTP {} {}", res.statusCode(), res.body().length() > 500 ? res.body().substring(0, 500) : res.body());
                throw new ApiException(HttpStatus.BAD_GATEWAY, "The Wazuh indexer returned HTTP " + res.statusCode());
            }
            return res.body();
        } catch (ApiException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "Search interrupted");
        } catch (Exception e) {
            log.warn("Indexer not reachable: {}", e.getMessage());
            throw new ApiException(HttpStatus.SERVICE_UNAVAILABLE, "The Wazuh indexer is not reachable");
        }
    }

    @SuppressWarnings("unchecked")
    Fetch parse(String body, int size) {
        Map<String, Object> root = json.readValue(body, Map.class);
        Map<String, Object> hits = (Map<String, Object>) root.getOrDefault("hits", Map.of());
        List<Map<String, Object>> list = (List<Map<String, Object>>) hits.getOrDefault("hits", List.of());
        long total = list.size();
        if (hits.get("total") instanceof Map<?, ?> t && t.get("value") instanceof Number n) total = n.longValue();
        List<Map<String, Object>> out = new ArrayList<>(list.size());
        for (Map<String, Object> h : list) {
            Map<String, Object> src = (Map<String, Object>) h.getOrDefault("_source", Map.of());
            out.add(toEvent(String.valueOf(h.get("_index")), src));
        }
        return new Fetch(out, total > size);
    }

    Map<String, Object> toEvent(String index, Map<String, Object> src) {
        Map<String, Object> flat = new LinkedHashMap<>();
        flatten("", src, flat);
        Map<String, Object> e = new LinkedHashMap<>();
        e.put(SplEngine.TIME, parseTime(flat.get("@timestamp") != null ? flat.get("@timestamp") : flat.get("timestamp")));
        Object raw = first(flat, "event.original", "full_log", "message");
        if (raw == null) {
            String j = json.writeValueAsString(src);
            raw = j.length() > 4000 ? j.substring(0, 4000) + "…" : j;
        }
        e.put(SplEngine.RAW, raw.toString());
        e.put("index", shortIndex(index));
        e.put("wazuh_index", index.replaceFirst("^\\.ds-", "").replaceFirst("-\\d{6}$", ""));
        // sourcetype like "windows:security": the Wazuh integration plus the log it came from.
        Object integration = first(flat, "wazuh.integration.name");
        Object dataset = first(flat, "event.dataset", "data_stream.dataset", "event.module");
        String st = integration != null && dataset != null && !integration.equals(dataset) ? integration + ":" + dataset
                : integration != null ? integration.toString() : dataset != null ? dataset.toString() : "wazuh";
        e.put("sourcetype", st.toLowerCase(Locale.ROOT));
        Object source = first(flat, "log.file.path", "wazuh.protocol.location", "event.provider");
        if (source != null) e.put("source", source);
        for (var a : ALIASES.entrySet()) {
            Object v = first(flat, a.getValue().toArray(String[]::new));
            if (v != null) e.put(a.getKey(), v);
        }
        flat.forEach(e::putIfAbsent);
        return e;
    }

    private static Object first(Map<String, Object> m, String... keys) {
        for (String k : keys) {
            Object v = m.get(k);
            if (v != null && !(v instanceof String s && s.isBlank())) return v;
        }
        return null;
    }

    @SuppressWarnings("unchecked")
    void flatten(String prefix, Map<String, Object> m, Map<String, Object> out) {
        for (var en : m.entrySet()) {
            String k = prefix.isEmpty() ? en.getKey() : prefix + "." + en.getKey();
            Object v = en.getValue();
            if (v instanceof Map<?, ?> sub) flatten(k, (Map<String, Object>) sub, out);
            else if (v instanceof List<?> l) {
                if (l.stream().allMatch(x -> !(x instanceof Map) && !(x instanceof List))) out.put(k, new ArrayList<>(l));
                else out.put(k, json.writeValueAsString(l));
            } else if (v != null) out.put(k, v);
        }
    }

    static Instant parseTime(Object v) {
        if (v instanceof Number n) return Instant.ofEpochMilli(n.longValue());
        if (v == null) return Instant.EPOCH;
        String s = v.toString();
        try { return Instant.parse(s); } catch (Exception ignored) { }
        try { return OffsetDateTime.parse(s).toInstant(); } catch (Exception ignored) { }
        try { return OffsetDateTime.parse(s, WAZUH_TS).toInstant(); } catch (Exception ignored) { }
        return Instant.EPOCH;
    }

    // ------------------------------------------------------------------ SPL -> OpenSearch pre-filter

    /** Returns a query that matches at least every event the expression matches, or null when none is safe. */
    public static Object translate(Expr e) {
        if (e instanceof And a) {
            List<Object> parts = a.parts().stream().map(IndexerEventSource::translate).filter(Objects::nonNull).toList();
            return parts.isEmpty() ? null : Map.of("bool", Map.of("filter", parts));
        }
        if (e instanceof Or o) {
            List<Object> parts = new ArrayList<>();
            for (Expr p : o.parts()) {
                Object t = translate(p);
                if (t == null) return null; // one branch unknown -> the whole OR could match anything
                parts.add(t);
            }
            return Map.of("bool", Map.of("should", parts, "minimum_should_match", 1));
        }
        if (e instanceof Term t) {
            if (t.text().equals("*")) return null;
            boolean phrase = t.text().chars().anyMatch(Character::isWhitespace);
            if (phrase && t.text().contains("*")) return null; // wildcards inside a phrase cannot be sent safely
            String q = phrase ? "\"" + t.text().replace("\\", "\\\\").replace("\"", "\\\"") + "\"" : escape(t.text());
            return Map.of("query_string", Map.of("query", q, "default_field", "*", "lenient", true));
        }
        if (e instanceof Cmp c) {
            if (DERIVED.contains(c.field()) || c.value().equals("*")) return null;
            // On analysed text fields a multi-word value would be compared per word and could miss events.
            if (c.value().chars().anyMatch(Character::isWhitespace)) return null;
            List<String> fields = ALIASES.getOrDefault(c.field(), List.of(c.field()));
            Object q;
            switch (c.op()) {
                case "=" -> {
                    List<Object> any = new ArrayList<>();
                    for (String f : fields) {
                        if (SplEngine.num(c.value()) != null) {
                            any.add(Map.of("query_string", Map.of("query", escapeField(f) + ":" + escape(c.value()), "lenient", true)));
                        } else {
                            any.add(Map.of("wildcard", Map.of(f, Map.of("value", c.value(), "case_insensitive", true))));
                        }
                    }
                    q = any.size() == 1 ? any.get(0) : Map.of("bool", Map.of("should", any, "minimum_should_match", 1));
                }
                case "<", "<=", ">", ">=" -> {
                    if (SplEngine.num(c.value()) == null || fields.size() > 1) return null;
                    String op = switch (c.op()) { case "<" -> "lt"; case "<=" -> "lte"; case ">" -> "gt"; default -> "gte"; };
                    q = Map.of("range", Map.of(fields.get(0), Map.of(op, c.value())));
                }
                default -> { return null; } // != and NOT are checked by the engine only
            }
            return q;
        }
        return null; // NOT
    }

    /** Escapes query_string syntax but keeps * as a wildcard. */
    static String escape(String s) {
        StringBuilder b = new StringBuilder();
        for (char ch : s.toCharArray()) {
            if ("+-=&|><!(){}[]^\"~?:\\/".indexOf(ch) >= 0) b.append('\\');
            b.append(ch);
        }
        return b.toString();
    }

    private static String escapeField(String f) {
        return f.replace("\\", "\\\\").replace(":", "\\:").replace(" ", "\\ ");
    }
}
