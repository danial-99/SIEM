package com.companyguard.search;

import com.companyguard.service.ApiException;
import com.companyguard.service.AuditService;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.ZoneId;
import java.util.*;

@Service
public class SearchService {
    /** Upper bound on events pulled into memory for one search. */
    static final int MAX_SCAN = 200_000;
    static final int MAX_ROWS = 10_000;
    static final int MAX_PAGE = 200;
    static final int SUMMARY_SAMPLE = 50_000;
    static final List<String> DEFAULT_FIELDS = List.of("host", "source", "sourcetype", "index");

    private final List<EventSource> sources;
    private final AuditService audit;
    private final com.companyguard.repo.DeviceRepository devices;
    private final com.companyguard.geo.GeoIpService geo;

    public SearchService(List<EventSource> sources, AuditService audit, com.companyguard.repo.DeviceRepository devices,
                         com.companyguard.geo.GeoIpService geo) {
        this.sources = sources;
        this.audit = audit;
        this.devices = devices;
        this.geo = geo;
    }

    public record Request(String query, String earliest, String latest, int offset, int limit) {}
    public record ValueCount(String value, long count) {}
    public record FieldSummary(String name, long count, int distinct, boolean distinctCapped, boolean numeric, List<ValueCount> top) {}
    public record Bucket(String time, long count) {}
    public record Response(String mode, List<String> sources, String earliest, String latest, long matched, boolean truncated,
                           List<String> warnings, long tookMs, long spanSeconds, List<Bucket> timeline, List<FieldSummary> fields,
                           long eventCount, int offset, List<Map<String, Object>> events,
                           List<String> columns, long rowCount, List<Map<String, Object>> rows) {}

    public Response search(String username, Request req) {
        long started = System.currentTimeMillis();
        requireQuery(req.query());
        Spl.Query q = Spl.parse(req.query());
        Instant now = Instant.now();
        TimeRange range = TimeRange.parse(q.earliest() != null ? q.earliest() : req.earliest(),
                q.latest() != null ? q.latest() : req.latest(), now, ZoneId.systemDefault());

        List<String> warnings = new ArrayList<>();
        Set<String> wanted = requiredIndexes(q.base());
        List<String> used = new ArrayList<>();
        List<Map<String, Object>> events = new ArrayList<>();
        boolean truncated = false;
        for (EventSource s : sources) {
            if (!s.enabled() || (wanted != null && !serves(s, wanted))) continue;
            used.add(s.name());
            int room = MAX_SCAN - events.size();
            if (room <= 0) { truncated = true; break; }
            EventSource.Fetch f = s.fetch(q.base(), range.from(), range.to(), room);
            for (Map<String, Object> e : f.events()) if (SplEngine.matches(q.base(), e)) events.add(e);
            if (f.truncated()) {
                truncated = true;
                warnings.add(s.name() + ": only the newest " + f.events().size() + " events were searched. Narrow the time range or the search.");
            }
        }
        enrichWithAssets(events);
        enrichWithGeo(events);
        if (used.isEmpty()) warnings.add("No data source has index " + String.join(", ", wanted) + ". Known indexes: alerts, wazuh, network.");
        events.sort((a, b) -> ((Instant) b.get(SplEngine.TIME)).compareTo((Instant) a.get(SplEngine.TIME)));

        long span = timelineSpan(range);
        List<Bucket> timeline = timeline(events, range, span);
        SplEngine.Result r = SplEngine.run(events, q.commands(), range.from(), range.to());

        int offset = Math.max(0, req.offset());
        int limit = Math.min(MAX_PAGE, req.limit() <= 0 ? 50 : req.limit());
        if (offset == 0) {
            audit.record(username, "SEARCH", req.query() + "  [" + range.from() + " .. " + range.to() + "]", true);
        }
        Response out;
        if (r.transformed()) {
            List<Map<String, Object>> rows = r.rows();
            if (rows.size() > MAX_ROWS) warnings.add("Showing the first " + MAX_ROWS + " of " + rows.size() + " rows.");
            List<String> cols = r.columns() != null ? r.columns() : columnsOf(rows);
            out = new Response("results", used, range.from().toString(), range.to().toString(), events.size(), truncated, warnings,
                    0, span, timeline, List.of(), r.rows().size(), 0, List.of(),
                    cols, rows.size(), rows.stream().limit(MAX_ROWS).map(SearchService::jsonSafe).toList());
        } else {
            List<Map<String, Object>> rows = r.rows();
            List<Map<String, Object>> page = offset >= rows.size() ? List.of()
                    : rows.subList(offset, Math.min(rows.size(), offset + limit)).stream().map(SearchService::jsonSafe).toList();
            out = new Response("events", used, range.from().toString(), range.to().toString(), events.size(), truncated, warnings,
                    0, span, timeline, offset == 0 ? summarize(rows) : List.of(), rows.size(), offset, page,
                    List.of(), 0, List.of());
        }
        long took = System.currentTimeMillis() - started;
        return new Response(out.mode(), out.sources(), out.earliest(), out.latest(), out.matched(), out.truncated(), out.warnings(),
                took, out.spanSeconds(), out.timeline(), out.fields(), out.eventCount(), out.offset(), out.events(),
                out.columns(), out.rowCount(), out.rows());
    }

    /**
     * Asset lookup, like Splunk's: adds owner and department from the Devices page to every event of that host,
     * so a search can say whose laptop it is (and "stats count by owner" works).
     */
    void enrichWithAssets(List<Map<String, Object>> events) {
        Map<String, com.companyguard.domain.Device> byHost = new HashMap<>();
        for (var d : devices.findAll()) byHost.put(d.getHostname().toLowerCase(Locale.ROOT), d);
        if (byHost.isEmpty()) return;
        for (Map<String, Object> e : events) {
            if (!(e.get("host") instanceof String h)) continue;
            var d = byHost.get(h.toLowerCase(Locale.ROOT));
            if (d == null) continue;
            if (d.getOwner() != null) e.putIfAbsent("owner", d.getOwner());
            if (d.getDepartment() != null) e.putIfAbsent("department", d.getDepartment());
        }
    }

    /** Country, city and network of public src_ip / dest_ip (offline GeoLite2). Office IPs get the owner instead. */
    void enrichWithGeo(List<Map<String, Object>> events) {
        if (!geo.ready()) return;
        Map<String, Optional<com.companyguard.geo.GeoIpService.Geo>> cache = new HashMap<>();
        for (Map<String, Object> e : events) {
            for (String side : List.of("src", "dest")) {
                if (!(e.get(side + "_ip") instanceof String ip)) continue;
                var g = cache.computeIfAbsent(ip, geo::lookup);
                if (g.isEmpty()) continue;
                var v = g.get();
                if (v.country() != null) e.putIfAbsent(side + "_country", v.country());
                if (v.city() != null) e.putIfAbsent(side + "_city", v.city());
                if (v.org() != null) e.putIfAbsent(side + "_org", v.org());
                if (v.asn() != null) e.putIfAbsent(side + "_asn", v.asn());
            }
        }
    }

    /** index=X values that every result must have (top-level AND only), or null when any index may match. */
    public static Set<String> requiredIndexes(Spl.Expr e) {
        if (e instanceof Spl.Cmp c && c.field().equals("index") && c.op().equals("=")) return Set.of(c.value());
        if (e instanceof Spl.Or o) {
            Set<String> all = new LinkedHashSet<>();
            for (Spl.Expr p : o.parts()) {
                Set<String> s = requiredIndexes(p);
                if (s == null) return null;
                all.addAll(s);
            }
            return all;
        }
        if (e instanceof Spl.And a) {
            for (Spl.Expr p : a.parts()) {
                Set<String> s = requiredIndexes(p);
                if (s != null) return s;
            }
        }
        return null;
    }

    static boolean serves(EventSource s, Set<String> wanted) {
        for (String w : wanted) {
            for (String idx : s.indexes()) {
                if (SplEngine.glob(w, false).matcher(idx.replace("*", "")).matches()) return true;
                if (idx.endsWith("*")) {
                    String prefix = idx.substring(0, idx.length() - 1).toLowerCase(Locale.ROOT);
                    String wl = w.toLowerCase(Locale.ROOT);
                    String wPrefix = wl.contains("*") ? wl.substring(0, wl.indexOf('*')) : wl;
                    if (wPrefix.startsWith(prefix) || prefix.startsWith(wPrefix)) return true;
                }
            }
        }
        return false;
    }

    static long timelineSpan(TimeRange r) {
        long secs = Math.max(1, r.to().getEpochSecond() - r.from().getEpochSecond());
        long[] spans = {60, 300, 600, 1800, 3600, 3 * 3600, 6 * 3600, 12 * 3600, 86400, 7 * 86400};
        for (long s : spans) if (secs / s <= 100) return s;
        return 30 * 86400L;
    }

    static List<Bucket> timeline(List<Map<String, Object>> events, TimeRange r, long span) {
        long start = Math.floorDiv(r.from().getEpochSecond(), span) * span;
        long end = r.to().getEpochSecond();
        TreeMap<Long, long[]> b = new TreeMap<>();
        for (long t = start; t <= end; t += span) b.put(t, new long[1]);
        for (Map<String, Object> e : events) {
            long t = Math.floorDiv(((Instant) e.get(SplEngine.TIME)).getEpochSecond(), span) * span;
            long[] c = b.get(t);
            if (c != null) c[0]++;
        }
        return b.entrySet().stream().map(en -> new Bucket(Instant.ofEpochSecond(en.getKey()).toString(), en.getValue()[0])).toList();
    }

    static List<FieldSummary> summarize(List<Map<String, Object>> rows) {
        record Acc(long[] count, Map<String, Long> values, boolean[] capped, boolean[] numeric) {}
        Map<String, Acc> acc = new HashMap<>();
        int n = Math.min(rows.size(), SUMMARY_SAMPLE);
        for (int i = 0; i < n; i++) {
            for (var en : rows.get(i).entrySet()) {
                String k = en.getKey();
                if (k.equals(SplEngine.RAW) || k.equals(SplEngine.TIME) || en.getValue() == null) continue;
                Acc a = acc.computeIfAbsent(k, x -> new Acc(new long[1], new HashMap<>(), new boolean[1], new boolean[]{true}));
                a.count()[0]++;
                List<?> vals = en.getValue() instanceof List<?> l ? l : List.of(en.getValue());
                for (Object v : vals) {
                    String s = SplEngine.str(v);
                    if (a.numeric()[0] && SplEngine.num(v) == null) a.numeric()[0] = false;
                    if (a.values().containsKey(s) || a.values().size() < 500) a.values().merge(s, 1L, Long::sum);
                    else a.capped()[0] = true;
                }
            }
        }
        List<FieldSummary> out = new ArrayList<>();
        for (var en : acc.entrySet()) {
            Acc a = en.getValue();
            List<ValueCount> top = a.values().entrySet().stream()
                    .sorted(Map.Entry.<String, Long>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                    .limit(10).map(x -> new ValueCount(x.getKey(), x.getValue())).toList();
            out.add(new FieldSummary(en.getKey(), a.count()[0], a.values().size(), a.capped()[0], a.numeric()[0], top));
        }
        out.sort(Comparator.<FieldSummary>comparingInt(f -> DEFAULT_FIELDS.contains(f.name()) ? DEFAULT_FIELDS.indexOf(f.name()) : 99)
                .thenComparing(Comparator.comparingLong(FieldSummary::count).reversed())
                .thenComparing(FieldSummary::name));
        return out.size() > 80 ? out.subList(0, 80) : out;
    }

    private static List<String> columnsOf(List<Map<String, Object>> rows) {
        LinkedHashSet<String> c = new LinkedHashSet<>();
        for (int i = 0; i < Math.min(rows.size(), 1000); i++) c.addAll(rows.get(i).keySet());
        return new ArrayList<>(c);
    }

    /** Instants as ISO strings so the UI gets one format. */
    static Map<String, Object> jsonSafe(Map<String, Object> row) {
        Map<String, Object> m = new LinkedHashMap<>();
        row.forEach((k, v) -> m.put(k, v instanceof Instant i ? i.toString() : v));
        return m;
    }

    static void requireQuery(String q) {
        if (q == null || q.isBlank()) throw ApiException.bad("Type a search, for example: index=wazuh action=failure");
    }
}
