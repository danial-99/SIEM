package com.companyguard.search;

import com.companyguard.search.Spl.*;

import java.time.Instant;
import java.util.*;
import java.util.concurrent.ConcurrentHashMap;
import java.util.regex.Pattern;

/**
 * Runs parsed SPL over events held in memory. An event is a flat map of field name to value;
 * "_time" is an {@link Instant}, "_raw" the original log line. Multi-value fields are Lists.
 */
public final class SplEngine {
    private SplEngine() {}

    public static final String TIME = "_time";
    public static final String RAW = "_raw";
    /** Series kept by timechart ... by X; the rest go into OTHER, as in Splunk. */
    static final int TIMECHART_SERIES = 10;
    static final int MAX_BUCKETS = 1000;

    public record Result(List<Map<String, Object>> rows, List<String> columns, boolean transformed) {}

    // ------------------------------------------------------------------ matching

    private static final Map<String, Pattern> PATTERNS = new ConcurrentHashMap<>();

    /** Case-insensitive glob (only * is special). Whole-value match unless contains=true. */
    static Pattern glob(String g, boolean contains) {
        String key = (contains ? "c:" : "e:") + g;
        if (PATTERNS.size() > 5000) PATTERNS.clear();
        return PATTERNS.computeIfAbsent(key, k -> {
            String body = String.join(".*", Arrays.stream(g.split("\\*", -1)).map(Pattern::quote).toList());
            String full = contains ? ".*" + body + ".*" : body;
            return Pattern.compile(full, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE | Pattern.DOTALL);
        });
    }

    public static boolean matches(Expr e, Map<String, Object> ev) {
        if (e == null) return true;
        if (e instanceof And a) {
            for (Expr p : a.parts()) if (!matches(p, ev)) return false;
            return true;
        }
        if (e instanceof Or o) {
            for (Expr p : o.parts()) if (matches(p, ev)) return true;
            return false;
        }
        if (e instanceof Not n) return !matches(n.inner(), ev);
        if (e instanceof Term t) {
            if (t.text().equals("*")) return true;
            Object raw = ev.get(RAW);
            return raw != null && glob(t.text(), true).matcher(raw.toString()).matches();
        }
        Cmp c = (Cmp) e;
        Object v = ev.get(c.field());
        if (v == null) return false; // Splunk: field!=x also requires the field to exist
        if (v instanceof List<?> list) {
            for (Object item : list) if (item != null && cmp(c, item)) return true;
            return false;
        }
        return cmp(c, v);
    }

    private static boolean cmp(Cmp c, Object v) {
        String s = str(v);
        switch (c.op()) {
            case "=": return c.value().equals("*") || glob(c.value(), false).matcher(s).matches();
            case "!=": return !glob(c.value(), false).matcher(s).matches();
            default:
                Double a = num(v), b = num(c.value());
                int r = (a != null && b != null) ? Double.compare(a, b) : s.compareToIgnoreCase(c.value());
                return switch (c.op()) {
                    case "<" -> r < 0;
                    case "<=" -> r <= 0;
                    case ">" -> r > 0;
                    default -> r >= 0;
                };
        }
    }

    // ------------------------------------------------------------------ pipeline

    /** Runs the commands. from/to are the search's time range (used by timechart). */
    public static Result run(List<Map<String, Object>> events, List<Command> commands, Instant from, Instant to) {
        List<Map<String, Object>> rows = events;
        List<String> columns = null;
        boolean transformed = false;
        for (Command cmd : commands) {
            if (cmd instanceof SearchCmd s) {
                rows = rows.stream().filter(r -> matches(s.expr(), r)).toList();
            } else if (cmd instanceof StatsCmd s) {
                rows = stats(rows, s.aggs(), s.by());
                columns = new ArrayList<>(s.by());
                for (Agg a : s.aggs()) columns.add(a.name());
                transformed = true;
            } else if (cmd instanceof TimechartCmd t) {
                var tc = timechart(rows, t, from, to);
                rows = tc.rows();
                columns = tc.columns();
                transformed = true;
            } else if (cmd instanceof TopCmd t) {
                rows = top(rows, t);
                columns = new ArrayList<>(t.fields());
                columns.add("count");
                columns.add("percent");
                transformed = true;
            } else if (cmd instanceof TableCmd t) {
                columns = expandFields(t.fields(), rows, columns);
                List<String> cols = columns;
                rows = rows.stream().map(r -> project(r, cols)).toList();
                transformed = true;
            } else if (cmd instanceof FieldsCmd f) {
                List<String> keep = f.remove() ? null : expandFields(f.fields(), rows, columns);
                rows = rows.stream().map(r -> {
                    Map<String, Object> m = new LinkedHashMap<>();
                    r.forEach((k, v) -> {
                        boolean listed = f.fields().stream().anyMatch(p -> glob(p, false).matcher(k).matches());
                        boolean internal = k.equals(TIME) || k.equals(RAW);
                        if (f.remove() ? !listed : (listed || internal)) m.put(k, v);
                    });
                    return m;
                }).toList();
                if (columns != null) {
                    columns = f.remove()
                            ? columns.stream().filter(k -> f.fields().stream().noneMatch(p -> glob(p, false).matcher(k).matches())).toList()
                            : keep;
                }
            } else if (cmd instanceof SortCmd s) {
                List<Map<String, Object>> sorted = new ArrayList<>(rows);
                sorted.sort(comparator(s.keys()));
                rows = s.limit() > 0 && sorted.size() > s.limit() ? sorted.subList(0, s.limit()) : sorted;
            } else if (cmd instanceof HeadCmd h) {
                int n = Math.min(h.count(), rows.size());
                rows = h.fromEnd() ? rows.subList(rows.size() - n, rows.size()) : rows.subList(0, n);
            } else if (cmd instanceof DedupCmd d) {
                Set<List<String>> seen = new HashSet<>();
                rows = rows.stream().filter(r -> {
                    List<String> key = new ArrayList<>();
                    for (String f : d.fields()) {
                        Object v = r.get(f);
                        if (v == null) return false;
                        key.add(str(v));
                    }
                    return seen.add(key);
                }).toList();
            } else if (cmd instanceof RenameCmd rn) {
                rows = rows.stream().map(r -> {
                    Map<String, Object> m = new LinkedHashMap<>(r);
                    for (String[] p : rn.pairs()) if (m.containsKey(p[0])) m.put(p[1], m.remove(p[0]));
                    return m;
                }).toList();
                if (columns != null) {
                    List<String> renamed = new ArrayList<>();
                    for (String col : columns) {
                        String out = col;
                        for (String[] p : rn.pairs()) if (p[0].equals(col)) out = p[1];
                        renamed.add(out);
                    }
                    columns = renamed;
                }
            }
        }
        return new Result(rows, columns, transformed);
    }

    private static Map<String, Object> project(Map<String, Object> r, List<String> cols) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (String c : cols) if (r.containsKey(c)) m.put(c, r.get(c));
        return m;
    }

    /** Expands wildcard field names (table host src_*) against the fields present, in order of first appearance. */
    static List<String> expandFields(List<String> patterns, List<Map<String, Object>> rows, List<String> known) {
        LinkedHashSet<String> present = new LinkedHashSet<>();
        if (known != null) present.addAll(known);
        for (int i = 0; i < Math.min(rows.size(), 5000); i++) present.addAll(rows.get(i).keySet());
        LinkedHashSet<String> out = new LinkedHashSet<>();
        for (String p : patterns) {
            if (!p.contains("*")) { out.add(p); continue; }
            for (String f : present) if (glob(p, false).matcher(f).matches()) out.add(f);
        }
        return new ArrayList<>(out);
    }

    // ------------------------------------------------------------------ stats

    static List<Map<String, Object>> stats(List<Map<String, Object>> rows, List<Agg> aggs, List<String> by) {
        Map<List<String>, List<Map<String, Object>>> groups = new LinkedHashMap<>();
        for (Map<String, Object> r : rows) {
            List<String> key = new ArrayList<>(by.size());
            boolean skip = false;
            for (String f : by) {
                Object v = r.get(f);
                if (v == null) { skip = true; break; } // Splunk drops events without the by-field
                key.add(v instanceof Instant i ? i.toString() : str(v));
            }
            if (!skip) groups.computeIfAbsent(key, k -> new ArrayList<>()).add(r);
        }
        if (by.isEmpty() && groups.isEmpty()) groups.put(List.of(), List.of());
        List<Map<String, Object>> out = new ArrayList<>();
        for (var g : groups.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            for (int i = 0; i < by.size(); i++) row.put(by.get(i), g.getKey().get(i));
            for (Agg a : aggs) row.put(a.name(), aggregate(a, g.getValue()));
            out.add(row);
        }
        // Splunk returns stats ... by sorted by the by-fields.
        if (!by.isEmpty()) out.sort(comparator(by.stream().map(f -> new SortKey(f, false)).toList()));
        return out;
    }

    static Object aggregate(Agg a, List<Map<String, Object>> rows) {
        switch (a.func()) {
            case "count": {
                if (a.field() == null) return (long) rows.size();
                return rows.stream().filter(r -> r.get(a.field()) != null).count();
            }
            case "dc": {
                Set<String> s = new HashSet<>();
                for (Map<String, Object> r : rows) forEachValue(r.get(a.field()), v -> s.add(str(v)));
                return (long) s.size();
            }
            case "values": {
                TreeSet<String> s = new TreeSet<>();
                for (Map<String, Object> r : rows) forEachValue(r.get(a.field()), v -> { if (s.size() < 100) s.add(str(v)); });
                return new ArrayList<>(s);
            }
            default: {
                double sum = 0, min = Double.MAX_VALUE, max = -Double.MAX_VALUE;
                long n = 0;
                for (Map<String, Object> r : rows) {
                    Double d = num(r.get(a.field()));
                    if (d == null) continue;
                    sum += d; n++;
                    min = Math.min(min, d); max = Math.max(max, d);
                }
                if (n == 0) return null;
                return switch (a.func()) {
                    case "sum" -> tidy(sum);
                    case "avg" -> tidy(Math.round(sum / n * 100.0) / 100.0);
                    case "min" -> tidy(min);
                    default -> tidy(max);
                };
            }
        }
    }

    private static Object tidy(double d) {
        return d == Math.rint(d) && Math.abs(d) < 1e15 ? (Object) (long) d : (Object) d;
    }

    private static void forEachValue(Object v, java.util.function.Consumer<Object> f) {
        if (v == null) return;
        if (v instanceof List<?> l) l.forEach(x -> { if (x != null) f.accept(x); });
        else f.accept(v);
    }

    // ------------------------------------------------------------------ timechart

    record Table(List<Map<String, Object>> rows, List<String> columns) {}

    /** Default spans close to Splunk's for common ranges. */
    public static long autoSpan(Instant from, Instant to) {
        long secs = Math.max(1, to.getEpochSecond() - from.getEpochSecond());
        if (secs <= 3600) return 60;
        if (secs <= 4 * 3600) return 300;
        if (secs <= 24 * 3600) return 1800;
        if (secs <= 7 * 86400) return 3 * 3600;
        if (secs <= 31 * 86400L) return 86400;
        return 7 * 86400;
    }

    static Table timechart(List<Map<String, Object>> rows, TimechartCmd t, Instant from, Instant to) {
        long span = t.span() > 0 ? t.span() : autoSpan(from, to);
        long start = Math.floorDiv(from.getEpochSecond(), span) * span;
        long end = to.getEpochSecond();
        if ((end - start) / span > MAX_BUCKETS) {
            throw com.companyguard.service.ApiException.bad("That span makes more than " + MAX_BUCKETS + " buckets. Use a bigger span or a shorter time range");
        }
        String valueCol = t.agg().name();
        // bucket -> series -> events
        TreeMap<Long, Map<String, List<Map<String, Object>>>> buckets = new TreeMap<>();
        for (long b = start; b <= end; b += span) buckets.put(b, new HashMap<>());
        Map<String, Long> seriesTotals = new HashMap<>();
        for (Map<String, Object> r : rows) {
            if (!(r.get(TIME) instanceof Instant ts)) continue;
            long b = Math.floorDiv(ts.getEpochSecond(), span) * span;
            var bucket = buckets.get(b);
            if (bucket == null) continue;
            String series = valueCol;
            if (t.by() != null) {
                Object v = r.get(t.by());
                if (v == null) continue;
                series = str(v);
            }
            bucket.computeIfAbsent(series, k -> new ArrayList<>()).add(r);
            seriesTotals.merge(series, 1L, Long::sum);
        }
        List<String> series = seriesTotals.entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed().thenComparing(Map.Entry.comparingByKey()))
                .map(Map.Entry::getKey).toList();
        if (t.by() == null) series = List.of(valueCol);
        boolean other = series.size() > TIMECHART_SERIES;
        List<String> kept = other ? series.subList(0, TIMECHART_SERIES) : series;
        Set<String> keptSet = new HashSet<>(kept);

        List<String> columns = new ArrayList<>();
        columns.add(TIME);
        columns.addAll(kept);
        if (other) columns.add("OTHER");
        boolean countLike = t.agg().func().equals("count") || t.agg().func().equals("dc");

        List<Map<String, Object>> out = new ArrayList<>();
        for (var b : buckets.entrySet()) {
            Map<String, Object> row = new LinkedHashMap<>();
            row.put(TIME, Instant.ofEpochSecond(b.getKey()));
            List<Map<String, Object>> otherRows = new ArrayList<>();
            for (var s : b.getValue().entrySet()) if (!keptSet.contains(s.getKey())) otherRows.addAll(s.getValue());
            for (String s : kept) {
                List<Map<String, Object>> evs = b.getValue().getOrDefault(s, List.of());
                row.put(s, evs.isEmpty() ? (countLike ? 0L : null) : aggregate(t.agg(), evs));
            }
            if (other) row.put("OTHER", otherRows.isEmpty() ? (countLike ? 0L : null) : aggregate(t.agg(), otherRows));
            out.add(row);
        }
        return new Table(out, columns);
    }

    // ------------------------------------------------------------------ top / rare

    static List<Map<String, Object>> top(List<Map<String, Object>> rows, TopCmd t) {
        Map<List<String>, Long> counts = new HashMap<>();
        long total = 0;
        for (Map<String, Object> r : rows) {
            List<String> key = new ArrayList<>();
            boolean skip = false;
            for (String f : t.fields()) {
                Object v = r.get(f);
                if (v == null) { skip = true; break; }
                key.add(str(v));
            }
            if (skip) continue;
            counts.merge(key, 1L, Long::sum);
            total++;
        }
        Comparator<Map.Entry<List<String>, Long>> byCount = Map.Entry.comparingByValue();
        if (!t.rare()) byCount = byCount.reversed();
        long totalF = total;
        return counts.entrySet().stream()
                .sorted(byCount.thenComparing(e -> String.join("\u0000", e.getKey())))
                .limit(t.limit())
                .map(e -> {
                    Map<String, Object> row = new LinkedHashMap<>();
                    for (int i = 0; i < t.fields().size(); i++) row.put(t.fields().get(i), e.getKey().get(i));
                    row.put("count", e.getValue());
                    row.put("percent", Math.round(e.getValue() * 10000.0 / totalF) / 100.0);
                    return row;
                }).toList();
    }

    // ------------------------------------------------------------------ helpers

    static Comparator<Map<String, Object>> comparator(List<SortKey> keys) {
        return (a, b) -> {
            for (SortKey k : keys) {
                int r = compareValues(a.get(k.field()), b.get(k.field()));
                if (r != 0) {
                    // Missing values go last in both directions.
                    if (a.get(k.field()) == null || b.get(k.field()) == null) return r;
                    return k.desc() ? -r : r;
                }
            }
            return 0;
        };
    }

    static int compareValues(Object a, Object b) {
        if (a == null && b == null) return 0;
        if (a == null) return 1;
        if (b == null) return -1;
        if (a instanceof Instant x && b instanceof Instant y) return x.compareTo(y);
        Double da = num(a), db = num(b);
        if (da != null && db != null) return Double.compare(da, db);
        return str(a).compareToIgnoreCase(str(b));
    }

    public static String str(Object v) {
        if (v == null) return "";
        if (v instanceof List<?> l) return String.join(",", l.stream().map(SplEngine::str).toList());
        return v.toString();
    }

    public static Double num(Object v) {
        if (v instanceof Number n) return n.doubleValue();
        if (v == null || v instanceof List<?> || v instanceof Instant) return null;
        String s = v.toString().trim();
        if (s.isEmpty() || s.length() > 30) return null;
        char c = s.charAt(0);
        if (!(Character.isDigit(c) || c == '-' || c == '+' || c == '.')) return null;
        try {
            double d = Double.parseDouble(s);
            return Double.isFinite(d) ? d : null;
        } catch (NumberFormatException e) {
            return null;
        }
    }
}
