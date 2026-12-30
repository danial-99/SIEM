package com.companyguard.search;

import com.companyguard.service.ApiException;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Parser for the CompanyGuard search language, a subset of Splunk's SPL:
 *
 * <pre>
 *   index=wazuh sourcetype=linux_secure action=failure NOT user=root
 *     | stats count dc(src_ip) as sources by host
 *     | sort -count | head 10
 * </pre>
 *
 * The first segment is a search expression (terms, field=value, AND / OR / NOT, parentheses,
 * * wildcards). Later segments are commands.
 */
public final class Spl {
    private Spl() {}

    public static final int MAX_QUERY_LENGTH = 2000;

    // ------------------------------------------------------------------ AST

    public sealed interface Expr permits And, Or, Not, Cmp, Term {}
    public record And(List<Expr> parts) implements Expr {}
    public record Or(List<Expr> parts) implements Expr {}
    public record Not(Expr inner) implements Expr {}
    /** field op value. op is one of = != &lt; &lt;= &gt; &gt;= */
    public record Cmp(String field, String op, String value) implements Expr {}
    /** Free-text term or "quoted phrase" matched against _raw. */
    public record Term(String text) implements Expr {}

    public record Agg(String func, String field, String alias) {
        public String name() { return alias != null ? alias : field == null ? func : func + "(" + field + ")"; }
    }

    public sealed interface Command permits SearchCmd, StatsCmd, TimechartCmd, TopCmd, TableCmd, FieldsCmd,
            SortCmd, HeadCmd, DedupCmd, RenameCmd {}
    /** search / where: keep events matching the expression. */
    public record SearchCmd(Expr expr) implements Command {}
    public record StatsCmd(List<Agg> aggs, List<String> by) implements Command {}
    /** span in seconds, 0 = automatic. */
    public record TimechartCmd(long span, Agg agg, String by) implements Command {}
    /** top (rare=false) / rare (rare=true). */
    public record TopCmd(List<String> fields, int limit, boolean rare) implements Command {}
    public record TableCmd(List<String> fields) implements Command {}
    public record FieldsCmd(List<String> fields, boolean remove) implements Command {}
    public record SortKey(String field, boolean desc) {}
    public record SortCmd(List<SortKey> keys, int limit) implements Command {}
    /** head (fromEnd=false) / tail (fromEnd=true). */
    public record HeadCmd(int count, boolean fromEnd) implements Command {}
    public record DedupCmd(List<String> fields) implements Command {}
    public record RenameCmd(List<String[]> pairs) implements Command {}

    /** The base search plus the commands after it. earliest/latest come from earliest=... latest=... in the base search. */
    public record Query(Expr base, List<Command> commands, String earliest, String latest) {
        public boolean transforming() {
            return commands.stream().anyMatch(c -> c instanceof StatsCmd || c instanceof TimechartCmd
                    || c instanceof TopCmd || c instanceof TableCmd);
        }
    }

    // ------------------------------------------------------------------ tokenizer

    enum T { WORD, STR, OP, LP, RP, COMMA, END }
    record Tok(T type, String text) {
        boolean is(T t) { return type == t; }
        boolean word(String w) { return type == T.WORD && text.equals(w); }
        boolean wordIgnoreCase(String w) { return type == T.WORD && text.equalsIgnoreCase(w); }
    }

    static List<Tok> tokenize(String s) {
        List<Tok> out = new ArrayList<>();
        int i = 0, n = s.length();
        while (i < n) {
            char c = s.charAt(i);
            if (Character.isWhitespace(c)) { i++; continue; }
            if (c == '(') { out.add(new Tok(T.LP, "(")); i++; continue; }
            if (c == ')') { out.add(new Tok(T.RP, ")")); i++; continue; }
            if (c == ',') { out.add(new Tok(T.COMMA, ",")); i++; continue; }
            if (c == '"') {
                StringBuilder b = new StringBuilder();
                i++;
                while (i < n && s.charAt(i) != '"') {
                    if (s.charAt(i) == '\\' && i + 1 < n) i++;
                    b.append(s.charAt(i++));
                }
                if (i >= n) throw ApiException.bad("Missing closing quote (\")");
                i++;
                out.add(new Tok(T.STR, b.toString()));
                continue;
            }
            if (c == '=' || c == '<' || c == '>' || (c == '!' && i + 1 < n && s.charAt(i + 1) == '=')) {
                String op = (i + 1 < n && s.charAt(i + 1) == '=' && c != '=') ? s.substring(i, i + 2) : String.valueOf(c);
                if (op.equals("=") && i + 1 < n && s.charAt(i + 1) == '=') { op = "="; i++; } // accept ==
                out.add(new Tok(T.OP, op));
                i += op.length();
                continue;
            }
            int start = i;
            while (i < n) {
                char d = s.charAt(i);
                if (Character.isWhitespace(d) || d == '(' || d == ')' || d == ',' || d == '"' || d == '=' || d == '<' || d == '>'
                        || (d == '!' && i + 1 < n && s.charAt(i + 1) == '=')) break;
                i++;
            }
            out.add(new Tok(T.WORD, s.substring(start, i)));
        }
        out.add(new Tok(T.END, ""));
        return out;
    }

    /** Splits on | outside quotes. */
    static List<String> segments(String q) {
        List<String> out = new ArrayList<>();
        StringBuilder cur = new StringBuilder();
        boolean quoted = false;
        for (int i = 0; i < q.length(); i++) {
            char c = q.charAt(i);
            if (c == '\\' && quoted && i + 1 < q.length()) { cur.append(c).append(q.charAt(++i)); continue; }
            if (c == '"') quoted = !quoted;
            if (c == '|' && !quoted) { out.add(cur.toString().trim()); cur.setLength(0); continue; }
            cur.append(c);
        }
        out.add(cur.toString().trim());
        return out;
    }

    // ------------------------------------------------------------------ parser

    public static Query parse(String query) {
        if (query == null) query = "";
        if (query.length() > MAX_QUERY_LENGTH) throw ApiException.bad("The search is longer than " + MAX_QUERY_LENGTH + " characters");
        List<String> segs = segments(query);
        String first = segs.get(0);
        if (first.regionMatches(true, 0, "search ", 0, 7)) first = first.substring(7);
        else if (first.equalsIgnoreCase("search")) first = "";

        Cursor base = new Cursor(tokenize(first));
        Expr expr = base.atEnd() ? null : base.parseOr();
        if (!base.atEnd()) throw ApiException.bad("Unexpected '" + base.peek().text() + "' in the search");

        // Pull earliest=/latest= out of the top level of the base search.
        String[] time = new String[2];
        expr = extractTime(expr, time);

        List<Command> cmds = new ArrayList<>();
        for (int i = 1; i < segs.size(); i++) {
            String seg = segs.get(i);
            if (seg.isEmpty()) throw ApiException.bad("Empty command after '|'");
            cmds.add(parseCommand(seg));
        }
        return new Query(expr, cmds, time[0], time[1]);
    }

    private static Expr extractTime(Expr e, String[] time) {
        if (e instanceof Cmp c && c.op().equals("=") && (c.field().equals("earliest") || c.field().equals("latest"))) {
            time[c.field().equals("earliest") ? 0 : 1] = c.value();
            return null;
        }
        if (e instanceof And a) {
            List<Expr> keep = new ArrayList<>();
            for (Expr p : a.parts()) {
                Expr r = extractTime(p, time);
                if (r != null) keep.add(r);
            }
            return keep.isEmpty() ? null : keep.size() == 1 ? keep.get(0) : new And(keep);
        }
        return e;
    }

    private static Command parseCommand(String seg) {
        Cursor c = new Cursor(tokenize(seg));
        Tok head = c.next();
        if (!head.is(T.WORD)) throw ApiException.bad("Expected a command name after '|'");
        String name = head.text().toLowerCase(Locale.ROOT);
        Command cmd = switch (name) {
            case "search", "where" -> {
                if (c.atEnd()) throw ApiException.bad("'" + name + "' needs an expression");
                yield new SearchCmd(c.parseOr());
            }
            case "stats" -> {
                List<Agg> aggs = c.parseAggs();
                if (aggs.isEmpty()) throw ApiException.bad("stats needs a function, for example: stats count by host");
                yield new StatsCmd(aggs, c.parseBy());
            }
            case "timechart" -> {
                long span = 0;
                if (c.peek().wordIgnoreCase("span") && c.peekAt(1).is(T.OP)) {
                    c.next(); c.next();
                    span = parseSpan(c.next().text());
                }
                List<Agg> aggs = c.parseAggs();
                if (aggs.size() > 1) throw ApiException.bad("timechart supports one function");
                Agg agg = aggs.isEmpty() ? new Agg("count", null, null) : aggs.get(0);
                List<String> by = c.parseBy();
                if (by.size() > 1) throw ApiException.bad("timechart supports one 'by' field");
                yield new TimechartCmd(span, agg, by.isEmpty() ? null : by.get(0));
            }
            case "top", "rare" -> {
                int limit = 10;
                if (c.peek().wordIgnoreCase("limit") && c.peekAt(1).is(T.OP)) {
                    c.next(); c.next();
                    limit = parseInt(c.next().text(), "limit");
                }
                List<String> fields = c.parseFieldList();
                if (fields.isEmpty()) throw ApiException.bad(name + " needs a field, for example: " + name + " src_ip");
                yield new TopCmd(fields, limit, name.equals("rare"));
            }
            case "table" -> {
                List<String> f = c.parseFieldList();
                if (f.isEmpty()) throw ApiException.bad("table needs field names");
                yield new TableCmd(f);
            }
            case "fields" -> {
                boolean remove = false;
                if (c.peek().word("-")) { c.next(); remove = true; }
                else if (c.peek().word("+")) c.next();
                List<String> f = c.parseFieldList();
                if (f.isEmpty()) throw ApiException.bad("fields needs field names");
                yield new FieldsCmd(f, remove);
            }
            case "sort" -> {
                int limit = 0;
                if (c.peek().is(T.WORD) && c.peek().text().matches("\\d+")) limit = parseInt(c.next().text(), "sort");
                List<SortKey> keys = new ArrayList<>();
                while (!c.atEnd()) {
                    Tok t = c.next();
                    if (t.is(T.COMMA)) continue;
                    String f = t.text();
                    boolean desc = false;
                    if (f.equals("-") || f.equals("+")) { desc = f.equals("-"); f = c.next().text(); }
                    else if (f.startsWith("-")) { desc = true; f = f.substring(1); }
                    else if (f.startsWith("+")) f = f.substring(1);
                    if (f.isEmpty()) throw ApiException.bad("sort needs a field name");
                    keys.add(new SortKey(f, desc));
                }
                if (keys.isEmpty()) throw ApiException.bad("sort needs a field, for example: sort -count");
                yield new SortCmd(keys, limit);
            }
            case "head", "tail" -> {
                int n = c.atEnd() ? 10 : parseInt(c.next().text(), name);
                yield new HeadCmd(n, name.equals("tail"));
            }
            case "dedup" -> {
                List<String> f = c.parseFieldList();
                if (f.isEmpty()) throw ApiException.bad("dedup needs a field");
                yield new DedupCmd(f);
            }
            case "rename" -> {
                List<String[]> pairs = new ArrayList<>();
                while (!c.atEnd()) {
                    if (c.peek().is(T.COMMA)) { c.next(); continue; }
                    String from = c.next().text();
                    if (!c.next().wordIgnoreCase("as")) throw ApiException.bad("rename syntax: rename old AS new");
                    pairs.add(new String[]{from, c.next().text()});
                }
                if (pairs.isEmpty()) throw ApiException.bad("rename syntax: rename old AS new");
                yield new RenameCmd(pairs);
            }
            default -> throw ApiException.bad("Unknown command '" + name + "'. Supported: search, where, stats, timechart, top, rare, table, fields, sort, head, tail, dedup, rename");
        };
        if (!c.atEnd()) throw ApiException.bad("Unexpected '" + c.peek().text() + "' in '" + name + "'");
        return cmd;
    }

    static long parseSpan(String s) {
        var m = java.util.regex.Pattern.compile("(\\d+)(s|m|min|h|d|w)").matcher(s.toLowerCase(Locale.ROOT));
        if (!m.matches()) throw ApiException.bad("Bad span '" + s + "'. Use for example 5m, 1h or 1d");
        long n = Long.parseLong(m.group(1));
        if (n <= 0) throw ApiException.bad("span must be positive");
        return n * switch (m.group(2)) {
            case "s" -> 1L;
            case "m", "min" -> 60L;
            case "h" -> 3600L;
            case "d" -> 86400L;
            default -> 7 * 86400L;
        };
    }

    private static int parseInt(String s, String what) {
        try {
            int n = Integer.parseInt(s);
            if (n < 1 || n > 100_000) throw new NumberFormatException();
            return n;
        } catch (NumberFormatException e) {
            throw ApiException.bad("'" + what + "' needs a number between 1 and 100000");
        }
    }

    private static final java.util.Set<String> AGG_FUNCS =
            java.util.Set.of("count", "dc", "distinct_count", "sum", "avg", "mean", "min", "max", "values");

    static final class Cursor {
        private final List<Tok> toks;
        private int pos;
        Cursor(List<Tok> toks) { this.toks = toks; }
        Tok peek() { return toks.get(pos); }
        Tok peekAt(int k) { return toks.get(Math.min(pos + k, toks.size() - 1)); }
        Tok next() { Tok t = toks.get(pos); if (t.type() != T.END) pos++; return t; }
        boolean atEnd() { return peek().is(T.END); }

        Expr parseOr() {
            List<Expr> parts = new ArrayList<>(List.of(parseAnd()));
            while (peek().word("OR")) { next(); parts.add(parseAnd()); }
            return parts.size() == 1 ? parts.get(0) : new Or(parts);
        }

        Expr parseAnd() {
            List<Expr> parts = new ArrayList<>();
            while (!atEnd() && !peek().is(T.RP) && !peek().word("OR")) {
                if (peek().word("AND")) { next(); continue; }
                parts.add(parseUnary());
            }
            if (parts.isEmpty()) throw ApiException.bad("Missing search term");
            return parts.size() == 1 ? parts.get(0) : new And(parts);
        }

        Expr parseUnary() {
            if (peek().word("NOT")) { next(); return new Not(parseUnary()); }
            if (peek().is(T.LP)) {
                next();
                Expr e = parseOr();
                if (!next().is(T.RP)) throw ApiException.bad("Missing ')'");
                return e;
            }
            Tok t = next();
            if (t.is(T.WORD) && peek().is(T.OP)) {
                String op = next().text();
                Tok v = next();
                if (!v.is(T.WORD) && !v.is(T.STR)) throw ApiException.bad("Missing value after '" + t.text() + op + "'");
                return new Cmp(t.text(), op, v.text());
            }
            if (t.is(T.WORD) || t.is(T.STR)) return new Term(t.text());
            throw ApiException.bad("Unexpected '" + t.text() + "' in the search");
        }

        /** count, dc(host) as hosts, avg(bytes) ... up to "by" or the end. */
        List<Agg> parseAggs() {
            List<Agg> aggs = new ArrayList<>();
            while (!atEnd() && !peek().wordIgnoreCase("by")) {
                if (peek().is(T.COMMA)) { next(); continue; }
                Tok f = next();
                String func = f.text().toLowerCase(Locale.ROOT);
                if (!f.is(T.WORD) || !AGG_FUNCS.contains(func))
                    throw ApiException.bad("Unknown function '" + f.text() + "'. Supported: count, dc, sum, avg, min, max, values");
                if (func.equals("distinct_count")) func = "dc";
                if (func.equals("mean")) func = "avg";
                String field = null;
                if (peek().is(T.LP)) {
                    next();
                    field = next().text();
                    if (!next().is(T.RP)) throw ApiException.bad("Missing ')' after " + func + "(" + field);
                }
                if (field == null && !func.equals("count")) throw ApiException.bad(func + " needs a field, for example: " + func + "(bytes)");
                String alias = null;
                if (peek().wordIgnoreCase("as")) { next(); alias = next().text(); }
                aggs.add(new Agg(func, field, alias));
            }
            return aggs;
        }

        List<String> parseBy() {
            if (!peek().wordIgnoreCase("by")) return List.of();
            next();
            List<String> f = parseFieldList();
            if (f.isEmpty()) throw ApiException.bad("'by' needs a field");
            return f;
        }

        List<String> parseFieldList() {
            List<String> out = new ArrayList<>();
            while (!atEnd()) {
                Tok t = peek();
                if (t.is(T.COMMA)) { next(); continue; }
                if (!t.is(T.WORD) && !t.is(T.STR)) break;
                if (t.wordIgnoreCase("by")) break;
                out.add(next().text());
            }
            return out;
        }
    }
}
