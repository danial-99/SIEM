package com.companyguard.search;

import com.companyguard.service.ApiException;

import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.format.DateTimeParseException;
import java.time.temporal.ChronoUnit;
import java.util.Locale;
import java.util.regex.Pattern;

/**
 * Splunk-style time modifiers: "-15m", "-24h", "-7d@d", "@d", "now", "0" (all time), or an ISO-8601 instant.
 * Snapping (@d, @h) uses the server's time zone, as Splunk uses the user's.
 */
public record TimeRange(Instant from, Instant to) {
    /** "All time" is capped so a search never asks for decades of data. */
    public static final Duration ALL_TIME = Duration.ofDays(400);
    private static final Pattern REL = Pattern.compile("([+-]\\d+)(s|m|min|h|d|w|mon)?(?:@(s|m|h|d|w|mon))?|@(s|m|h|d|w|mon)");

    public static TimeRange parse(String earliest, String latest, Instant now, ZoneId zone) {
        Instant to = (latest == null || latest.isBlank()) ? now : point(latest.trim(), now, zone, "latest");
        Instant from = (earliest == null || earliest.isBlank()) ? now.minus(Duration.ofHours(24))
                : point(earliest.trim(), now, zone, "earliest");
        if (from.isBefore(now.minus(ALL_TIME))) from = now.minus(ALL_TIME);
        if (!from.isBefore(to)) throw ApiException.bad("The start of the time range must be before the end");
        return new TimeRange(from, to);
    }

    static Instant point(String s, Instant now, ZoneId zone, String what) {
        String v = s.toLowerCase(Locale.ROOT);
        if (v.equals("now")) return now;
        if (v.equals("0")) return now.minus(ALL_TIME);
        var m = REL.matcher(v);
        if (m.matches()) {
            ZonedDateTime t = now.atZone(zone);
            if (m.group(1) != null) {
                long n = Long.parseLong(m.group(1));
                String unit = m.group(2) == null ? "s" : m.group(2);
                t = switch (unit) {
                    case "s" -> t.plusSeconds(n);
                    case "m", "min" -> t.plusMinutes(n);
                    case "h" -> t.plusHours(n);
                    case "d" -> t.plusDays(n);
                    case "w" -> t.plusWeeks(n);
                    default -> t.plusMonths(n);
                };
            }
            String snap = m.group(3) != null ? m.group(3) : m.group(4);
            if (snap != null) {
                t = switch (snap) {
                    case "s" -> t.truncatedTo(ChronoUnit.SECONDS);
                    case "m" -> t.truncatedTo(ChronoUnit.MINUTES);
                    case "h" -> t.truncatedTo(ChronoUnit.HOURS);
                    case "d" -> t.truncatedTo(ChronoUnit.DAYS);
                    case "w" -> t.truncatedTo(ChronoUnit.DAYS).minusDays(t.getDayOfWeek().getValue() % 7);
                    default -> t.truncatedTo(ChronoUnit.DAYS).withDayOfMonth(1);
                };
            }
            return t.toInstant();
        }
        try {
            return Instant.parse(s);
        } catch (DateTimeParseException e) {
            throw ApiException.bad("Bad " + what + " time '" + s + "'. Use for example -24h, -7d@d, now or 2026-12-30T00:00:00Z");
        }
    }
}
