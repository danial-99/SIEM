package com.companyguard;

import com.companyguard.search.IndexerEventSource;
import com.companyguard.search.SearchService;
import com.companyguard.search.Spl;
import com.companyguard.search.SplEngine;
import com.companyguard.search.TimeRange;
import com.companyguard.service.ApiException;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.time.ZoneOffset;
import java.util.*;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SplEngineTests {
    static final Instant T0 = Instant.parse("2026-12-30T10:00:00Z");

    static Map<String, Object> ev(int minute, String raw, Object... kv) {
        Map<String, Object> e = new LinkedHashMap<>();
        e.put("_time", T0.plusSeconds(minute * 60L));
        e.put("_raw", raw);
        for (int i = 0; i < kv.length; i += 2) e.put((String) kv[i], kv[i + 1]);
        return e;
    }

    static final List<Map<String, Object>> EVENTS = List.of(
            ev(1, "Failed password for root from 203.0.113.10", "host", "ubu-01", "user", "root", "action", "failure", "src_ip", "203.0.113.10", "bytes", 10),
            ev(2, "Failed password for invalid user admin from 203.0.113.10", "host", "ubu-01", "user", "admin", "action", "failure", "src_ip", "203.0.113.10", "bytes", 30),
            ev(3, "Accepted publickey for deploy from 10.10.10.13", "host", "ubu-02", "user", "deploy", "action", "success", "src_ip", "10.10.10.13", "bytes", 20),
            ev(40, "Failed password for test from 198.51.100.7", "host", "cos8-01", "user", "test", "action", "failure", "src_ip", "198.51.100.7"),
            ev(41, "EventCode=4625 An account failed to log on", "host", "lt-win-01", "user", "Ali", "action", "failure", "EventCode", 4625));

    static List<Map<String, Object>> run(String q) {
        Spl.Query query = Spl.parse(q);
        List<Map<String, Object>> base = EVENTS.stream().filter(e -> SplEngine.matches(query.base(), e)).toList();
        return SplEngine.run(base, query.commands(), T0, T0.plusSeconds(3600)).rows();
    }

    @Test
    void baseSearchTermsFieldsBooleansAndWildcards() {
        assertThat(run("failed")).hasSize(4); // _raw contains, case-insensitive
        assertThat(run("action=failure")).hasSize(4);
        assertThat(run("action=failure NOT host=ubu-*")).extracting(e -> e.get("host")).containsExactly("cos8-01", "lt-win-01");
        assertThat(run("user=root OR user=deploy")).hasSize(2);
        assertThat(run("(user=root OR user=admin) src_ip=203.0.113.*")).hasSize(2);
        assertThat(run("user=ali")).hasSize(1); // field values ignore case, like Splunk
        assertThat(run("\"invalid user\"")).hasSize(1);
        assertThat(run("EventCode>=4600")).hasSize(1);
        assertThat(run("bytes>15")).hasSize(2); // numeric, and events without the field never match
        assertThat(run("user!=root")).hasSize(4);
        assertThat(run("*")).hasSize(5);
    }

    @Test
    void statsTopTableSortHeadDedupRename() {
        var byHost = run("action=failure | stats count dc(user) as users by host | sort -count");
        assertThat(byHost.get(0)).containsEntry("host", "ubu-01").containsEntry("count", 2L).containsEntry("users", 2L);

        var totals = run("* | stats count, sum(bytes), avg(bytes), min(bytes), max(bytes)");
        assertThat(totals).singleElement().satisfies(r -> {
            assertThat(r).containsEntry("count", 5L).containsEntry("sum(bytes)", 60L).containsEntry("avg(bytes)", 20L);
            assertThat(r).containsEntry("min(bytes)", 10L).containsEntry("max(bytes)", 30L);
        });

        var top = run("* | top limit=1 src_ip");
        assertThat(top).singleElement().satisfies(r -> {
            assertThat(r).containsEntry("src_ip", "203.0.113.10").containsEntry("count", 2L);
            assertThat(r.get("percent")).isEqualTo(50.0); // 2 of the 4 events that have src_ip
        });

        assertThat(run("* | table host user | head 2")).hasSize(2).allSatisfy(r -> assertThat(r.keySet()).containsExactly("host", "user"));
        assertThat(run("* | dedup host")).hasSize(4);
        assertThat(run("* | rename src_ip as source_address | where source_address=10.*")).hasSize(1);
        assertThat(run("* | sort user | head 1").get(0)).containsEntry("user", "admin");
        assertThat(run("* | tail 1").get(0)).containsEntry("host", "lt-win-01");
    }

    @Test
    void timechartFillsEmptyBuckets() {
        var rows = run("action=failure | timechart span=30m count by host");
        assertThat(rows).hasSize(3); // 10:00, 10:30, 11:00
        assertThat(rows.get(0)).containsEntry("ubu-01", 2L).containsEntry("cos8-01", 0L);
        assertThat(rows.get(1)).containsEntry("cos8-01", 1L).containsEntry("lt-win-01", 1L);
    }

    @Test
    void parserGivesClearErrors() {
        assertThatThrownBy(() -> Spl.parse("* | frobnicate")).isInstanceOf(ApiException.class).hasMessageContaining("Unknown command");
        assertThatThrownBy(() -> Spl.parse("\"open quote")).isInstanceOf(ApiException.class).hasMessageContaining("quote");
        assertThatThrownBy(() -> Spl.parse("* | stats avg")).isInstanceOf(ApiException.class).hasMessageContaining("needs a field");
        assertThatThrownBy(() -> Spl.parse("(a OR b")).isInstanceOf(ApiException.class).hasMessageContaining(")");
        assertThatThrownBy(() -> Spl.parse("x".repeat(Spl.MAX_QUERY_LENGTH + 1))).isInstanceOf(ApiException.class);
    }

    @Test
    void pipeInsideQuotesIsNotACommand() {
        assertThat(Spl.parse("\"a | b\" | head 1").commands()).hasSize(1);
    }

    @Test
    void timeModifiers() {
        Instant now = Instant.parse("2026-12-30T10:20:30Z");
        var r = TimeRange.parse("-7d@d", "now", now, ZoneOffset.UTC);
        assertThat(r.from()).isEqualTo(Instant.parse("2026-12-23T00:00:00Z"));
        assertThat(r.to()).isEqualTo(now);
        var q = Spl.parse("earliest=-15m action=failure");
        assertThat(q.earliest()).isEqualTo("-15m");
        assertThat(q.base()).isInstanceOf(Spl.Cmp.class);
        assertThatThrownBy(() -> TimeRange.parse("-1h", "-2h", now, ZoneOffset.UTC)).isInstanceOf(ApiException.class);
        assertThatThrownBy(() -> TimeRange.parse("yesterday", null, now, ZoneOffset.UTC)).isInstanceOf(ApiException.class);
    }

    @Test
    void indexerPrefilterNeverNarrowsUnsafeParts() {
        // NOT, != and derived fields are left to the engine.
        assertThat(IndexerEventSource.translate(Spl.parse("NOT user=root").base())).isNull();
        assertThat(IndexerEventSource.translate(Spl.parse("sourcetype=linux_secure").base())).isNull();
        // An OR with one unsafe branch is not sent at all.
        assertThat(IndexerEventSource.translate(Spl.parse("user=root OR index=alerts").base())).isNull();
        // AND keeps the safe parts.
        assertThat(String.valueOf(IndexerEventSource.translate(Spl.parse("index=wazuh rule.level>=10").base())))
                .contains("range").contains("rule.level").doesNotContain("index");
    }

    @Test
    void indexPruning() {
        assertThat(SearchService.requiredIndexes(Spl.parse("index=alerts severity=high").base())).containsExactly("alerts");
        assertThat(SearchService.requiredIndexes(Spl.parse("index=alerts OR index=network").base())).containsExactly("alerts", "network");
        assertThat(SearchService.requiredIndexes(Spl.parse("severity=high").base())).isNull();
    }
}
