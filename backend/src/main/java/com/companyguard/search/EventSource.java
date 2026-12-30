package com.companyguard.search;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Somewhere events can be searched: the portal's alerts, demo logs, or the Wazuh indexer. */
public interface EventSource {
    /** Shown in the UI, e.g. "Wazuh indexer". */
    String name();

    /** Index names this source serves, used to skip sources when the search says index=... */
    Set<String> indexes();

    /** Whether this source is configured and should be searched. */
    boolean enabled();

    /**
     * Events with from &lt;= _time &lt;= to, newest first, at most max. The filter may be used to narrow
     * the fetch, but every returned event is checked against it again, so a source may return more.
     */
    Fetch fetch(Spl.Expr filter, Instant from, Instant to, int max);

    record Fetch(List<Map<String, Object>> events, boolean truncated) {}
}
