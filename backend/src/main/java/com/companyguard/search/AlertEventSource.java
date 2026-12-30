package com.companyguard.search;

import com.companyguard.domain.Alert;
import com.companyguard.repo.AlertRepository;
import org.springframework.data.domain.PageRequest;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.*;

/** The portal's own alerts as index=alerts, so analysts can stats/timechart them like any log. */
@Component
public class AlertEventSource implements EventSource {
    private final AlertRepository alerts;

    public AlertEventSource(AlertRepository alerts) {
        this.alerts = alerts;
    }

    @Override public String name() { return "Portal alerts"; }
    @Override public Set<String> indexes() { return Set.of("alerts"); }
    @Override public boolean enabled() { return true; }

    @Override
    @Transactional(readOnly = true)
    public Fetch fetch(Spl.Expr filter, Instant from, Instant to, int max) {
        List<Alert> rows = alerts.findByTimestampBetweenOrderByTimestampDesc(from, to, PageRequest.of(0, max + 1));
        boolean truncated = rows.size() > max;
        List<Map<String, Object>> out = new ArrayList<>();
        for (Alert a : truncated ? rows.subList(0, max) : rows) out.add(toEvent(a));
        return new Fetch(out, truncated);
    }

    static Map<String, Object> toEvent(Alert a) {
        Map<String, Object> e = new LinkedHashMap<>();
        String host = a.getDevice() == null ? null : a.getDevice().getHostname();
        e.put(SplEngine.TIME, a.getTimestamp());
        StringBuilder raw = new StringBuilder()
                .append(a.getTimestamp()).append(" [").append(a.getSeverity()).append("] rule=").append(a.getRuleId())
                .append(" level=").append(a.getRuleLevel()).append(" host=").append(host).append(" \"").append(a.getTitle()).append('"');
        if (a.getSourceIp() != null) raw.append(" src_ip=").append(a.getSourceIp());
        if (a.getDestIp() != null) raw.append(" dest_ip=").append(a.getDestIp());
        if (a.getMitreTechnique() != null) raw.append(" mitre=").append(a.getMitreTechnique());
        e.put(SplEngine.RAW, raw.toString());
        e.put("index", "alerts");
        e.put("sourcetype", "companyguard:alert");
        e.put("source", a.getSource().toLowerCase(Locale.ROOT));
        put(e, "host", host);
        e.put("alert_id", a.getId());
        e.put("severity", a.getSeverity().name().toLowerCase(Locale.ROOT));
        put(e, "rule_id", a.getRuleId());
        e.put("rule_level", a.getRuleLevel());
        e.put("signature", a.getTitle());
        e.put("status", a.getStatus().name().toLowerCase(Locale.ROOT));
        put(e, "src_ip", a.getSourceIp());
        put(e, "dest_ip", a.getDestIp());
        put(e, "mitre_tactic", a.getMitreTactic());
        put(e, "mitre_technique", a.getMitreTechnique());
        put(e, "assignee", a.getAssignee());
        return e;
    }

    static void put(Map<String, Object> e, String k, Object v) {
        if (v != null) e.put(k, v);
    }
}
