package com.companyguard.wazuh;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.Alert;
import com.companyguard.domain.Device;
import com.companyguard.repo.AlertRepository;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.search.IndexerEventSource;
import com.companyguard.search.SplEngine;
import com.companyguard.service.DataMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * Turns Wazuh findings (rule matches) into portal alerts, like Splunk ES "notable events". Informational
 * findings stay searchable (index=findings) but do not become alerts, so the Alerts page is not flooded.
 */
@Component
public class FindingImporter {
    private static final Logger log = LoggerFactory.getLogger(FindingImporter.class);
    static final String WATERMARK = "findings.watermark";
    static final int BATCH = 500;
    /** Wazuh 5 rule levels mapped onto the 0-15 scale the portal's severities use. */
    static final Map<String, Integer> LEVELS = Map.of("informational", 3, "low", 5, "medium", 8, "high", 11, "critical", 14);

    private final IndexerEventSource indexer;
    private final DataMode mode;
    private final AlertRepository alerts;
    private final DeviceRepository devices;
    private final CgProperties props;
    private final TransactionTemplate tx;

    public FindingImporter(IndexerEventSource indexer, DataMode mode, AlertRepository alerts, DeviceRepository devices,
                           CgProperties props, TransactionTemplate tx) {
        this.indexer = indexer;
        this.mode = mode;
        this.alerts = alerts;
        this.devices = devices;
        this.props = props;
        this.tx = tx;
    }

    @Scheduled(initialDelay = 40, fixedDelay = 30, timeUnit = TimeUnit.SECONDS)
    public void run() {
        if (!mode.isLive() || !indexer.enabled()) return;
        try {
            importOnce();
        } catch (Exception e) {
            log.warn("Finding import failed: {}", e.getMessage());
        }
    }

    /** Imports one batch. Returns how many alerts were created. */
    public int importOnce() {
        Instant since = mode.get(WATERMARK).map(Instant::parse).orElse(Instant.now().minus(Duration.ofHours(24)));
        List<Map<String, Object>> batch = indexer.findingsSince(since, BATCH);
        if (batch.isEmpty()) return 0;
        int min = LEVELS.getOrDefault(props.getWazuh().getMinAlertLevel(), 5);
        int[] created = {0};
        Instant[] last = {since};
        tx.executeWithoutResult(s -> {
            for (Map<String, Object> f : batch) {
                Instant t = (Instant) f.get(SplEngine.TIME);
                if (t.isAfter(last[0])) last[0] = t;
                int level = LEVELS.getOrDefault(SplEngine.str(f.get("severity")).toLowerCase(Locale.ROOT), 5);
                if (level < min) continue;
                String id = str(f.get("wazuh.event.id"));
                if (id == null || alerts.existsByExternalId(id)) continue;
                alerts.save(toAlert(f, t, level, id));
                created[0]++;
            }
        });
        // A full batch may end in the middle of one timestamp; the next run re-reads from it and skips duplicates.
        if (!last[0].equals(since) || batch.size() < BATCH) mode.put(WATERMARK, last[0].toString());
        if (created[0] > 0) log.info("Imported {} alerts from Wazuh findings", created[0]);
        return created[0];
    }

    private Alert toAlert(Map<String, Object> f, Instant t, int level, String id) {
        String agentId = str(f.get("agent_id"));
        Device d = agentId == null ? null : devices.findByWazuhAgentId(agentId).orElse(null);
        String ruleRef = str(f.get("rule_id"));
        String title = Objects.requireNonNullElse(str(f.get("signature")), "Wazuh finding");
        Alert a = new Alert(t, level, ruleRef == null ? null : clip(ruleRef, 8), clip(title, 200), "WAZUH", d);
        a.setExternalId(clip(id, 64));
        if (ruleRef != null) a.setRuleRef(clip(ruleRef, 64));
        StringBuilder desc = new StringBuilder();
        append(desc, "Event", str(f.get("EventCode")));
        append(desc, "Action", str(f.get("event.action")));
        append(desc, "Log", str(f.get("sourcetype")));
        append(desc, "User", str(f.get("user")));
        append(desc, "Process", str(f.get("process")));
        append(desc, "Host", str(f.get("host")));
        a.setDescription(clip(desc.toString(), 1000));
        String src = str(f.get("src_ip"));
        if (src != null) a.setSourceIp(clip(src, 45));
        String dst = str(f.get("dest_ip"));
        if (dst != null) a.setDestIp(clip(dst, 45));
        String tactic = str(f.get("mitre_tactic"));
        if (tactic != null) a.setMitreTactic(clip(tactic, 60));
        String tech = str(f.get("mitre_technique"));
        if (tech != null) a.setMitreTechnique(clip(tech, 20));
        return a;
    }

    /** First value of a field (Wazuh often sends lists of one), or null. */
    private static String str(Object v) {
        if (v instanceof List<?> l) return l.isEmpty() || l.get(0) == null ? null : l.get(0).toString();
        return v == null || v.toString().isBlank() ? null : v.toString();
    }

    private static void append(StringBuilder b, String label, String v) {
        if (v == null) return;
        if (b.length() > 0) b.append(" · ");
        b.append(label).append(": ").append(v);
    }

    private static String clip(String s, int n) {
        return s.length() > n ? s.substring(0, n) : s;
    }
}
