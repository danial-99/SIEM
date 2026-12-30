package com.companyguard.wazuh;

import com.companyguard.domain.Device;
import com.companyguard.domain.DeviceCategory;
import com.companyguard.domain.DeviceStatus;
import com.companyguard.repo.AlertRepository;
import com.companyguard.repo.BlockedIpRepository;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.repo.ResponseActionRepository;
import com.companyguard.service.AuditService;
import com.companyguard.service.DataMode;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.time.OffsetDateTime;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;

/**
 * Keeps the portal's Devices in step with the agents enrolled in Wazuh. When the first real agent shows up,
 * the demo data (devices, alerts, response actions, blocked IPs) is removed once and the portal goes LIVE.
 * The audit log is never touched.
 */
@Component
public class AgentSync {
    private static final Logger log = LoggerFactory.getLogger(AgentSync.class);

    private final WazuhClient wazuh;
    private final DataMode mode;
    private final DeviceRepository devices;
    private final AlertRepository alerts;
    private final ResponseActionRepository actions;
    private final BlockedIpRepository blocked;
    private final AuditService audit;
    private final TransactionTemplate tx;
    private final EnrollmentService enrollment;

    public AgentSync(WazuhClient wazuh, DataMode mode, DeviceRepository devices, AlertRepository alerts,
                     ResponseActionRepository actions, BlockedIpRepository blocked, AuditService audit, TransactionTemplate tx,
                     EnrollmentService enrollment) {
        this.wazuh = wazuh;
        this.mode = mode;
        this.devices = devices;
        this.alerts = alerts;
        this.actions = actions;
        this.blocked = blocked;
        this.audit = audit;
        this.tx = tx;
        this.enrollment = enrollment;
    }

    @Scheduled(initialDelay = 15, fixedDelay = 60, timeUnit = TimeUnit.SECONDS)
    public void run() {
        if (!wazuh.isEnabled()) return;
        List<WazuhClient.Agent> agents;
        try {
            agents = wazuh.agents();
        } catch (Exception e) {
            log.debug("Agent sync skipped: {}", e.getMessage());
            return;
        }
        sync(agents);
    }

    /** Applies one agent list. Separate from run() so tests can feed agents without a manager. */
    public void sync(List<WazuhClient.Agent> agents) {
        if (agents.isEmpty()) return;
        if (!mode.isLive()) goLive(agents.get(0));
        tx.executeWithoutResult(s -> {
            for (WazuhClient.Agent a : agents) upsert(a);
        });
    }

    private void goLive(WazuhClient.Agent first) {
        long[] removed = new long[4];
        tx.executeWithoutResult(s -> {
            removed[0] = actions.count();
            removed[1] = blocked.count();
            removed[2] = alerts.count();
            actions.deleteAllInBatch();
            blocked.deleteAllInBatch();
            alerts.deleteAllInBatch();
            // Devices an admin entered by hand are real records, not demo data: keep them.
            var demo = devices.findAll().stream()
                    .filter(d -> !com.companyguard.service.DeviceAdminService.MANUAL.equals(d.getCollector())).toList();
            removed[3] = demo.size();
            devices.deleteAllInBatch(demo);
        });
        mode.setLive();
        String msg = String.format("First Wazuh agent enrolled (%s). Demo data removed: %d devices, %d alerts, %d response actions, %d blocked IPs. Portal is now LIVE.",
                first.name(), removed[3], removed[2], removed[0], removed[1]);
        audit.record("system", "DATA_MODE_LIVE", msg, true);
        log.info(msg);
    }

    private void upsert(WazuhClient.Agent a) {
        String name = a.name() == null ? "agent-" + a.id() : a.name();
        Device d = devices.findByWazuhAgentId(a.id())
                .or(() -> devices.findByHostnameIgnoreCase(name))
                .orElse(null);
        // Access was removed in the portal; this list is from before Wazuh finished deleting the agent.
        if (d != null && d.getStatus() == DeviceStatus.REMOVED && a.id().equals(d.getWazuhAgentId())) return;
        boolean isNew = d == null || d.getStatus() == DeviceStatus.REMOVED || d.getStatus() == DeviceStatus.UNMONITORED;
        String ip = a.ip() == null || a.ip().equalsIgnoreCase("any") ? "0.0.0.0" : a.ip();
        String os = clip(a.osName() == null ? "Unknown" : a.osName(), 60);
        if (d == null) {
            d = new Device(clip(name, 120), clip(ip, 45), os, category(a), "Wazuh agent");
            log.info("New device from Wazuh: {} (agent {})", name, a.id());
        } else {
            d.setHostname(clip(name, 120));
            d.setIpAddress(clip(ip, 45));
            d.setOs(os);
            d.setCategory(category(a));
            d.setCollector("Wazuh agent");
            if (d.getStatus() == DeviceStatus.REMOVED) d.setNote(null); // re-enrolled with a new token
        }
        d.setWazuhAgentId(a.id());
        if (a.version() != null) d.setAgentVersion(clip(a.version().replaceFirst("^v", ""), 20));
        // Isolation is a portal decision; Wazuh's view only decides active vs disconnected.
        if (d.getStatus() != DeviceStatus.ISOLATED) {
            d.setStatus("active".equalsIgnoreCase(a.status()) ? DeviceStatus.ACTIVE : DeviceStatus.DISCONNECTED);
        }
        Instant seen = parse(a.lastKeepAlive());
        if (seen != null) d.setLastSeen(seen);
        if (d.getNote() == null && a.groups() != null && !a.groups().isEmpty()) d.setNote("Wazuh group: " + String.join(", ", a.groups()));
        d = devices.save(d);
        if (isNew) enrollment.onEnrolled(d);
    }

    static DeviceCategory category(WazuhClient.Agent a) {
        String p = (a.osPlatform() == null ? "" : a.osPlatform()).toLowerCase(Locale.ROOT);
        String n = (a.osName() == null ? "" : a.osName()).toLowerCase(Locale.ROOT);
        if (n.contains("server")) return DeviceCategory.SERVER;
        if (p.equals("windows") || p.equals("darwin") || n.contains("macos")) return DeviceCategory.LAPTOP;
        return DeviceCategory.SERVER;
    }

    private static Instant parse(String s) {
        if (s == null || s.isBlank()) return null;
        try { return OffsetDateTime.parse(s).toInstant(); } catch (Exception e) { return null; }
    }

    private static String clip(String s, int n) {
        return s.length() > n ? s.substring(0, n) : s;
    }
}
