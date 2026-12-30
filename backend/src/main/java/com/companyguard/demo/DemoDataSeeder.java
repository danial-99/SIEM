package com.companyguard.demo;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.*;
import com.companyguard.repo.AlertRepository;
import com.companyguard.repo.DeviceRepository;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * Fills an empty database with the 35 planned devices (7 OS x 5), the network gear,
 * and a week of alerts. Optionally keeps adding live alerts so the dashboard moves.
 * Disabled with cg.demo.enabled=false once real Wazuh data flows in.
 */
@Component
@Order(2)
public class DemoDataSeeder implements ApplicationRunner {
    private static final Logger log = LoggerFactory.getLogger(DemoDataSeeder.class);
    private static final int ALERTS_PER_DAY = 55;

    private final DeviceRepository devices;
    private final AlertRepository alerts;
    private final CgProperties props;
    private final com.companyguard.service.DataMode mode;
    private final Random random = new Random(42);
    private final int totalWeight = AlertTemplates.ALL.stream().mapToInt(AlertTemplates.T::weight).sum();

    public DemoDataSeeder(DeviceRepository devices, AlertRepository alerts, CgProperties props,
                          com.companyguard.service.DataMode mode) {
        this.devices = devices;
        this.alerts = alerts;
        this.props = props;
        this.mode = mode;
    }

    @Override
    @Transactional
    public void run(ApplicationArguments args) {
        // Once a real agent has enrolled (LIVE), never seed demo data again, even into an empty database.
        if (!props.getDemo().isEnabled() || mode.isLive() || devices.count() > 0) return;
        List<Device> all = seedDevices();
        Instant now = Instant.now();
        List<Alert> batch = new ArrayList<>();
        for (int i = 0; i < ALERTS_PER_DAY * 7; i++) {
            Instant ts = now.minusSeconds((long) (random.nextDouble() * Duration.ofDays(7).toSeconds()));
            Alert a = randomAlert(all, ts);
            if (a == null) continue;
            // Older alerts are mostly handled already.
            if (Duration.between(ts, now).toHours() > 36) {
                int r = random.nextInt(10);
                a.setStatus(r < 7 ? AlertStatus.RESOLVED : r < 9 ? AlertStatus.FALSE_POSITIVE : AlertStatus.ACKNOWLEDGED);
                a.setAssignee("analyst");
            }
            batch.add(a);
        }
        alerts.saveAll(batch);
        log.info("Demo data: {} devices, {} alerts", all.size(), batch.size());
    }

    @Scheduled(initialDelay = 30, fixedDelayString = "${cg.demo.live-alert-interval-seconds:20}", timeUnit = TimeUnit.SECONDS)
    @Transactional
    public void liveAlert() {
        if (!props.getDemo().isEnabled() || !props.getDemo().isLiveAlerts() || mode.isLive()) return;
        List<Device> all = devices.findAll();
        if (all.isEmpty()) return;
        Alert a = randomAlert(all, Instant.now());
        if (a != null) alerts.save(a);
        // Keep "last seen" fresh for connected agents.
        for (Device d : all) {
            if (d.getStatus() != DeviceStatus.DISCONNECTED) d.setLastSeen(Instant.now());
        }
    }

    private Alert randomAlert(List<Device> all, Instant ts) {
        AlertTemplates.T t = pickTemplate();
        List<Device> candidates = all.stream()
                .filter(d -> d.getStatus() != DeviceStatus.DISCONNECTED || t.ruleId().equals("504"))
                .filter(d -> AlertTemplates.fits(t.target(), d.getCategory(), d.getOs(), d.getHostname()))
                .toList();
        if (candidates.isEmpty()) return null;
        Device d = candidates.get(random.nextInt(candidates.size()));
        Alert a = new Alert(ts, t.level(), t.ruleId(), t.title(), t.source(), d);
        a.setDescription(t.description());
        a.setMitreTactic(t.tactic());
        a.setMitreTechnique(t.technique());
        if (t.externalSource()) {
            a.setSourceIp(externalIp());
            a.setDestIp(d.getCategory() == DeviceCategory.FIREWALL || d.getCategory() == DeviceCategory.SIEM
                    ? randomInternalIp(all) : d.getIpAddress());
        } else {
            a.setSourceIp(d.getIpAddress());
        }
        if (t.ruleId().equals("86602")) { // C2 beacon: internal host talking out
            a.setSourceIp(randomInternalIp(all));
            a.setDestIp(externalIp());
        }
        return a;
    }

    private AlertTemplates.T pickTemplate() {
        int r = random.nextInt(totalWeight);
        for (AlertTemplates.T t : AlertTemplates.ALL) {
            r -= t.weight();
            if (r < 0) return t;
        }
        return AlertTemplates.ALL.get(0);
    }

    /** Documentation-only ranges (RFC 5737), so demo data never points at a real host. */
    private String externalIp() {
        String[] nets = {"203.0.113.", "198.51.100.", "192.0.2."};
        // A few "repeat offenders" make the top-attackers view realistic.
        if (random.nextInt(3) == 0) return "203.0.113." + (10 + random.nextInt(4));
        return nets[random.nextInt(nets.length)] + (1 + random.nextInt(254));
    }

    private String randomInternalIp(List<Device> all) {
        List<Device> endpoints = all.stream().filter(d -> d.getCategory() == DeviceCategory.LAPTOP).toList();
        return endpoints.get(random.nextInt(endpoints.size())).getIpAddress();
    }

    private List<Device> seedDevices() {
        List<Device> list = new ArrayList<>();
        int[] agentId = {1};
        String[] people = {"Ali", "Sara", "Usman", "Ayesha", "Hamza", "Fatima", "Bilal", "Zainab", "Omar", "Hina"};

        // 7 operating systems x 5 devices = 35 (Phase 1 design).
        addGroup(list, agentId, "lt-win", new String[]{"Windows 11 Pro 24H2"}, DeviceCategory.LAPTOP, "10.10.10.", 11, "5.0.0", "Office", people, null);
        addGroup(list, agentId, "mbp", new String[]{"macOS 15 Sequoia"}, DeviceCategory.LAPTOP, "10.10.10.", 31, "5.0.0", "Office", people, null);
        addGroup(list, agentId, "ubu", new String[]{"Ubuntu 24.04 LTS"}, DeviceCategory.SERVER, "10.10.30.", 11, "5.0.0", "Proxmox", null, null);
        addGroup(list, agentId, "rhel", new String[]{"Red Hat Enterprise Linux 7.9", "Red Hat Enterprise Linux 8.10",
                "Red Hat Enterprise Linux 9.6", "Red Hat Enterprise Linux 9.6", "Red Hat Enterprise Linux 10.0"}, DeviceCategory.SERVER, "10.10.30.", 31, "5.0.0", "Xen", null, null);
        addGroup(list, agentId, "cos7", new String[]{"CentOS 7.9"}, DeviceCategory.SERVER, "10.10.30.", 51, "4.14.1", "Xen", null,
                "CentOS 7 is EOL (June 2024): no security updates. Migrate to Rocky or Alma Linux.");
        addGroup(list, agentId, "cos8", new String[]{"CentOS Linux 8.5"}, DeviceCategory.SERVER, "10.10.30.", 71, "4.14.1", "OVH", null,
                "CentOS 8 is EOL (Dec 2021). Wazuh 5.0 support unconfirmed; running the 4.14 agent.");
        addGroup(list, agentId, "cos9", new String[]{"CentOS Stream 9"}, DeviceCategory.SERVER, "10.10.30.", 91, "5.0.0", "OVH", null,
                "CentOS Stream 9 support ends around May 2027. Plan a migration.");

        // Two laptops currently offline.
        list.get(3).setStatus(DeviceStatus.DISCONNECTED);
        list.get(3).setLastSeen(Instant.now().minus(Duration.ofHours(19)));
        list.get(8).setStatus(DeviceStatus.DISCONNECTED);
        list.get(8).setLastSeen(Instant.now().minus(Duration.ofDays(3)));

        // Network and SIEM infrastructure: logs via syslog, never isolatable or blockable.
        list.add(infra("fw-fortigate-01", "10.10.0.1", "FortiOS 7.6", DeviceCategory.FIREWALL, "Syslog", "Internet edge firewall"));
        list.add(infra("fw-asa-01", "10.10.0.2", "Cisco ASA 9.22", DeviceCategory.FIREWALL, "Syslog", "VPN / branch firewall"));
        list.add(infra("fw-pfsense-01", "10.10.0.3", "pfSense CE 2.8 + Suricata", DeviceCategory.FIREWALL, "Syslog + Suricata", "Only sees traffic that passes through pfSense"));
        list.add(infra("rtr-cisco-01", "10.10.0.254", "Cisco IOS XE 17", DeviceCategory.NETWORK, "Syslog + NetFlow", null));
        list.add(infra("sw-core-01", "10.10.0.10", "Cisco IOS 15.2", DeviceCategory.NETWORK, "Syslog", "Check whether the switch supports a mirror (SPAN) port"));
        list.add(infra("sensor-zeek-01", "10.10.20.8", "Zeek 7 on Ubuntu 24.04", DeviceCategory.SIEM, "Zeek logs", "VM traffic via Proxmox virtual mirror"));
        list.add(infra("wazuh-manager", "10.10.20.5", "Wazuh 5.0.0 (all-in-one)", DeviceCategory.SIEM, "Local", "The SIEM itself: isolation not allowed"));
        list.add(infra("pve-01", "10.10.20.2", "Proxmox VE 9", DeviceCategory.SERVER, "Wazuh agent", "Hypervisor: isolation not allowed"));
        list.get(list.size() - 1).setWazuhAgentId(String.format("%03d", agentId[0]++));
        list.get(list.size() - 1).setAgentVersion("5.0.0");

        return devices.saveAll(list);
    }

    private void addGroup(List<Device> list, int[] agentId, String prefix, String[] os, DeviceCategory cat,
                          String net, int startHost, String agentVersion, String location, String[] people, String note) {
        for (int i = 1; i <= 5; i++) {
            Device d = new Device(String.format("%s-%02d", prefix, i), net + (startHost + i - 1), os[(i - 1) % os.length], cat, "Wazuh agent");
            d.setWazuhAgentId(String.format("%03d", agentId[0]++));
            d.setAgentVersion(agentVersion);
            d.setLocation(location);
            d.setNote(note);
            if (people != null) d.setOwner(people[(list.size()) % people.length]);
            else d.setOwner("IT");
            list.add(d);
        }
    }

    private static Device infra(String host, String ip, String os, DeviceCategory cat, String collector, String note) {
        Device d = new Device(host, ip, os, cat, collector);
        d.setProtectedAsset(true);
        d.setOwner("IT");
        d.setLocation("Office rack");
        d.setNote(note);
        return d;
    }
}
