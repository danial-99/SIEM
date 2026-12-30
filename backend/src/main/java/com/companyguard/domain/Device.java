package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
public class Device {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, unique = true, length = 120)
    private String hostname;

    @Column(nullable = false, length = 45)
    private String ipAddress;

    @Column(nullable = false, length = 60)
    private String os;

    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16)
    private DeviceCategory category;

    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16)
    private DeviceStatus status = DeviceStatus.ACTIVE;

    /** How data arrives: "Wazuh agent", "Syslog", ... */
    @Column(length = 40)
    private String collector;

    @Column(length = 20)
    private String agentVersion;

    /** Wazuh agent id (e.g. "003"). Used when the portal is wired to a real manager. */
    @Column(length = 10)
    private String wazuhAgentId;

    @Column(length = 80)
    private String owner;

    @Column(length = 80)
    private String location;

    /** Critical infrastructure (SIEM, firewalls, hypervisors) that must never be isolated from the portal. */
    private boolean protectedAsset;

    /** Free-text warning shown in the UI, e.g. "OS end-of-life". */
    @Column(length = 200)
    private String note;

    private Instant lastSeen = Instant.now();

    protected Device() {}

    public Device(String hostname, String ipAddress, String os, DeviceCategory category, String collector) {
        this.hostname = hostname;
        this.ipAddress = ipAddress;
        this.os = os;
        this.category = category;
        this.collector = collector;
    }

    public Long getId() { return id; }
    public String getHostname() { return hostname; }
    public String getIpAddress() { return ipAddress; }
    public String getOs() { return os; }
    public DeviceCategory getCategory() { return category; }
    public DeviceStatus getStatus() { return status; }
    public void setStatus(DeviceStatus status) { this.status = status; }
    public String getCollector() { return collector; }
    public String getAgentVersion() { return agentVersion; }
    public void setAgentVersion(String agentVersion) { this.agentVersion = agentVersion; }
    public String getWazuhAgentId() { return wazuhAgentId; }
    public void setWazuhAgentId(String wazuhAgentId) { this.wazuhAgentId = wazuhAgentId; }
    public String getOwner() { return owner; }
    public void setOwner(String owner) { this.owner = owner; }
    public String getLocation() { return location; }
    public void setLocation(String location) { this.location = location; }
    public boolean isProtectedAsset() { return protectedAsset; }
    public void setProtectedAsset(boolean protectedAsset) { this.protectedAsset = protectedAsset; }
    public String getNote() { return note; }
    public void setNote(String note) { this.note = note; }
    public Instant getLastSeen() { return lastSeen; }
    public void setLastSeen(Instant lastSeen) { this.lastSeen = lastSeen; }
}
