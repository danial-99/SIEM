package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
public class BlockedIp {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 45)
    private String ip;

    @Column(nullable = false, length = 300)
    private String reason;

    @Column(nullable = false, length = 64)
    private String blockedBy;

    /** Which enforcement point applies the block, e.g. "pfSense", "FortiGate". */
    @Column(length = 40)
    private String enforcedOn;

    private boolean active = true;
    private Instant createdAt = Instant.now();
    private Instant removedAt;
    @Column(length = 64) private String removedBy;

    protected BlockedIp() {}

    public BlockedIp(String ip, String reason, String blockedBy, String enforcedOn) {
        this.ip = ip;
        this.reason = reason;
        this.blockedBy = blockedBy;
        this.enforcedOn = enforcedOn;
    }

    public Long getId() { return id; }
    public String getIp() { return ip; }
    public String getReason() { return reason; }
    public String getBlockedBy() { return blockedBy; }
    public String getEnforcedOn() { return enforcedOn; }
    public boolean isActive() { return active; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getRemovedAt() { return removedAt; }
    public String getRemovedBy() { return removedBy; }

    public void remove(String by) {
        this.active = false;
        this.removedAt = Instant.now();
        this.removedBy = by;
    }
}
