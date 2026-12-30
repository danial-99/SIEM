package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** Append-only record of who did what in the portal. */
@Entity
@Table(indexes = @Index(name = "idx_audit_ts", columnList = "timestamp"))
public class AuditEntry {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant timestamp = Instant.now();

    @Column(nullable = false, length = 64)
    private String username;

    @Column(nullable = false, length = 40)
    private String action;

    @Column(length = 1000)
    private String details;

    @Column(length = 45)
    private String clientIp;

    private boolean success = true;

    protected AuditEntry() {}

    public AuditEntry(String username, String action, String details, String clientIp, boolean success) {
        this.username = username;
        this.action = action;
        this.details = details;
        this.clientIp = clientIp;
        this.success = success;
    }

    public Long getId() { return id; }
    public Instant getTimestamp() { return timestamp; }
    public String getUsername() { return username; }
    public String getAction() { return action; }
    public String getDetails() { return details; }
    public String getClientIp() { return clientIp; }
    public boolean isSuccess() { return success; }
}
