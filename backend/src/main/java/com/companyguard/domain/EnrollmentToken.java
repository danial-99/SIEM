package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

/**
 * Who asked for which device to be enrolled, and what happened to that token. The token text itself is
 * never stored: Wazuh shows it once, the admin hands it over, and only the Wazuh token id is kept.
 */
@Entity
@Table(indexes = @Index(name = "idx_enroll_token_id", columnList = "tokenId", unique = true))
public class EnrollmentToken {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 64) private String tokenId;
    @Column(nullable = false, length = 64) private String deviceName;
    /** WINDOWS, MACOS, LINUX_RPM, LINUX_DEB */
    @Column(nullable = false, length = 16) private String platform;
    /** The person who uses the device, e.g. "Ali Khan (ali.khan)". */
    @Column(length = 80) private String owner;
    @Column(length = 200) private String note;
    @Column(nullable = false, length = 253) private String address;
    @Column(nullable = false, length = 64) private String createdBy;
    @Column(nullable = false) private Instant createdAt = Instant.now();
    private Instant expiresAt;
    private long maxUses;

    @Column(length = 10) private String agentId;
    private Instant enrolledAt;

    private Instant revokedAt;
    @Column(length = 64) private String revokedBy;
    @Column(length = 300) private String revokeReason;

    protected EnrollmentToken() {}

    public EnrollmentToken(String tokenId, String deviceName, String platform, String owner, String note,
                           String address, String createdBy, Instant expiresAt, long maxUses) {
        this.tokenId = tokenId;
        this.deviceName = deviceName;
        this.platform = platform;
        this.owner = owner;
        this.note = note;
        this.address = address;
        this.createdBy = createdBy;
        this.expiresAt = expiresAt;
        this.maxUses = maxUses;
    }

    public Long getId() { return id; }
    public String getTokenId() { return tokenId; }
    public String getDeviceName() { return deviceName; }
    public String getPlatform() { return platform; }
    public String getOwner() { return owner; }
    public String getNote() { return note; }
    public String getAddress() { return address; }
    public String getCreatedBy() { return createdBy; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getExpiresAt() { return expiresAt; }
    public long getMaxUses() { return maxUses; }
    public String getAgentId() { return agentId; }
    public Instant getEnrolledAt() { return enrolledAt; }
    public void markEnrolled(String agentId) { this.agentId = agentId; this.enrolledAt = Instant.now(); }
    public Instant getRevokedAt() { return revokedAt; }
    public String getRevokedBy() { return revokedBy; }
    public String getRevokeReason() { return revokeReason; }
    public void revoke(String by, String reason) {
        if (revokedAt == null) { this.revokedAt = Instant.now(); this.revokedBy = by; this.revokeReason = reason; }
    }
}
