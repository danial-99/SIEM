package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** A response action requested from the portal (isolate, block IP, scan). */
@Entity
public class ResponseAction {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16)
    private ActionType type;

    /** Hostname or IP the action targets. */
    @Column(nullable = false, length = 120)
    private String target;

    private Long deviceId;
    private Long alertId;

    @Column(nullable = false, length = 64)
    private String requestedBy;

    @Column(nullable = false, length = 300)
    private String reason;

    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16)
    private ActionStatus status = ActionStatus.PENDING;

    /** DEMO (simulated) or LIVE (sent to Wazuh / firewall). */
    @Column(nullable = false, length = 8)
    private String mode;

    @Column(length = 500)
    private String resultMessage;

    private Instant createdAt = Instant.now();
    private Instant completedAt;

    protected ResponseAction() {}

    public ResponseAction(ActionType type, String target, String requestedBy, String reason, String mode) {
        this.type = type;
        this.target = target;
        this.requestedBy = requestedBy;
        this.reason = reason;
        this.mode = mode;
    }

    public Long getId() { return id; }
    public ActionType getType() { return type; }
    public String getTarget() { return target; }
    public Long getDeviceId() { return deviceId; }
    public void setDeviceId(Long deviceId) { this.deviceId = deviceId; }
    public Long getAlertId() { return alertId; }
    public void setAlertId(Long alertId) { this.alertId = alertId; }
    public String getRequestedBy() { return requestedBy; }
    public String getReason() { return reason; }
    public ActionStatus getStatus() { return status; }
    public String getMode() { return mode; }
    public String getResultMessage() { return resultMessage; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getCompletedAt() { return completedAt; }

    public void finish(ActionStatus status, String message) {
        this.status = status;
        this.resultMessage = message;
        this.completedAt = Instant.now();
    }
}
