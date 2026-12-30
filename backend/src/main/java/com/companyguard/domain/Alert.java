package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

@Entity
@Table(indexes = {
        @Index(name = "idx_alert_ts", columnList = "timestamp"),
        @Index(name = "idx_alert_sev_status", columnList = "severity,status"),
        @Index(name = "idx_alert_external", columnList = "externalId", unique = true)
})
public class Alert {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private Instant timestamp;

    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16)
    private Severity severity;

    /** Wazuh rule id and level (0-15). */
    @Column(length = 20)
    private String ruleId;
    private int ruleLevel;

    @Column(nullable = false, length = 200)
    private String title;

    @Column(length = 1000)
    private String description;

    /** WAZUH, SURICATA, ZEEK, FORTIGATE, ASA, PFSENSE */
    @Column(nullable = false, length = 20)
    private String source;

    @ManyToOne(fetch = FetchType.EAGER)
    private Device device;

    @Column(length = 45) private String sourceIp;
    @Column(length = 45) private String destIp;
    @Column(length = 60) private String mitreTactic;
    @Column(length = 20) private String mitreTechnique;

    @Enumerated(EnumType.STRING) @Column(nullable = false, length = 16)
    private AlertStatus status = AlertStatus.NEW;

    /** Wazuh event id of the finding this alert came from; stops the importer creating duplicates. */
    @Column(length = 64) private String externalId;
    /** Full Wazuh 5 rule id (a UUID); ruleId keeps a short form for display. */
    @Column(length = 64) private String ruleRef;

    @Column(length = 64) private String assignee;
    @Column(length = 2000) private String notes;
    private Instant updatedAt;

    protected Alert() {}

    public Alert(Instant timestamp, int ruleLevel, String ruleId, String title, String source, Device device) {
        this.timestamp = timestamp;
        this.ruleLevel = ruleLevel;
        this.severity = Severity.fromWazuhLevel(ruleLevel);
        this.ruleId = ruleId;
        this.title = title;
        this.source = source;
        this.device = device;
    }

    public Long getId() { return id; }
    public Instant getTimestamp() { return timestamp; }
    public Severity getSeverity() { return severity; }
    public String getRuleId() { return ruleId; }
    public int getRuleLevel() { return ruleLevel; }
    public String getTitle() { return title; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public String getSource() { return source; }
    public Device getDevice() { return device; }
    public String getSourceIp() { return sourceIp; }
    public void setSourceIp(String sourceIp) { this.sourceIp = sourceIp; }
    public String getDestIp() { return destIp; }
    public void setDestIp(String destIp) { this.destIp = destIp; }
    public String getMitreTactic() { return mitreTactic; }
    public void setMitreTactic(String mitreTactic) { this.mitreTactic = mitreTactic; }
    public String getMitreTechnique() { return mitreTechnique; }
    public void setMitreTechnique(String mitreTechnique) { this.mitreTechnique = mitreTechnique; }
    public AlertStatus getStatus() { return status; }
    public void setStatus(AlertStatus status) { this.status = status; }
    public String getExternalId() { return externalId; }
    public void setExternalId(String externalId) { this.externalId = externalId; }
    public String getRuleRef() { return ruleRef; }
    public void setRuleRef(String ruleRef) { this.ruleRef = ruleRef; }
    public String getAssignee() { return assignee; }
    public void setAssignee(String assignee) { this.assignee = assignee; }
    public String getNotes() { return notes; }
    public void setNotes(String notes) { this.notes = notes; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
