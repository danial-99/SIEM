package com.companyguard.domain;

import jakarta.persistence.*;
import java.time.Instant;

/** A search someone kept, like a Splunk saved search / report. Shared ones are visible to every analyst. */
@Entity
@Table(uniqueConstraints = @UniqueConstraint(name = "uk_saved_search_owner_name", columnNames = {"owner", "name"}))
public class SavedSearch {
    @Id @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false, length = 100)
    private String name;

    @Column(nullable = false, length = 2000)
    private String query;

    @Column(length = 40) private String earliest;
    @Column(length = 40) private String latest;

    @Column(nullable = false, length = 64)
    private String owner;

    private boolean shared;

    @Column(length = 300)
    private String description;

    @Column(nullable = false)
    private Instant createdAt = Instant.now();

    private Instant updatedAt;

    protected SavedSearch() {}

    public SavedSearch(String name, String query, String earliest, String latest, String owner, boolean shared, String description) {
        this.name = name;
        this.query = query;
        this.earliest = earliest;
        this.latest = latest;
        this.owner = owner;
        this.shared = shared;
        this.description = description;
    }

    public Long getId() { return id; }
    public String getName() { return name; }
    public String getQuery() { return query; }
    public void setQuery(String query) { this.query = query; }
    public String getEarliest() { return earliest; }
    public void setEarliest(String earliest) { this.earliest = earliest; }
    public String getLatest() { return latest; }
    public void setLatest(String latest) { this.latest = latest; }
    public String getOwner() { return owner; }
    public boolean isShared() { return shared; }
    public void setShared(boolean shared) { this.shared = shared; }
    public String getDescription() { return description; }
    public void setDescription(String description) { this.description = description; }
    public Instant getCreatedAt() { return createdAt; }
    public Instant getUpdatedAt() { return updatedAt; }
    public void setUpdatedAt(Instant updatedAt) { this.updatedAt = updatedAt; }
}
