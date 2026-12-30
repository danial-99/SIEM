package com.companyguard.service;

import com.companyguard.domain.Alert;
import com.companyguard.domain.AlertStatus;
import com.companyguard.domain.Severity;
import com.companyguard.repo.AlertRepository;
import jakarta.persistence.criteria.Predicate;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Sort;
import org.springframework.data.jpa.domain.Specification;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

@Service
public class AlertService {
    private final AlertRepository alerts;
    private final AuditService audit;

    public AlertService(AlertRepository alerts, AuditService audit) {
        this.alerts = alerts;
        this.audit = audit;
    }

    public record Filter(List<Severity> severities, List<AlertStatus> statuses, String source,
                         Long deviceId, String q, Instant from) {}

    public Page<Alert> search(Filter f, int page, int size) {
        Specification<Alert> spec = (root, query, cb) -> {
            List<Predicate> p = new ArrayList<>();
            if (f.severities() != null && !f.severities().isEmpty()) p.add(root.get("severity").in(f.severities()));
            if (f.statuses() != null && !f.statuses().isEmpty()) p.add(root.get("status").in(f.statuses()));
            if (f.source() != null && !f.source().isBlank()) p.add(cb.equal(root.get("source"), f.source().toUpperCase()));
            if (f.deviceId() != null) p.add(cb.equal(root.get("device").get("id"), f.deviceId()));
            if (f.from() != null) p.add(cb.greaterThanOrEqualTo(root.get("timestamp"), f.from()));
            if (f.q() != null && !f.q().isBlank()) {
                String like = "%" + f.q().trim().toLowerCase().replace("%", "\\%").replace("_", "\\_") + "%";
                p.add(cb.or(
                        cb.like(cb.lower(root.get("title")), like, '\\'),
                        cb.like(cb.lower(root.get("ruleId")), like, '\\'),
                        cb.like(cb.lower(root.get("sourceIp")), like, '\\'),
                        cb.like(cb.lower(root.get("device").get("hostname")), like, '\\')));
            }
            return cb.and(p.toArray(Predicate[]::new));
        };
        PageRequest pr = PageRequest.of(Math.max(page, 0), Math.min(Math.max(size, 1), 200),
                Sort.by(Sort.Direction.DESC, "timestamp"));
        return alerts.findAll(spec, pr);
    }

    public Alert get(Long id) {
        return alerts.findById(id).orElseThrow(() -> ApiException.notFound("Alert"));
    }

    @Transactional
    public Alert update(String actor, Long id, AlertStatus status, String notes, String assignee) {
        Alert a = get(id);
        StringBuilder change = new StringBuilder("#" + id);
        if (status != null && status != a.getStatus()) {
            change.append(" status ").append(a.getStatus()).append("->").append(status);
            a.setStatus(status);
            if (a.getAssignee() == null) a.setAssignee(actor);
        }
        if (notes != null) {
            a.setNotes(notes.length() > 2000 ? notes.substring(0, 2000) : notes);
            change.append(" notes updated");
        }
        if (assignee != null) {
            a.setAssignee(assignee.isBlank() ? null : assignee.trim());
            change.append(" assignee=").append(assignee);
        }
        a.setUpdatedAt(Instant.now());
        audit.record(actor, "ALERT_UPDATED", change.toString(), true);
        return alerts.save(a);
    }
}
