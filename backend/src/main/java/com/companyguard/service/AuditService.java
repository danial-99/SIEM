package com.companyguard.service;

import com.companyguard.domain.AuditEntry;
import com.companyguard.repo.AuditEntryRepository;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

@Service
public class AuditService {
    private final AuditEntryRepository repo;

    public AuditService(AuditEntryRepository repo) {
        this.repo = repo;
    }

    /** Written in its own transaction so failed attempts are recorded even when the caller rolls back. */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void record(String username, String action, String details, boolean success) {
        String d = details == null ? null : details.length() > 1000 ? details.substring(0, 1000) : details;
        repo.save(new AuditEntry(username == null ? "anonymous" : username, action, d, clientIp(), success));
    }

    private static String clientIp() {
        if (RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attrs) {
            HttpServletRequest req = attrs.getRequest();
            return req.getRemoteAddr();
        }
        return "system";
    }
}
