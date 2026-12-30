package com.companyguard.web;

import com.companyguard.domain.AlertStatus;
import com.companyguard.domain.Severity;
import com.companyguard.service.AlertService;
import com.companyguard.web.Dtos.*;
import jakarta.validation.Valid;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.List;

@RestController
@RequestMapping("/api/alerts")
public class AlertController {
    private final AlertService alerts;

    public AlertController(AlertService alerts) {
        this.alerts = alerts;
    }

    @GetMapping
    public PageDto<AlertDto> search(@RequestParam(required = false) List<Severity> severity,
                                    @RequestParam(required = false) List<AlertStatus> status,
                                    @RequestParam(required = false) String source,
                                    @RequestParam(required = false) Long deviceId,
                                    @RequestParam(required = false) String q,
                                    @RequestParam(required = false) Integer hours,
                                    @RequestParam(defaultValue = "0") int page,
                                    @RequestParam(defaultValue = "50") int size) {
        Instant from = hours == null ? null : Instant.now().minus(Math.max(1, hours), ChronoUnit.HOURS);
        var f = new AlertService.Filter(severity, status, source, deviceId, q, from);
        return PageDto.of(alerts.search(f, page, size), AlertDto::of);
    }

    @GetMapping("/{id}")
    public AlertDto get(@PathVariable Long id) {
        return AlertDto.of(alerts.get(id));
    }

    @PatchMapping("/{id}")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public AlertDto update(Authentication a, @PathVariable Long id, @Valid @RequestBody UpdateAlertRequest req) {
        return AlertDto.of(alerts.update(a.getName(), id, req.status(), req.notes(), req.assignee()));
    }
}
