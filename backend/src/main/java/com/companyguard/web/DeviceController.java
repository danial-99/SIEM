package com.companyguard.web;

import com.companyguard.domain.AlertStatus;
import com.companyguard.repo.AlertRepository;
import com.companyguard.repo.DeviceRepository;
import com.companyguard.service.ApiException;
import com.companyguard.service.ResponseService;
import com.companyguard.web.Dtos.*;
import jakarta.validation.Valid;
import org.springframework.data.domain.Sort;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.*;

import java.util.List;

@RestController
@RequestMapping("/api/devices")
public class DeviceController {
    private static final List<AlertStatus> OPEN = List.of(AlertStatus.NEW, AlertStatus.ACKNOWLEDGED);
    private final DeviceRepository devices;
    private final AlertRepository alerts;
    private final ResponseService response;

    public DeviceController(DeviceRepository devices, AlertRepository alerts, ResponseService response) {
        this.devices = devices;
        this.alerts = alerts;
        this.response = response;
    }

    @GetMapping
    public List<DeviceDto> list() {
        return devices.findAll(Sort.by("category", "hostname")).stream()
                .map(d -> DeviceDto.of(d, alerts.countByDeviceIdAndStatusIn(d.getId(), OPEN)))
                .toList();
    }

    @GetMapping("/{id}")
    public DeviceDto get(@PathVariable Long id) {
        var d = devices.findById(id).orElseThrow(() -> ApiException.notFound("Device"));
        return DeviceDto.of(d, alerts.countByDeviceIdAndStatusIn(id, OPEN));
    }

    @PostMapping("/{id}/isolate")
    @PreAuthorize("hasRole('ADMIN')")
    public ActionDto isolate(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.isolate(a.getName(), id, req.reason(), req.alertId()));
    }

    @PostMapping("/{id}/unisolate")
    @PreAuthorize("hasRole('ADMIN')")
    public ActionDto unisolate(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.unisolate(a.getName(), id, req.reason()));
    }

    @PostMapping("/{id}/scan")
    @PreAuthorize("hasAnyRole('ADMIN','ANALYST')")
    public ActionDto scan(Authentication a, @PathVariable Long id, @Valid @RequestBody ActionRequest req) {
        return ActionDto.of(response.scan(a.getName(), id, req.reason(), req.alertId()));
    }
}
