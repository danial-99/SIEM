package com.companyguard.service;

import com.companyguard.domain.*;
import com.companyguard.repo.AlertRepository;
import com.companyguard.repo.BlockedIpRepository;
import com.companyguard.repo.DeviceRepository;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.*;
import java.time.temporal.ChronoUnit;
import java.util.*;
import java.util.stream.Collectors;

@Service
public class DashboardService {
    private static final List<AlertStatus> OPEN = List.of(AlertStatus.NEW, AlertStatus.ACKNOWLEDGED);

    private final AlertRepository alerts;
    private final DeviceRepository devices;
    private final BlockedIpRepository blocked;
    private final ZoneId zone;

    public DashboardService(AlertRepository alerts, DeviceRepository devices, BlockedIpRepository blocked) {
        this.alerts = alerts;
        this.devices = devices;
        this.blocked = blocked;
        this.zone = ZoneId.systemDefault();
    }

    public record DayCount(String day, Map<Severity, Long> counts) {}
    public record NamedCount(String name, long count) {}
    public record Summary(
            Map<Severity, Long> openBySeverity,
            long alertsLast24h,
            long devicesTotal, long devicesActive, long devicesDisconnected, long devicesIsolated,
            long blockedIps,
            List<DayCount> last7Days,
            List<NamedCount> bySource,
            List<NamedCount> topDevices,
            List<NamedCount> topTactics,
            List<Alert> recentCritical) {}

    @Transactional(readOnly = true)
    public Summary summary() {
        Map<Severity, Long> open = new EnumMap<>(Severity.class);
        for (Severity s : Severity.values()) open.put(s, alerts.countBySeverityAndStatusIn(s, OPEN));

        Instant now = Instant.now();
        LocalDate today = LocalDate.now(zone);
        Instant weekStart = today.minusDays(6).atStartOfDay(zone).toInstant();
        List<Alert> week = alerts.findByTimestampAfter(weekStart);

        Map<LocalDate, Map<Severity, Long>> perDay = new TreeMap<>();
        for (int i = 6; i >= 0; i--) {
            Map<Severity, Long> m = new EnumMap<>(Severity.class);
            for (Severity s : Severity.values()) m.put(s, 0L);
            perDay.put(today.minusDays(i), m);
        }
        for (Alert a : week) {
            Map<Severity, Long> m = perDay.get(LocalDate.ofInstant(a.getTimestamp(), zone));
            if (m != null) m.merge(a.getSeverity(), 1L, Long::sum);
        }
        List<DayCount> days = perDay.entrySet().stream()
                .map(e -> new DayCount(e.getKey().toString(), e.getValue())).toList();

        return new Summary(
                open,
                alerts.countByTimestampAfter(now.minus(24, ChronoUnit.HOURS)),
                devices.count(),
                devices.countByStatus(DeviceStatus.ACTIVE),
                devices.countByStatus(DeviceStatus.DISCONNECTED),
                devices.countByStatus(DeviceStatus.ISOLATED),
                blocked.countByActiveTrue(),
                days,
                top(week, Alert::getSource, 10),
                top(week.stream().filter(a -> a.getDevice() != null).toList(), a -> a.getDevice().getHostname(), 6),
                top(week.stream().filter(a -> a.getMitreTactic() != null).toList(), Alert::getMitreTactic, 6),
                alerts.findTop8BySeverityInAndStatusInOrderByTimestampDesc(List.of(Severity.CRITICAL, Severity.HIGH), OPEN));
    }

    private static List<NamedCount> top(List<Alert> list, java.util.function.Function<Alert, String> key, int n) {
        return list.stream().collect(Collectors.groupingBy(key, Collectors.counting()))
                .entrySet().stream()
                .sorted(Map.Entry.<String, Long>comparingByValue().reversed())
                .limit(n)
                .map(e -> new NamedCount(e.getKey(), e.getValue()))
                .toList();
    }
}
