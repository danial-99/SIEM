package com.companyguard.demo;

import com.companyguard.domain.DeviceCategory;

import java.util.List;

/** Realistic alert shapes based on Wazuh rules and Suricata / Zeek / firewall decoders. */
final class AlertTemplates {
    private AlertTemplates() {}

    enum Target { WINDOWS, LINUX, MAC, ANY_AGENT, FORTIGATE, ASA, PFSENSE, ZEEK }

    record T(String source, String ruleId, int level, String title, String description,
             String tactic, String technique, Target target, boolean externalSource, int weight) {}

    static final List<T> ALL = List.of(
        // Authentication
        new T("WAZUH", "5710", 5, "sshd: Login attempt with non-existent user",
              "SSH login attempt with a user that does not exist.", "Initial Access", "T1078", Target.LINUX, true, 14),
        new T("WAZUH", "5712", 10, "sshd: Brute force trying to get access to the system",
              "Many failed SSH logins from one IP in a short time.", "Credential Access", "T1110", Target.LINUX, true, 5),
        new T("WAZUH", "60122", 5, "Windows: Logon failure - unknown user or bad password",
              "Windows logon failed (Event 4625).", "Credential Access", "T1110", Target.WINDOWS, false, 14),
        new T("WAZUH", "60204", 10, "Windows: Multiple logon failures",
              "Repeated logon failures on one account. Possible password guessing.", "Credential Access", "T1110", Target.WINDOWS, false, 4),
        new T("WAZUH", "5402", 3, "sudo: Successful sudo to ROOT executed",
              "A user ran a command as root.", "Privilege Escalation", "T1548.003", Target.LINUX, false, 10),
        // Endpoint behaviour
        new T("WAZUH", "92057", 12, "Sysmon: PowerShell executed with encoded command",
              "PowerShell ran with -EncodedCommand, a technique malware often uses.", "Execution", "T1059.001", Target.WINDOWS, false, 2),
        new T("WAZUH", "92900", 15, "Sysmon: Mimikatz credential dumping activity detected",
              "Attempt to read LSASS memory. Consider isolating the device immediately.", "Credential Access", "T1003.001", Target.WINDOWS, false, 1),
        new T("WAZUH", "61138", 5, "Windows: New service installed",
              "Naya Windows service bana (Event 7045).", "Persistence", "T1543.003", Target.WINDOWS, false, 5),
        new T("WAZUH", "87105", 12, "VirusTotal: Alert - file flagged as malicious",
              "File integrity monitoring found a new file that VirusTotal flags as malicious (an EICAR test triggers this too).", "Execution", "T1204.002", Target.ANY_AGENT, false, 1),
        new T("WAZUH", "550", 7, "Integrity checksum changed",
              "The hash of a monitored file changed (FIM).", "Impact", "T1565.001", Target.ANY_AGENT, false, 9),
        new T("WAZUH", "554", 5, "File added to the system",
              "A new file appeared in a monitored directory (FIM).", null, null, Target.ANY_AGENT, false, 8),
        new T("WAZUH", "510", 7, "Rootcheck: Host-based anomaly detection event",
              "Rootcheck found an anomaly on the system.", "Defense Evasion", "T1014", Target.LINUX, false, 2),
        new T("WAZUH", "23505", 10, "Vulnerability detected: High severity CVE in installed package",
              "High severity CVE in an installed package. Update it.", null, null, Target.ANY_AGENT, false, 6),
        new T("WAZUH", "23506", 13, "Vulnerability detected: Critical CVE in installed package",
              "Critical CVE in an installed package. Patch immediately.", null, null, Target.ANY_AGENT, false, 1),
        new T("WAZUH", "75100", 6, "macOS: Gatekeeper blocked an unsigned application",
              "macOS blocked an unsigned application from running.", "Execution", "T1204.002", Target.MAC, false, 3),
        new T("WAZUH", "504", 3, "Wazuh agent disconnected",
              "The agent lost contact with the manager. The laptop may be off, or the agent was stopped.", "Defense Evasion", "T1562.001", Target.ANY_AGENT, false, 4),
        // Network: Suricata on pfSense
        new T("SURICATA", "86601", 8, "Suricata: ET SCAN Nmap Scripting Engine User-Agent Detected",
              "Port/service scanning from outside.", "Discovery", "T1046", Target.PFSENSE, true, 6),
        new T("SURICATA", "86602", 13, "Suricata: ET MALWARE Possible Cobalt Strike Beacon",
              "An internal device appears to be talking to an external command-and-control server.", "Command and Control", "T1071.001", Target.PFSENSE, true, 1),
        new T("SURICATA", "86603", 10, "Suricata: ET POLICY Possible outbound SSH on non-standard port",
              "Outbound SSH on an unusual port.", "Command and Control", "T1571", Target.PFSENSE, true, 2),
        // Zeek sensor
        new T("ZEEK", "88001", 10, "Zeek: Possible DNS tunneling (very long query names)",
              "Very long DNS queries can indicate data being sent out.", "Exfiltration", "T1048.003", Target.ZEEK, true, 2),
        new T("ZEEK", "88002", 6, "Zeek: Self-signed TLS certificate observed",
              "Self-signed certificate seen in VM traffic.", null, null, Target.ZEEK, true, 3),
        // Firewalls
        new T("FORTIGATE", "81618", 10, "Fortigate: Multiple denied connections from same source",
              "Many blocked attempts from a single IP.", "Discovery", "T1046", Target.FORTIGATE, true, 4),
        new T("FORTIGATE", "81606", 6, "Fortigate: VPN login failed",
              "SSL VPN login failed.", "Credential Access", "T1110", Target.FORTIGATE, true, 4),
        new T("ASA", "64015", 8, "Cisco ASA: Multiple denied TCP connections",
              "ASA denied many connections from one source.", "Discovery", "T1046", Target.ASA, true, 3),
        new T("ASA", "64004", 3, "Cisco ASA: Built outbound TCP connection",
              "Normal outbound connection (informational).", null, null, Target.ASA, true, 6),
        new T("PFSENSE", "87701", 3, "pfSense: Firewall drop event",
              "pfSense dropped a packet.", null, null, Target.PFSENSE, true, 10)
    );

    static boolean fits(Target t, DeviceCategory cat, String os, String hostname) {
        return switch (t) {
            case WINDOWS -> os.startsWith("Windows");
            case LINUX -> !os.startsWith("Windows") && !os.startsWith("macOS")
                    && (cat == DeviceCategory.SERVER || cat == DeviceCategory.LAPTOP);
            case MAC -> os.startsWith("macOS");
            case ANY_AGENT -> cat == DeviceCategory.SERVER || cat == DeviceCategory.LAPTOP;
            case FORTIGATE -> hostname.startsWith("fw-fortigate");
            case ASA -> hostname.startsWith("fw-asa");
            case PFSENSE -> hostname.startsWith("fw-pfsense");
            case ZEEK -> hostname.startsWith("sensor-zeek");
        };
    }
}
