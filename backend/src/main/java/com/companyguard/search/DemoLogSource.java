package com.companyguard.search;

import com.companyguard.config.CgProperties;
import com.companyguard.domain.Device;
import com.companyguard.domain.DeviceCategory;
import com.companyguard.domain.DeviceStatus;
import com.companyguard.repo.DeviceRepository;
import org.springframework.stereotype.Component;

import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.*;

/**
 * Realistic raw logs for the demo devices (Windows Security events, Linux auth, macOS, FortiGate, ASA,
 * pfSense, Suricata, Zeek, Cisco IOS), generated on the fly. Each device-hour uses a fixed seed, so the
 * same search always returns the same events. Only used while the Wazuh indexer is not connected.
 * IPs outside the office use the documentation ranges (RFC 5737), never a real host.
 */
@Component
public class DemoLogSource implements EventSource {
    /** Demo history stops here, which keeps an all-time search fast. */
    static final Duration HISTORY = Duration.ofDays(30);
    /** Office hours drive laptop and web traffic volume. */
    static final ZoneId OFFICE_ZONE = ZoneId.of("Asia/Karachi");

    private final DeviceRepository devices;
    private final CgProperties props;
    private volatile List<Device> cache = List.of();
    private volatile long cacheAt;

    public DemoLogSource(DeviceRepository devices, CgProperties props) {
        this.devices = devices;
        this.props = props;
    }

    @Override public String name() { return "Demo logs"; }
    @Override public Set<String> indexes() { return Set.of("wazuh", "network"); }
    @Override public boolean enabled() { return props.getDemo().isEnabled() && !props.getIndexer().isEnabled(); }

    @Override
    public Fetch fetch(Spl.Expr filter, Instant from, Instant to, int max) {
        Instant now = Instant.now();
        Instant start = from.isBefore(now.minus(HISTORY)) ? now.minus(HISTORY) : from;
        Instant end = to.isAfter(now) ? now : to;
        List<Map<String, Object>> out = new ArrayList<>();
        if (!start.isBefore(end)) return new Fetch(out, false);
        List<Device> all = devices();
        // Newest hour first, so a capped result keeps the most recent events.
        long firstHour = Math.floorDiv(start.getEpochSecond(), 3600);
        for (long hour = Math.floorDiv(end.getEpochSecond(), 3600); hour >= firstHour; hour--) {
            List<Map<String, Object>> batch = new ArrayList<>();
            for (Device d : all) generate(d, hour, batch);
            batch.sort((a, b) -> ((Instant) b.get(SplEngine.TIME)).compareTo((Instant) a.get(SplEngine.TIME)));
            for (Map<String, Object> e : batch) {
                Instant t = (Instant) e.get(SplEngine.TIME);
                if (t.isBefore(start) || t.isAfter(end) || !SplEngine.matches(filter, e)) continue;
                if (out.size() >= max) return new Fetch(out, true);
                out.add(e);
            }
        }
        return new Fetch(out, false);
    }

    private List<Device> devices() {
        if (System.currentTimeMillis() - cacheAt > 60_000) {
            cache = devices.findAll();
            cacheAt = System.currentTimeMillis();
        }
        return cache;
    }

    // ------------------------------------------------------------------ generation

    private static final String[] WIN_PROCS = {"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe", "C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE",
            "C:\\Users\\%s\\AppData\\Local\\Microsoft\\Teams\\current\\Teams.exe", "C:\\Windows\\System32\\svchost.exe",
            "C:\\Windows\\explorer.exe", "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe", "C:\\Windows\\System32\\cmd.exe",
            "C:\\Program Files\\Microsoft Office\\root\\Office16\\EXCEL.EXE", "C:\\Windows\\System32\\msiexec.exe"};
    private static final String[] SITES = {"teams.microsoft.com", "outlook.office365.com", "www.google.com", "github.com",
            "login.microsoftonline.com", "slack.com", "api.wazuh.com", "packages.wazuh.com", "archive.ubuntu.com",
            "www.youtube.com", "drive.google.com", "cdn.jsdelivr.net"};
    private static final String[] BAD_DOMAINS = {"x7k2-cdn.example", "update-check.example.net", "free-vpn-login.example.org"};
    private static final String[] SSH_USERS_BAD = {"root", "admin", "test", "oracle", "ubuntu", "postgres", "git", "user"};
    private static final String[] SUDO_CMDS = {"/usr/bin/systemctl restart nginx", "/usr/bin/dnf update -y", "/usr/bin/apt-get upgrade -y",
            "/usr/bin/journalctl -u sshd", "/usr/bin/docker ps", "/usr/bin/tail -f /var/log/messages"};
    private static final String[][] SURICATA = {
            {"2001219", "ET SCAN Potential SSH Scan", "Attempted Information Leak", "2", "22"},
            {"2010935", "ET SCAN Suspicious inbound to MSSQL port 1433", "Potentially Bad Traffic", "2", "1433"},
            {"2024364", "ET SCAN Possible Nmap User-Agent Observed", "Web Application Attack", "1", "80"},
            {"2027865", "ET INFO Observed DNS Query to .example Domain", "Potentially Bad Traffic", "3", "53"},
            {"2019401", "ET POLICY Vulnerable Java Version Observed", "Potential Corporate Privacy Violation", "2", "443"}};
    private static final DateTimeFormatter SYSLOG = DateTimeFormatter.ofPattern("MMM dd HH:mm:ss", Locale.ENGLISH);
    private static final DateTimeFormatter WIN = DateTimeFormatter.ofPattern("MM/dd/yyyy hh:mm:ss a", Locale.ENGLISH);

    void generate(Device d, long hour, List<Map<String, Object>> out) {
        Instant hourStart = Instant.ofEpochSecond(hour * 3600);
        if (d.getStatus() == DeviceStatus.DISCONNECTED && d.getLastSeen() != null && hourStart.isAfter(d.getLastSeen())) return;
        Random r = new Random(d.getHostname().hashCode() * 1_000_003L + hour);
        int localHour = hourStart.atZone(OFFICE_ZONE).getHour();
        DayOfWeek dow = hourStart.atZone(OFFICE_ZONE).getDayOfWeek();
        boolean work = localHour >= 9 && localHour < 19 && dow != DayOfWeek.SUNDAY;
        String os = d.getOs();
        String host = d.getHostname();
        Gen g = new Gen(r, hourStart, d, out);

        if (d.getCategory() == DeviceCategory.LAPTOP && os.startsWith("Windows")) windows(g, work);
        else if (d.getCategory() == DeviceCategory.LAPTOP && os.startsWith("macOS")) mac(g, work);
        else if (host.startsWith("fw-fortigate")) fortigate(g, work);
        else if (host.startsWith("fw-asa")) asa(g, work);
        else if (host.startsWith("fw-pfsense")) { pfsense(g); suricata(g); }
        else if (host.startsWith("sensor-zeek")) zeek(g, work);
        else if (d.getCategory() == DeviceCategory.NETWORK) ios(g);
        else if (d.getCategory() == DeviceCategory.SERVER) linux(g, work);
    }

    private void windows(Gen g, boolean work) {
        String user = g.owner();
        int n = work ? 3 + g.r.nextInt(6) : g.r.nextInt(2);
        for (int i = 0; i < n; i++) {
            int pick = g.r.nextInt(10);
            if (pick < 2) winLogon(g, user, 4624, work ? (g.r.nextBoolean() ? 2 : 7) : 5, "-");
            else if (pick < 3) winEvent(g, 4634, "An account was logged off.", user, Map.of("logon_type", 2), "success");
            else if (pick < 4) winEvent(g, 4672, "Special privileges assigned to new logon.", "SYSTEM", Map.of(), "success");
            else {
                String proc = WIN_PROCS[g.r.nextInt(WIN_PROCS.length)].replace("%s", user);
                Map<String, Object> f = new LinkedHashMap<>();
                f.put("process", proc);
                f.put("process_name", proc.substring(proc.lastIndexOf('\\') + 1));
                f.put("parent_process", proc.contains("powershell") || proc.contains("cmd") ? "C:\\Windows\\explorer.exe" : "C:\\Windows\\System32\\services.exe");
                winEvent(g, 4688, "A new process has been created. New Process Name: " + proc, user, f, "success");
            }
        }
        // Now and then someone mistypes a password; rarely a burst (password spraying on the LAN).
        if (g.r.nextInt(20) == 0) {
            int tries = g.r.nextInt(8) == 0 ? 6 + g.r.nextInt(10) : 1 + g.r.nextInt(2);
            String src = tries > 5 ? "10.10.10." + (11 + g.r.nextInt(10)) : "-";
            for (int i = 0; i < tries; i++) winLogon(g, tries > 5 ? "administrator" : user, 4625, tries > 5 ? 3 : 2, src);
        }
    }

    private void winLogon(Gen g, String user, int code, int type, String src) {
        boolean ok = code == 4624;
        Map<String, Object> f = new LinkedHashMap<>();
        f.put("logon_type", type);
        if (!src.equals("-")) f.put("src_ip", src);
        if (!ok) f.put("failure_reason", "Unknown user name or bad password.");
        winEvent(g, code, (ok ? "An account was successfully logged on." : "An account failed to log on.")
                + " Account Name: " + user + " Logon Type: " + type + " Source Network Address: " + src, user, f, ok ? "success" : "failure");
    }

    private void winEvent(Gen g, int code, String msg, String user, Map<String, Object> extra, String action) {
        Instant t = g.time();
        String raw = WIN.format(t.atZone(OFFICE_ZONE)) + " LogName=Security EventCode=" + code + " ComputerName=" + g.d.getHostname()
                + ".corp.local Keywords=" + (action.equals("success") ? "\"Audit Success\"" : "\"Audit Failure\"") + " Message=" + msg;
        Map<String, Object> e = g.event(t, raw, "wazuh", "WinEventLog:Security", "WinEventLog:Security");
        e.put("EventCode", code);
        e.put("LogName", "Security");
        e.put("user", user.toLowerCase(Locale.ROOT));
        e.put("action", action);
        e.put("signature", msg.contains(".") ? msg.substring(0, msg.indexOf('.') + 1) : msg);
        e.putAll(extra);
    }

    private void mac(Gen g, boolean work) {
        String user = g.owner();
        int n = work ? 2 + g.r.nextInt(4) : g.r.nextInt(2);
        for (int i = 0; i < n; i++) {
            int pick = g.r.nextInt(6);
            if (pick < 2) g.syslog("loginwindow", "screen unlocked by user " + user, "wazuh", "macos:unifiedlog", "/var/log/system.log",
                    "user", user, "action", "success");
            else if (pick < 3) {
                String cmd = g.r.nextBoolean() ? "/usr/sbin/softwareupdate -l" : "/usr/bin/log show --last 1h";
                g.syslog("sudo", user + " : TTY=ttys001 ; PWD=/Users/" + user + " ; USER=root ; COMMAND=" + cmd, "wazuh", "macos:unifiedlog",
                        "/var/log/system.log", "user", user, "command", cmd, "action", "success");
            } else if (pick < 4) g.syslog("XProtect", "XProtect scan finished: 0 threats found", "wazuh", "macos:unifiedlog",
                    "/var/log/system.log", "action", "success");
            else g.syslog("softwareupdated", "Checking for updates: no new updates", "wazuh", "macos:unifiedlog", "/var/log/system.log");
        }
        if (g.r.nextInt(25) == 0) g.syslog("authd", "Failed to authenticate user " + user + " (password mismatch)", "wazuh",
                "macos:unifiedlog", "/var/log/system.log", "user", user, "action", "failure");
    }

    private void linux(Gen g, boolean work) {
        String host = g.d.getHostname();
        String source = g.d.getOs().startsWith("Ubuntu") || g.d.getOs().startsWith("Proxmox") ? "/var/log/auth.log" : "/var/log/secure";
        // Internet-facing servers (OVH) see constant SSH brute force.
        boolean exposed = "OVH".equals(g.d.getLocation());
        int cron = 1 + g.r.nextInt(2);
        for (int i = 0; i < cron; i++) g.syslog("CRON", "pam_unix(cron:session): session opened for user root(uid=0) by (uid=0)",
                "wazuh", "linux_secure", source, "user", "root", "action", "success");
        if (work && g.r.nextInt(3) == 0) {
            String admin = g.r.nextBoolean() ? "deploy" : "ops";
            String src = "10.10.10." + (11 + g.r.nextInt(10));
            int port = 40000 + g.r.nextInt(25000);
            g.syslog("sshd", "Accepted publickey for " + admin + " from " + src + " port " + port + " ssh2: ED25519 SHA256:q2m8Yb" + g.r.nextInt(9999),
                    "wazuh", "linux_secure", source, "user", admin, "src_ip", src, "src_port", port, "action", "success");
            String cmd = SUDO_CMDS[g.r.nextInt(SUDO_CMDS.length)];
            g.syslog("sudo", "   " + admin + " : TTY=pts/0 ; PWD=/home/" + admin + " ; USER=root ; COMMAND=" + cmd,
                    "wazuh", "linux_secure", source, "user", admin, "command", cmd, "action", "success");
        }
        int attacks = exposed ? g.r.nextInt(25) : (g.r.nextInt(30) == 0 ? 1 + g.r.nextInt(4) : 0);
        String attacker = g.attackerIp();
        for (int i = 0; i < attacks; i++) {
            String u = SSH_USERS_BAD[g.r.nextInt(SSH_USERS_BAD.length)];
            boolean invalid = !u.equals("root");
            int port = 1024 + g.r.nextInt(60000);
            g.syslog("sshd", "Failed password for " + (invalid ? "invalid user " : "") + u + " from " + attacker + " port " + port + " ssh2",
                    "wazuh", "linux_secure", source, "user", u, "src_ip", attacker, "src_port", port, "action", "failure");
            if (g.r.nextInt(6) == 0) attacker = g.attackerIp();
        }
        if (host.startsWith("cos7") && g.r.nextInt(8) == 0) g.syslog("yum", "Error: Cannot find a valid baseurl for repo: base/7/x86_64",
                "wazuh", "linux_secure", "/var/log/messages", "action", "failure");
    }

    private void fortigate(Gen g, boolean work) {
        int n = work ? 25 + g.r.nextInt(20) : 4 + g.r.nextInt(6);
        for (int i = 0; i < n; i++) {
            String src = "10.10.10." + (11 + g.r.nextInt(30));
            String site = SITES[g.r.nextInt(SITES.length)];
            String dst = g.siteIp(site);
            int sport = 49152 + g.r.nextInt(16000);
            long sent = 400 + g.r.nextInt(40_000), rcvd = 1_000 + g.r.nextInt(900_000);
            Instant t = g.time();
            ZonedDateTime z = t.atZone(OFFICE_ZONE);
            String raw = "date=" + z.toLocalDate() + " time=" + z.toLocalTime().withNano(0) + " devname=\"fw-fortigate-01\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"notice\" srcip="
                    + src + " srcport=" + sport + " srcintf=\"lan\" dstip=" + dst + " dstport=443 dstintf=\"wan1\" proto=6 action=\"accept\" service=\"HTTPS\" hostname=\""
                    + site + "\" sentbyte=" + sent + " rcvdbyte=" + rcvd;
            Map<String, Object> e = g.event(t, raw, "network", "fortigate_traffic", "udp:514");
            g.put(e, "src_ip", src, "src_port", sport, "dest_ip", dst, "dest_port", 443, "transport", "tcp", "action", "allowed",
                    "app", "HTTPS", "dest_host", site, "bytes_out", sent, "bytes_in", rcvd, "bytes", sent + rcvd);
        }
        int denies = 2 + g.r.nextInt(8);
        int[] ports = {23, 445, 3389, 22, 1433, 5900, 8080};
        for (int i = 0; i < denies; i++) {
            String src = g.attackerIp();
            int port = ports[g.r.nextInt(ports.length)];
            int sport = 1024 + g.r.nextInt(60000);
            Instant t = g.time();
            ZonedDateTime z = t.atZone(OFFICE_ZONE);
            String raw = "date=" + z.toLocalDate() + " time=" + z.toLocalTime().withNano(0) + " devname=\"fw-fortigate-01\" logid=\"0000000013\" type=\"traffic\" subtype=\"forward\" level=\"warning\" srcip="
                    + src + " srcport=" + sport + " srcintf=\"wan1\" dstip=10.10.0.1 dstport=" + port + " dstintf=\"root\" proto=6 action=\"deny\" policyid=0";
            Map<String, Object> e = g.event(t, raw, "network", "fortigate_traffic", "udp:514");
            g.put(e, "src_ip", src, "src_port", sport, "dest_ip", "10.10.0.1", "dest_port", port, "transport", "tcp", "action", "blocked");
        }
    }

    private void asa(Gen g, boolean work) {
        int n = work ? 6 + g.r.nextInt(8) : 1 + g.r.nextInt(3);
        for (int i = 0; i < n; i++) {
            String in = "10.10.10." + (11 + g.r.nextInt(30));
            String site = SITES[g.r.nextInt(SITES.length)];
            String out = g.siteIp(site);
            int id = 400000 + g.r.nextInt(500000), p = 49152 + g.r.nextInt(16000);
            g.asaLine("%ASA-6-302013: Built outbound TCP connection " + id + " for outside:" + out + "/443 (" + out + "/443) to inside:" + in + "/" + p,
                    "302013", "src_ip", in, "src_port", p, "dest_ip", out, "dest_port", 443, "transport", "tcp", "action", "allowed");
        }
        if (work && g.r.nextInt(3) == 0) {
            String user = g.r.nextBoolean() ? "usman" : "fatima";
            g.asaLine("%ASA-6-113004: AAA user authentication Successful : server = 10.10.20.5 : user = " + user, "113004",
                    "user", user, "action", "success", "app", "vpn");
        }
        int denies = 1 + g.r.nextInt(4);
        for (int i = 0; i < denies; i++) {
            String src = g.attackerIp();
            int sp = 1024 + g.r.nextInt(60000), dp = g.r.nextBoolean() ? 22 : 443;
            g.asaLine("%ASA-4-106023: Deny tcp src outside:" + src + "/" + sp + " dst inside:10.10.0.2/" + dp + " by access-group \"outside_access_in\" [0x0, 0x0]",
                    "106023", "src_ip", src, "src_port", sp, "dest_ip", "10.10.0.2", "dest_port", dp, "transport", "tcp", "action", "blocked");
        }
    }

    private void pfsense(Gen g) {
        int n = 4 + g.r.nextInt(8);
        for (int i = 0; i < n; i++) {
            String src = g.attackerIp();
            String dst = "10.10.30." + (11 + g.r.nextInt(90));
            int sp = 1024 + g.r.nextInt(60000), dp = g.r.nextInt(3) == 0 ? 3306 : 22;
            String raw = g.sys() + " fw-pfsense-01 filterlog[22011]: 5,,,1000000103,vtnet0,match,block,in,4,0x0,,52,0,0,DF,6,tcp,60,"
                    + src + "," + dst + "," + sp + "," + dp + ",0,S,1122334455,,64240,,mss";
            Map<String, Object> e = g.event(g.last, raw, "network", "pfsense:filterlog", "udp:514");
            g.put(e, "src_ip", src, "src_port", sp, "dest_ip", dst, "dest_port", dp, "transport", "tcp", "action", "blocked",
                    "direction", "in", "interface", "vtnet0", "rule_id", "1000000103");
        }
    }

    private void suricata(Gen g) {
        int n = g.r.nextInt(5);
        for (int i = 0; i < n; i++) {
            String[] s = SURICATA[g.r.nextInt(SURICATA.length)];
            boolean dns = s[4].equals("53");
            String src = dns ? "10.10.10." + (11 + g.r.nextInt(30)) : g.attackerIp();
            String dst = dns ? "10.10.0.1" : "10.10.30." + (11 + g.r.nextInt(90));
            int sp = 1024 + g.r.nextInt(60000);
            Instant t = g.time();
            String raw = "{\"timestamp\":\"" + t + "\",\"event_type\":\"alert\",\"src_ip\":\"" + src + "\",\"src_port\":" + sp + ",\"dest_ip\":\""
                    + dst + "\",\"dest_port\":" + s[4] + ",\"proto\":\"" + (dns ? "UDP" : "TCP") + "\",\"alert\":{\"action\":\"allowed\",\"signature_id\":"
                    + s[0] + ",\"signature\":\"" + s[1] + "\",\"category\":\"" + s[2] + "\",\"severity\":" + s[3] + "}}";
            Map<String, Object> e = g.event(t, raw, "network", "suricata", "/var/log/suricata/eve.json");
            g.put(e, "event_type", "alert", "src_ip", src, "src_port", sp, "dest_ip", dst, "dest_port", Integer.parseInt(s[4]),
                    "transport", dns ? "udp" : "tcp", "signature_id", Integer.parseInt(s[0]), "signature", s[1], "category", s[2],
                    "severity", Integer.parseInt(s[3]), "action", "allowed");
        }
    }

    private void zeek(Gen g, boolean work) {
        int n = work ? 15 + g.r.nextInt(20) : 3 + g.r.nextInt(5);
        for (int i = 0; i < n; i++) {
            boolean bad = g.r.nextInt(120) == 0;
            String q = bad ? BAD_DOMAINS[g.r.nextInt(BAD_DOMAINS.length)] : SITES[g.r.nextInt(SITES.length)];
            String src = "10.10.10." + (11 + g.r.nextInt(30));
            String ans = bad && g.r.nextBoolean() ? "-" : g.siteIp(q);
            String rcode = ans.equals("-") ? "NXDOMAIN" : "NOERROR";
            Instant t = g.time();
            String uid = String.format("C%08x", g.r.nextInt());
            int sp = 49152 + g.r.nextInt(16000);
            String raw = String.format(Locale.ROOT, "%d.%06d\t%s\t%s\t%d\t10.10.0.1\t53\tudp\t%d\t%s\t1\tC_INTERNET\t1\tA\t%d\t%s\tF\tF\tT\tT\t0\t%s\t60.000000\tF",
                    t.getEpochSecond(), g.r.nextInt(1_000_000), uid, src, sp, g.r.nextInt(65535), q, rcode.equals("NOERROR") ? 0 : 3, rcode, ans);
            Map<String, Object> e = g.event(t, raw, "network", "zeek:dns", "/opt/zeek/logs/current/dns.log");
            g.put(e, "uid", uid, "src_ip", src, "src_port", sp, "dest_ip", "10.10.0.1", "dest_port", 53, "transport", "udp",
                    "query", q, "qtype_name", "A", "rcode_name", rcode);
            if (!ans.equals("-")) e.put("answer", ans);
        }
    }

    private void ios(Gen g) {
        if (g.r.nextInt(4) == 0) {
            int port = 1 + g.r.nextInt(48);
            String state = g.r.nextBoolean() ? "up" : "down";
            g.syslog(null, "%LINK-3-UPDOWN: Interface GigabitEthernet1/0/" + port + ", changed state to " + state, "network", "cisco:ios", "udp:514",
                    "interface", "GigabitEthernet1/0/" + port, "state", state);
        }
        if (g.r.nextInt(40) == 0) g.syslog(null, "%SYS-5-CONFIG_I: Configured from console by admin on vty0 (10.10.10.11)", "network", "cisco:ios",
                "udp:514", "user", "admin", "src_ip", "10.10.10.11", "action", "success");
    }

    /** Per device-hour generation state. */
    final class Gen {
        final Random r;
        final Instant hourStart;
        final Device d;
        final List<Map<String, Object>> out;
        Instant last;

        Gen(Random r, Instant hourStart, Device d, List<Map<String, Object>> out) {
            this.r = r; this.hourStart = hourStart; this.d = d; this.out = out;
        }

        Instant time() {
            last = hourStart.plusMillis(r.nextInt(3_600_000));
            return last;
        }

        String sys() { return SYSLOG.format(time().atZone(OFFICE_ZONE)); }

        String owner() {
            return d.getOwner() == null || d.getOwner().equals("IT") ? "itadmin" : d.getOwner().toLowerCase(Locale.ROOT);
        }

        /** Mostly a few "repeat offenders", like real scanners. */
        String attackerIp() {
            if (r.nextInt(3) > 0) return "203.0.113." + (10 + r.nextInt(4));
            String[] nets = {"198.51.100.", "192.0.2.", "203.0.113."};
            return nets[r.nextInt(3)] + (1 + r.nextInt(254));
        }

        /** A stable fake address per site name. */
        String siteIp(String site) {
            int h = Math.abs(site.hashCode());
            return (h % 2 == 0 ? "198.51.100." : "192.0.2.") + (1 + h % 250);
        }

        Map<String, Object> event(Instant t, String raw, String index, String sourcetype, String source) {
            Map<String, Object> e = new LinkedHashMap<>();
            e.put(SplEngine.TIME, t);
            e.put(SplEngine.RAW, raw);
            e.put("index", index);
            e.put("host", d.getHostname());
            e.put("source", source);
            e.put("sourcetype", sourcetype);
            out.add(e);
            return e;
        }

        void syslog(String app, String msg, String index, String sourcetype, String source, Object... kv) {
            String head = sys() + " " + d.getHostname() + " ";
            String raw = app == null ? head + msg : head + app + "[" + (100 + r.nextInt(30000)) + "]: " + msg;
            Map<String, Object> e = event(last, raw, index, sourcetype, source);
            if (app != null) e.put("app", app.toLowerCase(Locale.ROOT));
            put(e, kv);
        }

        void asaLine(String msg, String id, Object... kv) {
            Instant t = time();
            String raw = DateTimeFormatter.ofPattern("MMM dd yyyy HH:mm:ss", Locale.ENGLISH).format(t.atZone(OFFICE_ZONE)) + " fw-asa-01 : " + msg;
            Map<String, Object> e = event(t, raw, "network", "cisco:asa", "udp:514");
            e.put("message_id", id);
            put(e, kv);
        }

        void put(Map<String, Object> e, Object... kv) {
            for (int i = 0; i + 1 < kv.length; i += 2) e.put((String) kv[i], kv[i + 1]);
        }
    }
}
