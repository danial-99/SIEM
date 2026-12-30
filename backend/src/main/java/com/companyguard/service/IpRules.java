package com.companyguard.service;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.List;
import java.util.regex.Pattern;

/** Literal-IP validation and CIDR matching without any DNS lookups. */
public final class IpRules {
    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern IPV6_CHARS = Pattern.compile("^[0-9a-fA-F:.]+$");

    private IpRules() {}

    public static boolean isIpLiteral(String ip) {
        if (ip == null) return false;
        if (IPV4.matcher(ip).matches()) return true;
        if (ip.contains(":") && IPV6_CHARS.matcher(ip).matches()) {
            try {
                // A string containing ':' is always parsed as a literal, never resolved via DNS.
                InetAddress.getByName(ip);
                return true;
            } catch (UnknownHostException e) {
                return false;
            }
        }
        return false;
    }

    /** True if ip equals an entry or falls inside an entry written as CIDR (e.g. 10.10.0.0/24). */
    public static boolean matchesAny(String ip, List<String> rules) {
        for (String rule : rules) {
            if (matches(ip, rule.trim())) return true;
        }
        return false;
    }

    static boolean matches(String ip, String rule) {
        if (rule.isEmpty()) return false;
        if (!rule.contains("/")) return rule.equalsIgnoreCase(ip);
        String[] parts = rule.split("/", 2);
        try {
            if (!isIpLiteral(parts[0]) || !isIpLiteral(ip)) return false;
            byte[] net = InetAddress.getByName(parts[0]).getAddress();
            byte[] addr = InetAddress.getByName(ip).getAddress();
            if (net.length != addr.length) return false;
            int prefix = Integer.parseInt(parts[1]);
            if (prefix < 0 || prefix > net.length * 8) return false;
            for (int i = 0; i < prefix; i++) {
                int mask = 0x80 >> (i % 8);
                if ((net[i / 8] & mask) != (addr[i / 8] & mask)) return false;
            }
            return true;
        } catch (UnknownHostException | NumberFormatException e) {
            return false;
        }
    }

    public static boolean isPrivateOrSpecial(String ip) {
        try {
            InetAddress a = InetAddress.getByName(ip);
            return a.isLoopbackAddress() || a.isAnyLocalAddress() || a.isMulticastAddress() || a.isLinkLocalAddress();
        } catch (UnknownHostException e) {
            return false;
        }
    }
}
