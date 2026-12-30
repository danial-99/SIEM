import type { EnrollPlatform } from './types'

// Install commands shown once after a token is created. Every path downloads from packages.wazuh.com and
// verifies the package (SHA512 + signature on Windows, SHA512 on macOS, GPG-signed repositories on Linux).

const BASE = 'https://packages.wazuh.com/production/5.x'

export const PLATFORM_LABELS: Record<EnrollPlatform, string> = {
  WINDOWS: 'Windows 10 / 11',
  MACOS: 'macOS 14 or newer',
  LINUX_RPM: 'Linux: RHEL, CentOS 7, Rocky, Alma',
  LINUX_DEB: 'Linux: Ubuntu, Debian, Proxmox',
}

export const WHERE_TO_RUN: Record<EnrollPlatform, string> = {
  WINDOWS: 'On the device, open PowerShell with "Run as administrator" and paste:',
  MACOS: 'On the Mac, open Terminal and paste (asks for the admin password):',
  LINUX_RPM: 'On the server, as a user with sudo, paste:',
  LINUX_DEB: 'On the server, as a user with sudo, paste:',
}

export function installCommand(platform: EnrollPlatform, token: string, name: string, group: string, version: string): string {
  const msi = `wazuh-agent-${version}.msi`
  switch (platform) {
    case 'WINDOWS':
      return [
        `$ErrorActionPreference = 'Stop'; $ProgressPreference = 'SilentlyContinue'`,
        `$b = '${BASE}'; $f = "$env:TEMP\\${msi}"`,
        `Invoke-WebRequest -UseBasicParsing "$b/windows/${msi}" -OutFile $f`,
        `Invoke-WebRequest -UseBasicParsing "$b/checksums/wazuh/${version}/${msi}.sha512" -OutFile "$f.sha512"`,
        `if ((Get-FileHash $f -Algorithm SHA512).Hash -ne ((Get-Content "$f.sha512" -Raw) -split '\\s+')[0]) { throw 'Checksum mismatch: not the official package' }`,
        `$s = Get-AuthenticodeSignature $f; if ($s.Status -ne 'Valid' -or $s.SignerCertificate.Subject -notmatch 'O="?Wazuh, Inc') { throw 'The MSI is not signed by Wazuh, Inc' }`,
        'Start-Process msiexec.exe -Wait -ArgumentList "/i `"$f`" /q WAZUH_ENROLLMENT_TOKEN=`"' + token + '`" WAZUH_AGENT_NAME=`"' + name + '`" WAZUH_AGENT_GROUP=`"' + group + '`""',
        `Remove-Item $f, "$f.sha512"; Start-Service WazuhSvc; Get-Service WazuhSvc`,
      ].join('\n')
    case 'MACOS':
      return [
        `P=$( [ "$(uname -m)" = arm64 ] && echo arm64 || echo intel64 ); PKG=wazuh-agent-${version}.$P.pkg; cd /tmp`,
        `curl -fsSLO "${BASE}/macos/$PKG"`,
        `curl -fsSL "${BASE}/checksums/wazuh/${version}/$PKG.sha512" | shasum -a 512 -c - || { echo "Checksum mismatch: not the official package"; exit 1; }`,
        `(umask 077; printf "WAZUH_ENROLLMENT_TOKEN='%s'\\nWAZUH_AGENT_NAME='%s'\\nWAZUH_AGENT_GROUP='%s'\\n" '${token}' '${name}' '${group}' > /tmp/wazuh_envs)`,
        `sudo installer -pkg "$PKG" -target / && rm -f "$PKG"`,
        `sudo launchctl bootstrap system /Library/LaunchDaemons/com.wazuh.agent.plist`,
      ].join('\n')
    case 'LINUX_RPM':
      return [
        `sudo rpm --import https://packages.wazuh.com/key/GPG-KEY-WAZUH`,
        `printf '[wazuh]\\ngpgcheck=1\\ngpgkey=https://packages.wazuh.com/key/GPG-KEY-WAZUH\\nenabled=1\\nname=EL-$releasever - Wazuh\\nbaseurl=${BASE}/yum/\\npriority=1\\n' | sudo tee /etc/yum.repos.d/wazuh.repo >/dev/null`,
        `sudo WAZUH_ENROLLMENT_TOKEN='${token}' WAZUH_AGENT_NAME='${name}' WAZUH_AGENT_GROUP='${group}' yum install -y wazuh-agent`,
        `sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent && systemctl is-active wazuh-agent`,
      ].join('\n')
    case 'LINUX_DEB':
      return [
        `curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | sudo gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg`,
        `echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] ${BASE}/apt/ stable main" | sudo tee /etc/apt/sources.list.d/wazuh.list >/dev/null`,
        `sudo apt-get update`,
        `sudo WAZUH_ENROLLMENT_TOKEN='${token}' WAZUH_AGENT_NAME='${name}' WAZUH_AGENT_GROUP='${group}' apt-get install -y wazuh-agent`,
        `sudo systemctl daemon-reload && sudo systemctl enable --now wazuh-agent && systemctl is-active wazuh-agent`,
      ].join('\n')
  }
}
