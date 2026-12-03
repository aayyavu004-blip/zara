import fs from 'node:fs';
import path from 'node:path';

export interface DemoFileDescriptor {
  filename: string;
  category: 'attack' | 'benign' | 'negative_test';
  description: string;
  size: number;
}

export function ensureDemoDataset(demoDir: string): DemoFileDescriptor[] {
  fs.mkdirSync(demoDir, { recursive: true });

  // 1. auth_system.log: 15 normal lines + 7 rapid failed logins from 185.220.101.45 + accepted login + C:\Users\Public\Temp\svchost_update.exe
  const authLines = [
    '2026-12-03T08:05:11Z ws-04 sshd[1021]: Accepted publickey for admin from 10.0.10.12 port 51204 ssh2',
    '2026-12-03T08:12:34Z ws-04 systemd[1]: Started Daily apt download activities.',
    '2026-12-03T08:18:02Z ws-04 sshd[1088]: Accepted password for jdoe from 10.0.10.25 port 54010 ssh2',
    '2026-12-03T08:25:19Z ws-04 sudo[1120]: jdoe : TTY=pts/0 ; PWD=/home/jdoe ; USER=root ; COMMAND=/usr/bin/systemctl status ssh',
    '2026-12-03T08:40:00Z ws-04 cron[1155]: (root) CMD (/usr/local/bin/healthcheck.sh)',
    '2026-12-03T09:01:12Z ws-04 sshd[1202]: Accepted publickey for svc_backup from 10.0.10.8 port 49812 ssh2',
    '2026-12-03T09:15:44Z ws-04 winlogon[408]: Logged in user=CORP\\mpatel src=192.168.1.40',
    '2026-12-03T09:30:10Z ws-04 sshd[1290]: Session opened for user mpatel by (uid=0)',
    '2026-12-03T09:45:21Z ws-04 systemd[1]: Finished Clean temporary directories.',
    '2026-12-03T10:02:05Z ws-04 sshd[1311]: Accepted publickey for admin from 10.0.10.12 port 51890 ssh2',
    '2026-12-03T10:15:30Z ws-04 winlogon[512]: Logged in user=CORP\\rsharma src=192.168.1.55',
    '2026-12-03T10:28:14Z ws-04 cron[1380]: (root) CMD (/usr/local/bin/logrotate_check.sh)',
    '2026-12-03T10:44:09Z ws-04 sshd[1405]: Session opened for user jdoe by (uid=1001)',
    '2026-12-03T11:00:00Z ws-04 ntp[802]: Synchronized clock with internal pool 10.0.10.2',
    '2026-12-03T11:18:45Z ws-04 sshd[1450]: Accepted password for jdoe from 10.0.10.25 port 55102 ssh2',
    // 7 rapid failed SSH/RDP login attempts from 185.220.101.45 within 2 minutes
    '2026-12-03T12:10:03Z ws-04 sshd[2001]: Failed password for invalid user admin from 185.220.101.45 port 44101 ssh2',
    '2026-12-03T12:10:18Z ws-04 sshd[2002]: Failed password for invalid user administrator from 185.220.101.45 port 44108 ssh2',
    '2026-12-03T12:10:33Z ws-04 rdp[2003]: Authentication failure user=svc_deploy src=185.220.101.45',
    '2026-12-03T12:10:49Z ws-04 sshd[2004]: Failed password for root from 185.220.101.45 port 44120 ssh2',
    '2026-12-03T12:11:04Z ws-04 rdp[2005]: Failed login user=backup_admin src=185.220.101.45',
    '2026-12-03T12:11:22Z ws-04 sshd[2006]: Failed password for svc_deploy from 185.220.101.45 port 44140 ssh2',
    '2026-12-03T12:11:41Z ws-04 rdp[2007]: Failed login user=svc_deploy src=185.220.101.45',
    // Accepted login followed by payload execution
    '2026-12-03T12:12:05Z ws-04 rdp[2008]: Accepted password for user=svc_deploy src=185.220.101.45',
    '2026-12-03T12:12:40Z ws-04 sysmon[2015]: Process Create user=svc_deploy image=C:\\Users\\Public\\Temp\\svchost_update.exe cmdline="C:\\Users\\Public\\Temp\\svchost_update.exe --silent"',
  ].join('\n');
  fs.writeFileSync(path.join(demoDir, 'auth_system.log'), authLines, 'utf8');

  // 2. windows_persistence.reg
  const regContent = [
    'Windows Registry Editor Version 5.00',
    '',
    '; Synthetic DFIR Registry Export (Demo Only)',
    '; LastWriteTime: 2026-12-03T08:00:00Z',
    '[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System]',
    '"EnableLUA"=dword:00000001',
    '"ConsentPromptBehaviorAdmin"=dword:00000005',
    '',
    '; LastWriteTime: 2026-12-03T12:13:15Z',
    '[HKEY_CURRENT_USER\\Software\\Microsoft\\Windows\\CurrentVersion\\Run]',
    '"OneDriveUpdate"="C:\\\\Program Files\\\\Microsoft OneDrive\\\\OneDrive.exe /background"',
    '"SystemTelemetrySync"="C:\\\\Users\\\\Public\\\\Temp\\\\svchost_update.exe --beacon update-sync.bad-actor-demo.test"',
    '',
    '; LastWriteTime: 2026-12-03T08:15:00Z',
    '[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\W32Time]',
    '"DisplayName"="Windows Time"',
  ].join('\r\n');
  fs.writeFileSync(path.join(demoDir, 'windows_persistence.reg'), regContent, 'utf8');

  // 3. network_connections.csv
  const csvContent = [
    'timestamp,src_ip,dest_ip,dest_port,protocol,domain,process,sha256',
    '2026-12-03T09:05:00Z,10.0.10.25,10.0.10.2,443,TCP,intranet.corp.local,chrome.exe,-',
    '2026-12-03T09:20:15Z,10.0.10.25,172.16.0.10,443,TCP,updates.internal.local,updater.exe,-',
    '2026-12-03T10:11:42Z,10.0.10.40,10.0.10.5,53,UDP,mail.corp.local,outlook.exe,-',
    '2026-12-03T12:13:30Z,10.0.10.25,185.220.101.45,4444,TCP,update-sync.bad-actor-demo.test,svchost_update.exe,e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    '2026-12-03T12:14:00Z,10.0.10.25,185.220.101.45,4444,TCP,update-sync.bad-actor-demo.test,svchost_update.exe,-',
    '2026-12-03T12:14:30Z,10.0.10.25,185.220.101.45,4444,TCP,update-sync.bad-actor-demo.test,svchost_update.exe,-',
    '2026-12-03T12:15:00Z,10.0.10.25,185.220.101.45,4444,TCP,update-sync.bad-actor-demo.test,svchost_update.exe,-',
    '2026-12-03T12:15:30Z,10.0.10.25,185.220.101.45,4444,TCP,update-sync.bad-actor-demo.test,svchost_update.exe,-',
  ].join('\n');
  fs.writeFileSync(path.join(demoDir, 'network_connections.csv'), csvContent, 'utf8');

  // 4. disk_sample.raw (4KB synthetic binary image with MBR 0x55AA and embedded ASCII strings)
  const rawBuf = Buffer.alloc(4096, 0x00);
  // Write synthetic boot header + MBR 0x55AA at 0x01FE
  Buffer.from('ACT_SYNTHETIC_DISK_IMAGE_V1', 'ascii').copy(rawBuf, 0);
  rawBuf[510] = 0x55;
  rawBuf[511] = 0xaa;
  // Write embedded forensic strings at offsets 0x0400 and 0x0600
  Buffer.from('C:\\Users\\Public\\Temp\\svchost_update.exe --c2 185.220.101.45\0', 'ascii').copy(rawBuf, 0x0400);
  Buffer.from('beacon_host=update-sync.bad-actor-demo.test\0', 'ascii').copy(rawBuf, 0x0600);
  fs.writeFileSync(path.join(demoDir, 'disk_sample.raw'), rawBuf);

  // 5. benign_activity.log (10 lines of normal maintenance logs)
  const benignLines = [
    '2026-12-03T06:00:01Z host-01 systemd[1]: Starting Daily log rotation...',
    '2026-12-03T06:00:04Z host-01 logrotate[410]: Rotated /var/log/syslog successfully.',
    '2026-12-03T06:15:00Z host-01 cron[512]: (root) CMD (/usr/bin/df -h > /var/log/disk_usage.log)',
    '2026-12-03T06:30:12Z host-01 sshd[602]: Accepted publickey for ops_monitor from 10.0.10.50 port 51000 ssh2',
    '2026-12-03T06:30:15Z host-01 ops_monitor[604]: Health check OK for local service 127.0.0.1',
    '2026-12-03T06:45:00Z host-01 apt[710]: Package index refresh completed with 0 errors.',
    '2026-12-03T07:00:00Z host-01 ntp[801]: Time offset +0.002s against 10.0.10.2',
    '2026-12-03T07:15:22Z host-01 backup[890]: Incremental snapshot verified against 10.0.10.9',
    '2026-12-03T07:30:05Z host-01 systemd[1]: Finished Daily maintenance window.',
    '2026-12-03T07:45:10Z host-01 kernel[0]:eth0 link status nominal 1000Mbps full duplex',
  ].join('\n');
  fs.writeFileSync(path.join(demoDir, 'benign_activity.log'), benignLines, 'utf8');

  // 6. corrupt_sample.json (broken JSON for negative validation T4)
  fs.writeFileSync(path.join(demoDir, 'corrupt_sample.json'), '{"broken": [1, 2,', 'utf8');

  // 7. unsupported_binary.exe (dummy PE binary for unsupported extension T3)
  const exeBuf = Buffer.from('MZ\x90\x00\x03\x00\x00\x00DUMMY_UNSUPPORTED_EXECUTABLE_FOR_T3', 'latin1');
  fs.writeFileSync(path.join(demoDir, 'unsupported_binary.exe'), exeBuf);

  return [
    {
      filename: 'auth_system.log',
      category: 'attack',
      description: 'System/Auth log with 15 normal entries + 7 rapid failed logins from 185.220.101.45 + payload execution.',
      size: Buffer.byteLength(authLines, 'utf8'),
    },
    {
      filename: 'windows_persistence.reg',
      category: 'attack',
      description: 'Windows Registry export containing HKCU\\...\\Run persistence pointing to svchost_update.exe.',
      size: Buffer.byteLength(regContent, 'utf8'),
    },
    {
      filename: 'network_connections.csv',
      category: 'attack',
      description: 'Network flow CSV with repeated C2 connections to 185.220.101.45:4444 and update-sync.bad-actor-demo.test.',
      size: Buffer.byteLength(csvContent, 'utf8'),
    },
    {
      filename: 'disk_sample.raw',
      category: 'attack',
      description: '4 KB synthetic raw disk image with MBR 0x55AA signature and embedded C2/binary ASCII strings.',
      size: rawBuf.length,
    },
    {
      filename: 'benign_activity.log',
      category: 'benign',
      description: 'Normal system maintenance log (10 lines) expected to produce zero High-severity alerts.',
      size: Buffer.byteLength(benignLines, 'utf8'),
    },
    {
      filename: 'corrupt_sample.json',
      category: 'negative_test',
      description: 'Malformed broken JSON for safe error handling validation (T4).',
      size: Buffer.byteLength('{"broken": [1, 2,', 'utf8'),
    },
    {
      filename: 'unsupported_binary.exe',
      category: 'negative_test',
      description: 'Dummy .exe file for unsupported format rejection testing (T3).',
      size: exeBuf.length,
    },
  ];
}
