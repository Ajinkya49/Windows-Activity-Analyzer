/* Built-in Demo Data (mirrors the CSV files in /samples/) so Demo Mode works offline over file:// */
(function (globalScope) {
  'use strict';

  var DEMO_SAMPLES = {
    normal: {
      id: 'normal',
      label: 'Normal Windows Activity (Demo Data)',
      filename: 'samples/normal-windows-events.csv',
      csvText: [
        'Level,Date and Time,Source,Event ID,Task Category,User,Computer,Keywords,Message',
        'Information,2026-11-10 08:15:12,Microsoft-Windows-Security-Auditing,4624,Logon,alice.bennett,WS-FIN-01,Audit Success,"An account was successfully logged on. Subject: Security ID: SYSTEM Account Name: WS-FIN-01$. Logon Information: Logon Type: 2. New Logon: Account Name: alice.bennett Account Domain: LABCORP. Network Information: Workstation Name: WS-FIN-01 Source Network Address: 10.10.14.21 Source Port: 51204."',
        'Information,2026-11-10 08:16:04,Microsoft-Windows-Security-Auditing,4688,Process Creation,alice.bennett,WS-FIN-01,Audit Success,"A new process has been created. Creator Subject: Account Name: alice.bennett. Process Information: New Process Name: C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE Creator Process Name: C:\\Windows\\explorer.exe Process Command Line: ""C:\\Program Files\\Microsoft Office\\root\\Office16\\OUTLOOK.EXE"""',
        'Information,2026-11-10 08:29:41,Microsoft-Windows-Security-Auditing,4625,Logon,bob.carter,WS-OPS-04,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: bob.carter Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 2. Network Information: Workstation Name: WS-OPS-04 Source Network Address: 10.10.14.34."',
        'Information,2026-11-10 08:30:05,Microsoft-Windows-Security-Auditing,4624,Logon,bob.carter,WS-OPS-04,Audit Success,"An account was successfully logged on. Logon Information: Logon Type: 2. New Logon: Account Name: bob.carter Account Domain: LABCORP. Network Information: Workstation Name: WS-OPS-04 Source Network Address: 10.10.14.34."',
        'Information,2026-11-10 09:05:19,Microsoft-Windows-Security-Auditing,4688,Process Creation,bob.carter,WS-OPS-04,Audit Success,"A new process has been created. Creator Subject: Account Name: bob.carter. Process Information: New Process Name: C:\\Windows\\System32\\notepad.exe Creator Process Name: C:\\Windows\\explorer.exe Process Command Line: notepad.exe C:\\Users\\bob.carter\\notes.txt"',
        'Information,2026-11-10 09:42:11,Microsoft-Windows-PowerShell,4104,Execute a Remote Command,it.admin,WS-IT-02,None,"Creating Scriptblock text (1 of 1): Get-Service -Name wuauserv | Select-Object Status, Name"',
        'Information,2026-11-10 10:12:44,Microsoft-Windows-Security-Auditing,4624,Logon,it.admin,WS-IT-02,Audit Success,"An account was successfully logged on. Logon Information: Logon Type: 3. New Logon: Account Name: it.admin Account Domain: LABCORP. Network Information: Workstation Name: WS-IT-02 Source Network Address: 10.10.2.15."',
        'Information,2026-11-10 11:00:03,Microsoft-Windows-Security-Auditing,4688,Process Creation,it.admin,WS-IT-02,Audit Success,"A new process has been created. Creator Subject: Account Name: it.admin. Process Information: New Process Name: C:\\Windows\\System32\\gpupdate.exe Creator Process Name: C:\\Windows\\System32\\cmd.exe Process Command Line: gpupdate /target:computer"'
      ].join('\n')
    },
    'password-guessing': {
      id: 'password-guessing',
      label: 'Password Guessing Sample (Demo Data)',
      filename: 'samples/password-guessing.csv',
      csvText: [
        'Level,Date and Time,Source,Event ID,Task Category,User,Computer,Keywords,Message',
        'Information,2026-11-10 14:02:10,Microsoft-Windows-Security-Auditing,4624,Logon,maria.lopez,WS-HR-03,Audit Success,"An account was successfully logged on. Logon Information: Logon Type: 2. New Logon: Account Name: maria.lopez Account Domain: LABCORP. Network Information: Workstation Name: WS-HR-03 Source Network Address: 10.10.18.19."',
        'Information,2026-11-10 14:11:02,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:11:18,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:11:33,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:11:49,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:12:04,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:12:20,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:12:36,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:12:51,Microsoft-Windows-Security-Auditing,4625,Logon,jsmith,SRV-FILE-01,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: jsmith Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 3. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77."',
        'Information,2026-11-10 14:13:19,Microsoft-Windows-Security-Auditing,4624,Logon,jsmith,SRV-FILE-01,Audit Success,"An account was successfully logged on. Logon Information: Logon Type: 10. New Logon: Account Name: jsmith Account Domain: LABCORP. Network Information: Workstation Name: EXT-LAB-09 Source Network Address: 192.168.50.77 Source Port: 59842."'
      ].join('\n')
    },
    'privilege-escalation': {
      id: 'privilege-escalation',
      label: 'Privilege Escalation Sample (Demo Data)',
      filename: 'samples/account-persistence.csv',
      csvText: [
        'Level,Date and Time,Source,Event ID,Task Category,User,Computer,Keywords,Message',
        'Information,2026-11-10 16:05:10,Microsoft-Windows-Security-Auditing,4624,Logon,svc-deploy,DC-LAB-01,Audit Success,"An account was successfully logged on. Logon Information: Logon Type: 3. New Logon: Account Name: svc-deploy Account Domain: LABCORP. Network Information: Workstation Name: WS-IT-02 Source Network Address: 10.10.2.15."',
        'Information,2026-11-10 16:06:12,Microsoft-Windows-Security-Auditing,4720,User Account Management,svc-deploy,DC-LAB-01,Audit Success,"A user account was created. Subject: Account Name: svc-deploy Account Domain: LABCORP. New Account: Account Name: temp-admin Account Domain: LABCORP."',
        'Information,2026-11-10 16:06:45,Microsoft-Windows-Security-Auditing,4732,Security Group Management,svc-deploy,DC-LAB-01,Audit Success,"A member was added to a security-enabled local group. Subject: Account Name: svc-deploy. Member: Account Name: temp-admin. Group: Group Name: Administrators Group Domain: Builtin."',
        'Information,2026-11-10 16:08:02,Microsoft-Windows-Security-Auditing,4688,Process Creation,temp-admin,DC-LAB-01,Audit Success,"A new process has been created. Creator Subject: Account Name: temp-admin. Process Information: New Process Name: C:\\Windows\\System32\\whoami.exe Creator Process Name: C:\\Windows\\System32\\cmd.exe Process Command Line: whoami /priv"'
      ].join('\n')
    },
    'mixed-soc': {
      id: 'mixed-soc',
      label: 'Mixed SOC Sample (Demo Data)',
      filename: 'samples/suspicious-admin-activity.csv',
      csvText: [
        'Level,Date and Time,Source,Event ID,Task Category,User,Computer,Keywords,Message',
        'Information,2026-11-10 21:14:03,Microsoft-Windows-Security-Auditing,4625,Logon,d.morales,SRV-APP-02,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: d.morales Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 10. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42."',
        'Information,2026-11-10 21:14:19,Microsoft-Windows-Security-Auditing,4625,Logon,d.morales,SRV-APP-02,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: d.morales Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 10. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42."',
        'Information,2026-11-10 21:14:35,Microsoft-Windows-Security-Auditing,4625,Logon,d.morales,SRV-APP-02,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: d.morales Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 10. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42."',
        'Information,2026-11-10 21:14:51,Microsoft-Windows-Security-Auditing,4625,Logon,d.morales,SRV-APP-02,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: d.morales Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 10. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42."',
        'Information,2026-11-10 21:15:08,Microsoft-Windows-Security-Auditing,4625,Logon,d.morales,SRV-APP-02,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: d.morales Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 10. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42."',
        'Information,2026-11-10 21:15:24,Microsoft-Windows-Security-Auditing,4625,Logon,d.morales,SRV-APP-02,Audit Failure,"An account failed to log on. Account For Which Logon Failed: Account Name: d.morales Account Domain: LABCORP. Failure Information: Failure Reason: Unknown user name or bad password. Logon Type: 10. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42."',
        'Information,2026-11-10 21:15:47,Microsoft-Windows-Security-Auditing,4624,Logon,d.morales,SRV-APP-02,Audit Success,"An account was successfully logged on. Logon Information: Logon Type: 10. New Logon: Account Name: d.morales Account Domain: LABCORP. Network Information: Workstation Name: LAB-HOST-88 Source Network Address: 172.16.88.42 Source Port: 61401."',
        'Information,2026-11-10 21:17:10,Microsoft-Windows-Security-Auditing,4720,User Account Management,d.morales,DC-LAB-01,Audit Success,"A user account was created. Subject: Account Name: d.morales Account Domain: LABCORP. New Account: Account Name: backup-svc-temp Account Domain: LABCORP."',
        'Information,2026-11-10 21:17:42,Microsoft-Windows-Security-Auditing,4728,Security Group Management,d.morales,DC-LAB-01,Audit Success,"A member was added to a security-enabled global group. Subject: Account Name: d.morales. Member: Account Name: backup-svc-temp. Group: Group Name: Domain Admins Group Domain: LABCORP."',
        'Information,2026-11-10 21:18:30,Service Control Manager,7045,None,d.morales,SRV-APP-02,None,"A service was installed in the system. Service Name: LabUpdaterSvc Service File Name: C:\\ProgramData\\Updater\\svc.exe Service Type: user mode service Service Start Type: auto start Service Account: LocalSystem."',
        'Information,2026-11-10 21:19:12,Microsoft-Windows-PowerShell,4104,Execute a Remote Command,d.morales,SRV-APP-02,None,"Creating Scriptblock text (1 of 1): powershell.exe -NoProfile -EncodedCommand UwB0AGEAcgB0AC0AUwBsAGUAZQBwACAAMQAwAA=="',
        'Information,2026-11-10 21:20:05,Microsoft-Windows-Security-Auditing,1102,Audit Log Cleared,d.morales,SRV-APP-02,Audit Success,"The audit log was cleared. Subject: Account Name: d.morales Account Domain: LABCORP."'
      ].join('\n')
    }
  };

  globalScope.WINSEC_DEMO_SAMPLES = DEMO_SAMPLES;
})(typeof window !== 'undefined' ? window : globalThis);
