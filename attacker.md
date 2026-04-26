6.3 Attacker Identification
index=* source="/var/log/auth.log" "Failed password"
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats count by src_ip
This query identifies the source IP responsible for the attack
<img width="602" height="274" alt="image" src="https://github.com/user-attachments/assets/7b742f38-b07c-4b10-a108-6d2d73634164" />
6.4 Privilege Escalation Detection
index=* source="/var/log/auth.log" "sudo"
This detects administrative actions performed after login.
<img width="602" height="223" alt="image" src="https://github.com/user-attachments/assets/e8e2184b-cf2e-47da-9f9d-8f68bb106181" />
6.5 Correlation of Events
index=* source="/var/log/auth.log" ("Failed password" OR "Accepted password")
| rex "from (?<src_ip>\d+\.\d+\.\d+\.\d+)"
| stats 
count(eval(searchmatch("Failed password"))) as failed,
count(eval(searchmatch("Accepted password"))) as success
by src_ip
| where failed > 3 AND success > 0
This query correlates failed and successful logins, indicating a possible compromised account.
<img width="602" height="278" alt="image" src="https://github.com/user-attachments/assets/e9b33474-8c94-40c1-8d8f-5c3673761101" />
