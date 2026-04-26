<img width="447" height="334" alt="image" src="https://github.com/user-attachments/assets/632442d8-f5b7-4be5-96f5-8aef98150d63" />
6. Detection and Analysis
Splunk was used to analyse the logs and detect suspicious activity patterns.
6.1 Failed Login Detection
index=* source="/var/log/auth.log" "Failed password"
This query identifies repeated failed login attempts, which may indicate brute-force behaviour.

6.2 Successful Login Detection
index=* source="/var/log/auth.log" "Accepted password"
This shows successful authentication events.
<img width="602" height="217" alt="image" src="https://github.com/user-attachments/assets/ef0905bc-996a-4581-9eb4-44e88fd71999" />
