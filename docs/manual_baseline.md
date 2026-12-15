# Measuring the manual baseline (return on time)

There is no published figure for how long a manual vulnerability check of a small system
takes, so measure it yourself. Your own timed experiment is primary data, which is
stronger evidence in an FYP than a borrowed number.

## Procedure

Do this on the same targets you scan with VulnScan (e.g. Juice Shop and Metasploitable 2).
Ideally ask 2-3 classmates with security knowledge to do it too, and use the average.

Start a stopwatch and record the time for each stage:

| Stage | What to do by hand | Record |
|---|---|---|
| Host | Run Nmap with `-sV` and read the output | minutes per host |
| Services | For each open service, search NVD for its product/version and note the CVEs | minutes per service |
| Findings | For each CVE or problem found, read the advisory and write down the fix | minutes per finding |
| Report | Write a short report for the business owner | minutes for the report |

Divide each stage's total time by the number of hosts, services or findings.

## Enter the results

In `vulnscan/config.yaml`:

```yaml
business:
  manual_baseline:
    minutes_per_host: 10        # your measured averages
    minutes_per_service: 12
    minutes_per_finding: 15
    report_minutes: 90
    measured_by: "3 participants, Juice Shop + Metasploitable 2, Dec 2026"
```

From then on, every report compares VulnScan's measured time with this baseline and shows
the minutes saved and how many times faster VulnScan is. No money figure is needed. Include the measurement table in your
evaluation chapter.
