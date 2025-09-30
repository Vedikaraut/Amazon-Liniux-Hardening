# Amazon Linux 2023 CIS Hardening Toolkit

This repository provides a self-contained Bash utility, `cis-al2023.sh`, for auditing and remediating Amazon Linux 2023 instances against the CIS Benchmark. The script offers:

* **Interactive menu** with a "Fix" option for failed controls.
* **Automated checks** covering core Level 1 server and workstation recommendations.
* **On-demand remediation** so configuration changes only occur when requested.
* **Exportable reports** (CSV, JSON, HTML, and PDF/text fallback) for sharing assessment results.

## Requirements

* Amazon Linux 2023 (or compatible) system.
* Root privileges (the script manages system services and permissions).
* Optional tools for richer exports:
  * [`pandoc`](https://pandoc.org) *or* `enscript` + `ps2pdf` for generating PDF reports.

## Usage

1. Copy the repository to the target Amazon Linux 2023 host.
2. Run the script as root:

   ```bash
   chmod +x cis-al2023.sh
   sudo ./cis-al2023.sh
   ```

3. From the menu you can:
   * Run the full CIS assessment.
   * Review a colorized compliance summary.
   * Select individual failed controls and apply the provided remediation logic.
   * Export the most recent results to CSV, JSON, HTML, or PDF (with graceful fallback to text if no PDF converter is available).

4. For automation, non-interactive commands are supported:

   ```bash
   sudo ./cis-al2023.sh assess                # Run once and print the summary
   sudo ./cis-al2023.sh export csv           # Export the last results to CSV
   sudo ./cis-al2023.sh remediate            # Launch remediation selector
   ```

Assessment history, logs, and exported artifacts are stored under the `results/` directory.

> **Note:** Remediation applies targeted changes (e.g., updating sysctl values, adjusting file permissions, masking services) and writes changes to hardened configuration files such as `/etc/sysctl.d/99-cis-hardening.conf`. Review each fix to ensure it aligns with your organization’s policies before applying in production.
