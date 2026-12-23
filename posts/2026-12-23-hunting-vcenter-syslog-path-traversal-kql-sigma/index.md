---
title: "Hunting vCenter Syslog Path Traversal: KQL and Sigma for CVE-2026-59310"
date: 2026-12-23
summary: "A defensive hunt guide for CVE-2026-59310, with telemetry prerequisites, KQL queries and Sigma rules to investigate vCenter Syslog path-traversal activity."
category: guides
cve: CVE-2026-59310
tags: [vmware, vcenter, detection-engineering, kql, sigma, incident-response]
---

::cve{id="CVE-2026-59310"}

## What defenders are hunting

[CVE-2026-59310](https://nvd.nist.gov/vuln/detail/CVE-2026-59310) is a critical directory-traversal vulnerability in the VMware vCenter Syslog server. Broadcom states that a network-reachable attacker may use it to execute arbitrary code. The CVSS v3.1 score is 9.8, and CISA added it to the Known Exploited Vulnerabilities catalog on August 18, 2026.

This is a defensive hunting guide, not an exploitation guide. The aim is to answer three questions:

1. Did a vCenter-facing service receive path-traversal-looking input?
2. Did the appliance exhibit unusual process, file, or outbound-network activity near that time?
3. Is the instance patched to the applicable fixed release?

Treat a path-traversal string as a lead, not proof of compromise. Scanners, research activity, and malformed requests can produce similar text. A high-confidence finding usually joins an ingress event to an appliance-side change or outbound connection.

:::callout{type="critical" title="Patch first, then investigate"}
Broadcom lists no workaround for CVE-2026-59310. Upgrade affected vCenter deployments to the fixed release for their branch, then preserve and investigate relevant logs rather than treating a patch as evidence that no compromise occurred.
:::

## Scope and collection prerequisites

Start by defining the vCenter appliances in scope and their approved management networks. Then confirm that these sources are retained centrally and can be correlated on a common time zone:

- Reverse-proxy, load-balancer, firewall, or web-access logs for traffic to vCenter.
- vCenter Server Appliance (VCSA) syslog, including the service and proxy logs your deployment forwards.
- Linux process, file, and network telemetry from the VCSA where an approved sensor is deployed.
- DNS, proxy, or firewall egress records for the appliance IPs.
- vCenter version and patch inventory.

Do not assume field names or log text below will match your collector. Test each query against a small known-good sample first, map fields to your schema, and baseline normal maintenance and backup windows. If your VCSA is not forwarding enough appliance telemetry to support a host-level hunt, use network and proxy logs for initial triage and improve collection after the incident.

## KQL: find traversal-like input in vCenter logs

The first query looks for common encoded and unencoded traversal markers in VCSA syslog. It is intentionally broad. Replace `VCenterHosts` with your appliance hostnames and tune the time range for the incident window.

```kql
let VCenterHosts = dynamic(["vcsa-01", "vcenter-prod"]);
let Lookback = 30d;
Syslog
| where TimeGenerated >= ago(Lookback)
| where Computer in~ (VCenterHosts)
| extend Message = tostring(SyslogMessage)
| where Message has_any (
    "../", "..\\", "%2e%2e", "%2E%2E", "%252e%252e", "%252E%252E", "%c0%ae")
| project TimeGenerated, Computer, ProcessName, Facility, SeverityLevel, Message
| order by TimeGenerated desc
```

A separate access-log or proxy query is useful because the original request may be visible there even when it is absent from appliance syslog. The example below uses `CommonSecurityLog`; adapt the URL and source fields for your firewall, WAF, or proxy connector.

```kql
let VCenterIPs = dynamic(["10.20.30.40", "10.20.30.41"]);
CommonSecurityLog
| where TimeGenerated >= ago(30d)
| where DestinationIP in (VCenterIPs) or DestinationHostName has "vcenter"
| extend Uri = tostring(coalesce(RequestURL, AdditionalExtensions, Message))
| where Uri has_any (
    "../", "..%2f", "..%2F", "%2e%2e", "%2E%2E", "%252e%252e", "%252E%252E")
| project TimeGenerated, SourceIP, DestinationIP, DestinationHostName,
          DeviceProduct, RequestMethod, Uri, Activity, Message
| order by TimeGenerated desc
```

Enrich hits with the originating address, requested host, user agent, response status, and any nearby authentication or administrative activity. Prioritize sources outside approved management ranges, first-seen sources, and repeated requests that coincide with appliance-side events.

## KQL: hunt for suspicious appliance activity after an ingress hit

Where Linux audit or EDR telemetry from the VCSA is available in `DeviceProcessEvents`, look for interpreters or transfer tools spawned by a service or proxy parent. This is a correlation lead, not a CVE-specific signature: validate every result against approved vCenter operations before escalating.

```kql
let VCenterHosts = dynamic(["vcsa-01", "vcenter-prod"]);
let StartTime = ago(30d);
DeviceProcessEvents
| where TimeGenerated >= StartTime
| where DeviceName in~ (VCenterHosts)
| where InitiatingProcessFileName in~ (
    "rhttpproxy", "envoy", "syslog-ng", "vmware-syslog", "vpxd", "vpxd-svcs")
| where FileName in~ (
    "sh", "bash", "dash", "python", "python3", "perl", "curl", "wget", "nc", "ncat", "socat")
| project TimeGenerated, DeviceName, AccountName,
          InitiatingProcessFileName, InitiatingProcessCommandLine,
          FileName, ProcessCommandLine, ProcessId
| order by TimeGenerated desc
```

Pair this with egress telemetry from the same appliance. Start with a baseline rather than a hard-coded destination blocklist; vCenter may legitimately contact approved identity, update, backup, and monitoring systems.

```kql
let VCenterHosts = dynamic(["vcsa-01", "vcenter-prod"]);
DeviceNetworkEvents
| where TimeGenerated >= ago(30d)
| where DeviceName in~ (VCenterHosts)
| where InitiatingProcessFileName in~ (
    "sh", "bash", "dash", "python", "python3", "perl", "curl", "wget", "nc", "ncat", "socat")
| project TimeGenerated, DeviceName, InitiatingProcessFileName,
          InitiatingProcessCommandLine, RemoteIP, RemotePort,
          RemoteUrl, Protocol
| order by TimeGenerated desc
```

If you do not have an endpoint sensor on the appliance, use firewall or flow logs instead and investigate new outbound destinations from the VCSA during the same window as any traversal hit.

## Sigma: portable starting rules

Sigma is most useful here as a portable expression of the detection idea. VMware/vCenter does not have a universal Sigma logsource, so the rules below use a custom `vmware` product and `vcenter` service. Your pipeline must map the normalized `message` field to the VCSA or related proxy logs you actually collect.

### Traversal markers in vCenter-related logs

```sigma
title: VMware vCenter Syslog Path Traversal Markers
id: 0e0ac58f-78be-4fb3-9213-8ff4e99e0d6c
status: experimental
description: Detects traversal-like markers in logs collected from a VMware vCenter Server Appliance or its vCenter-facing proxy. Validate against local log formats and authorized testing activity.
references:
    - https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/38017
    - https://nvd.nist.gov/vuln/detail/CVE-2026-59310
author: ThreatSeer Research
date: 2026-12-23
tags:
    - attack.initial-access
    - cve.2026-59310
logsource:
    product: vmware
    service: vcenter
detection:
    selection:
        message|contains:
            - '../'
            - '..\\'
            - '%2e%2e'
            - '%2E%2E'
            - '%252e%252e'
            - '%252E%252E'
            - '%c0%ae'
    condition: selection
falsepositives:
    - Authorized security testing
    - Vulnerability scanning
    - Malformed requests recorded by a proxy or web service
level: high
```

### Service-parented interpreters and transfer utilities

Use this only where appliance process telemetry is collected and mapped into the chosen backend. It does not prove exploitation, but it can surface a process tree worth investigating when joined to the ingress hunt.

```sigma
title: Unusual Interpreter or Transfer Utility Spawned by vCenter Service
id: 44fc2d13-6eb5-43d9-a075-2a8263596dd4
status: experimental
description: Detects a vCenter-related service or proxy process spawning an interpreter or network utility. Tune parent process names to the VCSA build and local telemetry.
references:
    - https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/38017
author: ThreatSeer Research
date: 2026-12-23
tags:
    - attack.execution
    - attack.t1059
logsource:
    product: linux
    category: process_creation
detection:
    parent:
        ParentImage|endswith:
            - '/rhttpproxy'
            - '/envoy'
            - '/syslog-ng'
            - '/vmware-syslog'
            - '/vpxd'
            - '/vpxd-svcs'
    child:
        Image|endswith:
            - '/sh'
            - '/bash'
            - '/dash'
            - '/python'
            - '/python3'
            - '/perl'
            - '/curl'
            - '/wget'
            - '/nc'
            - '/ncat'
            - '/socat'
    condition: parent and child
falsepositives:
    - Approved vCenter maintenance or support activity
    - Local automation that intentionally invokes these tools
level: high
```

## Triage: turn a hit into a decision

For each candidate, preserve the raw event and build a timeline around it. Record the source address, destination, log source, exact timestamp, request path as logged, response metadata, and the appliance version. Then look for corroboration in the following order:

1. A matching proxy, firewall, or VCSA log entry.
2. A process, file, account, service, scheduled-task, or configuration change on the appliance shortly after the request.
3. New or unusual egress from the VCSA.
4. Administrative changes in vCenter or connected ESXi infrastructure that cannot be tied to an approved change.
5. Gaps in expected log delivery, which can be a containment and visibility issue even when it is not evidence of exploitation.

Do not delete logs or reboot the appliance solely to clear an alert. Follow your incident-response process, preserve volatile evidence where your procedures permit, and involve the vSphere owner before disruptive containment. If compromise is plausible, restrict management-plane access using your approved emergency controls while preserving the ability to investigate.

## Remediation and validation

Broadcom's response matrix for VMSA-2026-0006 lists fixed releases including vCenter 9.1.0.0300, 9.0.2.0100, and vCenter 8.0 U3k or U2f as applicable to the deployed branch. Consult the advisory for the exact product and branch rather than applying a version from another release line. Broadcom's advisory lists no workaround.

After upgrading:

- Verify the running version against the applicable fixed release in the advisory.
- Restrict vCenter management access to approved networks and administrative paths.
- Confirm the VCSA, its proxy layer, and relevant network devices are forwarding logs to your central platform.
- Re-run the ingress and post-exploitation hunts across the period before and after remediation.
- Document any exceptions, planned maintenance, and false-positive patterns so future alerts are faster to triage.

## In Warden

Warden can keep CVE-2026-59310 in view alongside the affected VMware products, severity, CISA KEV status, exploit references, and related threat reporting. Use that context to prioritize a verified asset inventory and direct the hunt to the vCenter appliances that are actually exposed or unpatched. Detection queries still need to be validated against the log sources and schema in your environment.

## Sources

- [Broadcom VMSA-2026-0006.1](https://support.broadcom.com/web/ecx/support-content-notification/-/external/content/SecurityAdvisories/0/38017)
- [NVD: CVE-2026-59310](https://nvd.nist.gov/vuln/detail/CVE-2026-59310)
- [CISA Known Exploited Vulnerabilities Catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-59310)
- [Broadcom IDPS signature update for CVE-2026-59309 and CVE-2026-59310](https://knowledge.broadcom.com/external/article/457644/idps-signature-update-for-cve202622719-c.html)
