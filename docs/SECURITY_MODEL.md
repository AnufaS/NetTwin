# NetTwin Secure — Security Verification Model

## 1. Zero Trust and Segmentation Principles

NetTwin Secure enforces network defense-in-depth through formal network segmentation zones:

| Zone | Permitted Inbound Sources | Permitted Outbound Destinations | Typical Services |
| :--- | :--- | :--- | :--- |
| **External** | None (Untrusted perimeter) | DMZ (HTTP/HTTPS only) | Internet gateway |
| **DMZ** | External, Employee | Application tier | Web server (80, 443) |
| **Employee** | Management (Audit) | DMZ Web portal, SIEM | Workstations (DHCP) |
| **Management**| Admin console | Core routers, Firewalls, App, DB | SSH (22), SNMP |
| **Application**| DMZ Web tier, Management | Database tier | Business API (8080) |
| **Database** | Application tier (SQL port only)| None (Storage back-end) | PostgreSQL (5432) |
| **Monitoring** | All internal zones (Syslog/NetFlow)| Management | SIEM, IDS collector |

---

## 2. Firewall Rule Evaluation Order and Semantics

1. **Priority Ordering:** Rules are sorted in strictly ascending numerical order (`priority=1` is evaluated before `priority=10`).
2. **First-Match Wins:** As soon as a packet satisfies `src_zone`, `dst_zone`, `src_node`, `dst_node`, `protocol`, and `dst_port`, the matching rule's action (`ALLOW` or `DENY`) is returned immediately.
3. **Default-Deny Rule:** If no explicit rule matches the incoming packet, the system executes an implicit rule (`FW-099`, Priority 999): **DENY ALL**.

---

## 3. Mandatory Security Policies

The deterministic security verification engine tests all candidate topologies against seven core policies:

1. **POL-001 (CRITICAL): Forbid Direct Employee-to-Database Access**
   - *Rationale:* User endpoints must never have direct TCP connectivity to production databases. Enforces 3-tier architecture.
2. **POL-002 (CRITICAL): Forbid External Direct Database Access**
   - *Rationale:* Prevents public Internet scanning and direct SQL injection/ransomware exploits from untrusted networks.
3. **POL-003 (HIGH): Block External Access to Management Ports**
   - *Rationale:* Forbids exposing ports 22 (SSH), 3389 (RDP), 8443, 23 (Telnet), and 8080 to the External zone.
4. **POL-004 (HIGH): Prevent Unauthorized Lateral Movement (DMZ to Database)**
   - *Rationale:* A compromised DMZ web server must not be able to pivot directly into backend data stores.
5. **POL-005 (HIGH): Ensure Critical Service Reachability**
   - *Rationale:* Essential production servers (`web_srv`, `app_srv`, `db_srv`) must remain enabled and topologically reachable.
6. **POL-006 (HIGH): Detect Overly Permissive Rules (ANY-to-ANY)**
   - *Rationale:* Rules granting `ALLOW ANY -> ANY` are flagged as critical perimeter bypasses.
7. **POL-007 (MEDIUM): Detect Conflicting or Shadowed Rules**
   - *Rationale:* Detects dead rules where an earlier, broader rule causes a subsequent rule to never trigger.
