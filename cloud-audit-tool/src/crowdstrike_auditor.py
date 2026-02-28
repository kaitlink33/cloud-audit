"""
CrowdStrike Security Auditor
Audits sensor coverage, prevention policy settings, and detection hygiene
via the CrowdStrike Falcon API (OAuth2).
"""

import logging
import os
import requests

logger = logging.getLogger(__name__)

CROWDSTRIKE_BASE_URL = os.environ.get("CROWDSTRIKE_BASE_URL", "https://api.crowdstrike.com")


class CrowdStrikeAuditor:
    """
    Authenticates with the CrowdStrike Falcon API and runs security checks.

    Required environment variables:
        CROWDSTRIKE_CLIENT_ID     - OAuth2 client ID
        CROWDSTRIKE_CLIENT_SECRET - OAuth2 client secret

    Optional:
        CROWDSTRIKE_BASE_URL      - Override API base URL (default: https://api.crowdstrike.com)
    """

    def __init__(self):
        self.client_id = os.environ.get("CROWDSTRIKE_CLIENT_ID")
        self.client_secret = os.environ.get("CROWDSTRIKE_CLIENT_SECRET")
        self.findings = []
        self.token = None
        self.session = requests.Session()

        if not self.client_id or not self.client_secret:
            raise RuntimeError(
                "CrowdStrike credentials not found. "
                "Set CROWDSTRIKE_CLIENT_ID and CROWDSTRIKE_CLIENT_SECRET environment variables."
            )
        self._authenticate()

    def _authenticate(self):
        """Obtain an OAuth2 bearer token."""
        resp = self.session.post(
            f"{CROWDSTRIKE_BASE_URL}/oauth2/token",
            data={
                "client_id": self.client_id,
                "client_secret": self.client_secret,
            },
        )
        resp.raise_for_status()
        self.token = resp.json()["access_token"]
        self.session.headers.update({"Authorization": f"Bearer {self.token}"})
        logger.info("CrowdStrike OAuth2 authentication successful.")

    def _get(self, path, params=None):
        resp = self.session.get(f"{CROWDSTRIKE_BASE_URL}{path}", params=params)
        resp.raise_for_status()
        return resp.json()

    def _add_finding(self, check, severity, title, description, resource="N/A", recommendation=""):
        self.findings.append({
            "source": "CrowdStrike",
            "check": check,
            "severity": severity,
            "title": title,
            "description": description,
            "resource": resource,
            "recommendation": recommendation,
        })

    def run(self):
        checks = [
            ("sensor_coverage", self.check_sensor_coverage),
            ("prevention_policies", self.check_prevention_policies),
            ("stale_hosts", self.check_stale_hosts),
            ("unresolved_detections", self.check_unresolved_detections),
            ("reduced_functionality", self.check_reduced_functionality_hosts),
        ]
        for name, fn in checks:
            logger.info(f"  Running check: {name}")
            try:
                fn()
            except Exception as e:
                logger.warning(f"  Check '{name}' failed: {e}")
        return self.findings

    # ─── Sensor Coverage ───────────────────────────────────────────────────────

    def check_sensor_coverage(self):
        """
        Compare hosts with sensors vs all hosts to identify coverage gaps.
        A real implementation would cross-reference asset inventory.
        Here we flag hosts not seen for >7 days as potential coverage gaps.
        """
        # Get all host IDs
        data = self._get("/devices/queries/devices/v1", params={"limit": 500})
        host_ids = data.get("resources", [])

        if not host_ids:
            self._add_finding(
                check="sensor_coverage",
                severity="HIGH",
                title="No Hosts Returned from CrowdStrike API",
                description="The Falcon API returned no host records. This may indicate an API scope issue or no enrolled devices.",
                resource="crowdstrike::hosts",
                recommendation="Verify API client scopes include 'Hosts: Read'. Ensure sensors are enrolled.",
            )
            return

        logger.debug(f"Found {len(host_ids)} hosts in CrowdStrike.")

        # Fetch details for coverage analysis
        details = self._get("/devices/entities/devices/v2", params={"ids": host_ids[:100]})
        hosts = details.get("resources", [])

        from datetime import datetime, timezone, timedelta
        threshold = datetime.now(timezone.utc) - timedelta(days=7)

        stale_count = 0
        for host in hosts:
            last_seen_str = host.get("last_seen")
            if last_seen_str:
                last_seen = datetime.fromisoformat(last_seen_str.replace("Z", "+00:00"))
                if last_seen < threshold:
                    stale_count += 1

        if stale_count > 0:
            pct = round((stale_count / len(hosts)) * 100, 1)
            self._add_finding(
                check="sensor_coverage",
                severity="MEDIUM" if pct < 20 else "HIGH",
                title=f"Sensor Coverage Gap: {stale_count} Hosts Not Seen in 7+ Days",
                description=f"{stale_count} of {len(hosts)} hosts ({pct}%) have not checked in with CrowdStrike in over 7 days.",
                resource="crowdstrike::hosts",
                recommendation="Investigate offline hosts. Verify sensor health, network connectivity, and deployment pipeline.",
            )

    # ─── Prevention Policies ───────────────────────────────────────────────────

    def check_prevention_policies(self):
        """Check that prevention policies have critical protections enabled."""
        data = self._get("/policy/queries/prevention/v1")
        policy_ids = data.get("resources", [])

        if not policy_ids:
            self._add_finding(
                check="prevention_policies",
                severity="MEDIUM",
                title="No CrowdStrike Prevention Policies Found",
                description="No prevention policies were returned from the Falcon API.",
                resource="crowdstrike::prevention_policies",
                recommendation="Create and assign prevention policies to all host groups.",
            )
            return

        details = self._get("/policy/entities/prevention/v1", params={"ids": policy_ids})
        policies = details.get("resources", [])

        critical_settings = [
            ("sensor_anti_tampering", "Sensor Anti-Tampering"),
            ("upload_unknown_executables", "Upload Unknown Executables for Analysis"),
        ]

        for policy in policies:
            if not policy.get("enabled"):
                self._add_finding(
                    check="prevention_policies",
                    severity="HIGH",
                    title="CrowdStrike Prevention Policy Is Disabled",
                    description=f"Prevention policy '{policy.get('name')}' is not enabled.",
                    resource=f"crowdstrike::policy/{policy.get('id')}",
                    recommendation="Enable all active prevention policies. Disabled policies provide no protection.",
                )

            settings = {s["id"]: s for s in policy.get("prevention_settings", []) if isinstance(s, dict)}
            for setting_id, setting_name in critical_settings:
                setting = settings.get(setting_id)
                if setting and not setting.get("value", {}).get("enabled", True):
                    self._add_finding(
                        check="prevention_policies",
                        severity="HIGH",
                        title=f"Prevention Policy Missing: {setting_name}",
                        description=f"Policy '{policy.get('name')}' has '{setting_name}' disabled.",
                        resource=f"crowdstrike::policy/{policy.get('id')}",
                        recommendation=f"Enable '{setting_name}' in all prevention policies.",
                    )

    # ─── Stale Hosts ───────────────────────────────────────────────────────────

    def check_stale_hosts(self):
        """Identify hosts that have not checked in for over 30 days."""
        from datetime import datetime, timezone, timedelta

        threshold = datetime.now(timezone.utc) - timedelta(days=30)
        # Filter by last_seen using FQL
        fql = f"last_seen:<'{threshold.strftime('%Y-%m-%dT%H:%M:%SZ')}'"

        data = self._get("/devices/queries/devices/v1", params={"filter": fql, "limit": 500})
        stale_ids = data.get("resources", [])

        if stale_ids:
            self._add_finding(
                check="stale_hosts",
                severity="MEDIUM",
                title=f"{len(stale_ids)} Hosts Have Not Checked In for 30+ Days",
                description=f"{len(stale_ids)} host(s) have not reported to CrowdStrike Falcon in over 30 days.",
                resource="crowdstrike::hosts",
                recommendation="Decommission or investigate stale hosts. Unmanaged endpoints are a blind spot.",
            )

    # ─── Unresolved Detections ─────────────────────────────────────────────────

    def check_unresolved_detections(self):
        """Check for open/unresolved detections that need triage."""
        data = self._get(
            "/detects/queries/detects/v1",
            params={"filter": "status:'new'+status:'in_progress'", "limit": 100},
        )
        detection_ids = data.get("resources", [])
        total = data.get("meta", {}).get("pagination", {}).get("total", len(detection_ids))

        if total > 0:
            severity = "CRITICAL" if total > 50 else "HIGH" if total > 10 else "MEDIUM"
            self._add_finding(
                check="unresolved_detections",
                severity=severity,
                title=f"{total} Unresolved CrowdStrike Detections",
                description=f"There are {total} open detection(s) in CrowdStrike Falcon with status 'new' or 'in_progress'.",
                resource="crowdstrike::detections",
                recommendation="Triage and resolve open detections. High detection backlogs increase dwell time risk.",
            )

    # ─── Reduced Functionality Mode ────────────────────────────────────────────

    def check_reduced_functionality_hosts(self):
        """Find hosts running in Reduced Functionality Mode (RFM)."""
        data = self._get(
            "/devices/queries/devices/v1",
            params={"filter": "reduced_functionality_mode:'yes'", "limit": 500},
        )
        rfm_ids = data.get("resources", [])

        if rfm_ids:
            self._add_finding(
                check="reduced_functionality",
                severity="HIGH",
                title=f"{len(rfm_ids)} Hosts in Reduced Functionality Mode",
                description=(
                    f"{len(rfm_ids)} host(s) are running the CrowdStrike sensor in Reduced Functionality Mode (RFM). "
                    "Hosts in RFM have limited protection capabilities."
                ),
                resource="crowdstrike::hosts",
                recommendation="Investigate RFM hosts — common causes include OS incompatibility or kernel issues. Update or reinstall sensors.",
            )
