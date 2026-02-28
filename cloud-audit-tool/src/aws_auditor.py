"""
AWS Security Auditor
Checks IAM, S3, EC2, CloudTrail, Security Groups, and MFA configurations.
"""

import logging
import boto3
from botocore.exceptions import ClientError, NoCredentialsError, ProfileNotFound

logger = logging.getLogger(__name__)


class AWSAuditor:
    def __init__(self, profile="default", region="us-east-1"):
        self.profile = profile
        self.region = region
        self.findings = []
        self._init_session()

    def _init_session(self):
        try:
            self.session = boto3.Session(profile_name=self.profile, region_name=self.region)
            self.iam = self.session.client("iam")
            self.s3 = self.session.client("s3")
            self.ec2 = self.session.client("ec2")
            self.cloudtrail = self.session.client("cloudtrail")
            logger.info(f"AWS session initialized (profile={self.profile}, region={self.region})")
        except ProfileNotFound:
            raise RuntimeError(f"AWS profile '{self.profile}' not found. Check ~/.aws/credentials.")
        except NoCredentialsError:
            raise RuntimeError("No AWS credentials found. Configure via 'aws configure'.")

    def _add_finding(self, check, severity, title, description, resource="N/A", recommendation=""):
        self.findings.append({
            "source": "AWS",
            "check": check,
            "severity": severity,
            "title": title,
            "description": description,
            "resource": resource,
            "recommendation": recommendation,
        })

    def run(self, checks):
        check_map = {
            "iam": self.check_iam_policies,
            "s3": self.check_s3_buckets,
            "ec2": self.check_ec2_instances,
            "cloudtrail": self.check_cloudtrail,
            "security_groups": self.check_security_groups,
            "mfa": self.check_mfa,
        }
        for check in checks:
            if check in check_map:
                logger.info(f"  Running check: {check}")
                try:
                    check_map[check]()
                except ClientError as e:
                    logger.warning(f"  Skipped '{check}': {e.response['Error']['Message']}")
        return self.findings

    # ─── IAM ───────────────────────────────────────────────────────────────────

    def check_iam_policies(self):
        """Check for overly permissive IAM policies attached to users."""
        logger.debug("Checking IAM user policies...")
        users = self.iam.list_users().get("Users", [])

        for user in users:
            username = user["UserName"]

            # Check for inline policies with wildcard actions
            inline = self.iam.list_user_policies(UserName=username).get("PolicyNames", [])
            for policy_name in inline:
                doc = self.iam.get_user_policy(UserName=username, PolicyName=policy_name)
                statements = doc["PolicyDocument"].get("Statement", [])
                for stmt in statements:
                    actions = stmt.get("Action", [])
                    if isinstance(actions, str):
                        actions = [actions]
                    if "*" in actions and stmt.get("Effect") == "Allow":
                        self._add_finding(
                            check="iam",
                            severity="HIGH",
                            title="IAM User Has Wildcard Action Policy",
                            description=f"User '{username}' has inline policy '{policy_name}' allowing Action: '*'.",
                            resource=f"iam::user/{username}",
                            recommendation="Replace wildcard actions with least-privilege permissions.",
                        )

            # Check for direct AdministratorAccess attachment
            attached = self.iam.list_attached_user_policies(UserName=username).get("AttachedPolicies", [])
            for policy in attached:
                if policy["PolicyName"] == "AdministratorAccess":
                    self._add_finding(
                        check="iam",
                        severity="CRITICAL",
                        title="IAM User Has AdministratorAccess Policy",
                        description=f"User '{username}' has the AWS managed AdministratorAccess policy attached directly.",
                        resource=f"iam::user/{username}",
                        recommendation="Use roles instead of direct user policies. Apply least-privilege access.",
                    )

        # Check for unused access keys (>90 days)
        for user in users:
            username = user["UserName"]
            keys = self.iam.list_access_keys(UserName=username).get("AccessKeyMetadata", [])
            for key in keys:
                if key["Status"] == "Active":
                    from datetime import datetime, timezone
                    created = key["CreateDate"].replace(tzinfo=timezone.utc)
                    age_days = (datetime.now(timezone.utc) - created).days
                    if age_days > 90:
                        self._add_finding(
                            check="iam",
                            severity="MEDIUM",
                            title="IAM Access Key Older Than 90 Days",
                            description=f"User '{username}' has an active access key ({key['AccessKeyId']}) that is {age_days} days old.",
                            resource=f"iam::user/{username}/key/{key['AccessKeyId']}",
                            recommendation="Rotate access keys every 90 days as per CIS AWS Benchmark 1.14.",
                        )

    # ─── S3 ────────────────────────────────────────────────────────────────────

    def check_s3_buckets(self):
        """Check S3 buckets for public access and missing encryption."""
        buckets = self.s3.list_buckets().get("Buckets", [])
        logger.debug(f"Checking {len(buckets)} S3 buckets...")

        for bucket in buckets:
            name = bucket["Name"]

            # Public access block check
            try:
                pab = self.s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                if not all(pab.values()):
                    self._add_finding(
                        check="s3",
                        severity="HIGH",
                        title="S3 Bucket Public Access Not Fully Blocked",
                        description=f"Bucket '{name}' does not have all Public Access Block settings enabled.",
                        resource=f"s3:::{name}",
                        recommendation="Enable all four S3 Block Public Access settings on the bucket.",
                    )
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchPublicAccessBlockConfiguration":
                    self._add_finding(
                        check="s3",
                        severity="HIGH",
                        title="S3 Bucket Has No Public Access Block Configuration",
                        description=f"Bucket '{name}' has no Public Access Block configuration set.",
                        resource=f"s3:::{name}",
                        recommendation="Configure Block Public Access for this bucket.",
                    )

            # Encryption check
            try:
                self.s3.get_bucket_encryption(Bucket=name)
            except ClientError as e:
                if e.response["Error"]["Code"] == "ServerSideEncryptionConfigurationNotFoundError":
                    self._add_finding(
                        check="s3",
                        severity="MEDIUM",
                        title="S3 Bucket Server-Side Encryption Not Enabled",
                        description=f"Bucket '{name}' does not have default server-side encryption configured.",
                        resource=f"s3:::{name}",
                        recommendation="Enable SSE-S3 or SSE-KMS encryption on this bucket.",
                    )

            # Versioning check
            versioning = self.s3.get_bucket_versioning(Bucket=name)
            if versioning.get("Status") != "Enabled":
                self._add_finding(
                    check="s3",
                    severity="LOW",
                    title="S3 Bucket Versioning Disabled",
                    description=f"Bucket '{name}' does not have versioning enabled.",
                    resource=f"s3:::{name}",
                    recommendation="Enable versioning to protect against accidental deletion and ransomware.",
                )

    # ─── EC2 ───────────────────────────────────────────────────────────────────

    def check_ec2_instances(self):
        """Check EC2 instances for IMDSv2 enforcement and public IPs."""
        response = self.ec2.describe_instances()
        instances = [i for r in response["Reservations"] for i in r["Instances"]]
        logger.debug(f"Checking {len(instances)} EC2 instances...")

        for inst in instances:
            iid = inst["InstanceId"]
            state = inst.get("State", {}).get("Name", "unknown")
            if state == "terminated":
                continue

            # IMDSv2 check
            metadata_options = inst.get("MetadataOptions", {})
            if metadata_options.get("HttpTokens") != "required":
                self._add_finding(
                    check="ec2",
                    severity="HIGH",
                    title="EC2 Instance Not Enforcing IMDSv2",
                    description=f"Instance '{iid}' allows IMDSv1 (HttpTokens != required). Vulnerable to SSRF-based metadata theft.",
                    resource=f"ec2::instance/{iid}",
                    recommendation="Set HttpTokens=required to enforce IMDSv2 on all EC2 instances.",
                )

            # Public IP check
            if inst.get("PublicIpAddress"):
                self._add_finding(
                    check="ec2",
                    severity="LOW",
                    title="EC2 Instance Has Public IP Address",
                    description=f"Instance '{iid}' has a public IP ({inst['PublicIpAddress']}). Review if exposure is intentional.",
                    resource=f"ec2::instance/{iid}",
                    recommendation="Use NAT Gateways or load balancers instead of direct public IPs where possible.",
                )

    # ─── CloudTrail ────────────────────────────────────────────────────────────

    def check_cloudtrail(self):
        """Ensure CloudTrail is enabled and logging to all regions."""
        trails = self.cloudtrail.describe_trails(includeShadowTrails=True).get("trailList", [])
        logger.debug(f"Checking {len(trails)} CloudTrail trails...")

        if not trails:
            self._add_finding(
                check="cloudtrail",
                severity="CRITICAL",
                title="No CloudTrail Trails Found",
                description="No AWS CloudTrail trails are configured in this account.",
                resource="cloudtrail::account",
                recommendation="Enable CloudTrail with multi-region logging and log file validation.",
            )
            return

        multi_region = any(t.get("IsMultiRegionTrail") for t in trails)
        if not multi_region:
            self._add_finding(
                check="cloudtrail",
                severity="HIGH",
                title="No Multi-Region CloudTrail Trail",
                description="None of the CloudTrail trails cover multiple regions.",
                resource="cloudtrail::account",
                recommendation="Enable a multi-region trail to capture activity across all AWS regions.",
            )

        for trail in trails:
            name = trail.get("Name", "unknown")

            # Log file validation
            if not trail.get("LogFileValidationEnabled"):
                self._add_finding(
                    check="cloudtrail",
                    severity="MEDIUM",
                    title="CloudTrail Log File Validation Disabled",
                    description=f"Trail '{name}' does not have log file validation enabled.",
                    resource=f"cloudtrail::trail/{name}",
                    recommendation="Enable log file validation to detect tampering with CloudTrail logs.",
                )

            # Status check
            try:
                status = self.cloudtrail.get_trail_status(Name=trail["TrailARN"])
                if not status.get("IsLogging"):
                    self._add_finding(
                        check="cloudtrail",
                        severity="CRITICAL",
                        title="CloudTrail Trail Is Not Logging",
                        description=f"Trail '{name}' exists but logging is currently disabled.",
                        resource=f"cloudtrail::trail/{name}",
                        recommendation="Enable logging on the CloudTrail trail immediately.",
                    )
            except ClientError:
                pass

    # ─── Security Groups ───────────────────────────────────────────────────────

    def check_security_groups(self):
        """Check for security groups with overly permissive ingress rules."""
        sgs = self.ec2.describe_security_groups().get("SecurityGroups", [])
        logger.debug(f"Checking {len(sgs)} security groups...")

        dangerous_ports = {22: "SSH", 3389: "RDP", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL"}

        for sg in sgs:
            sgid = sg["GroupId"]
            sgname = sg.get("GroupName", "unknown")

            for rule in sg.get("IpPermissions", []):
                from_port = rule.get("FromPort", 0)
                to_port = rule.get("ToPort", 65535)
                ip_ranges = rule.get("IpRanges", [])

                open_to_world = any(r.get("CidrIp") == "0.0.0.0/0" for r in ip_ranges)
                open_to_world_v6 = any(r.get("CidrIpv6") == "::/0" for r in rule.get("Ipv6Ranges", []))

                if open_to_world or open_to_world_v6:
                    for port, service in dangerous_ports.items():
                        if from_port <= port <= to_port:
                            self._add_finding(
                                check="security_groups",
                                severity="CRITICAL",
                                title=f"Security Group Allows {service} from 0.0.0.0/0",
                                description=f"Security group '{sgname}' ({sgid}) allows {service} (port {port}) from the internet.",
                                resource=f"ec2::security-group/{sgid}",
                                recommendation=f"Restrict {service} access to known IP ranges. Never expose port {port} to 0.0.0.0/0.",
                            )

                    # All traffic
                    if rule.get("IpProtocol") == "-1":
                        self._add_finding(
                            check="security_groups",
                            severity="CRITICAL",
                            title="Security Group Allows All Traffic from Internet",
                            description=f"Security group '{sgname}' ({sgid}) allows all inbound traffic from 0.0.0.0/0.",
                            resource=f"ec2::security-group/{sgid}",
                            recommendation="Remove the 'allow all' inbound rule and apply least-privilege network access.",
                        )

    # ─── MFA ───────────────────────────────────────────────────────────────────

    def check_mfa(self):
        """Check that all IAM users with passwords have MFA enabled."""
        users = self.iam.list_users().get("Users", [])
        logger.debug(f"Checking MFA for {len(users)} IAM users...")

        for user in users:
            username = user["UserName"]
            try:
                # Check if user has console access
                self.iam.get_login_profile(UserName=username)
                # If we get here, user has a password
                mfa_devices = self.iam.list_mfa_devices(UserName=username).get("MFADevices", [])
                if not mfa_devices:
                    self._add_finding(
                        check="mfa",
                        severity="HIGH",
                        title="IAM User Has Console Access Without MFA",
                        description=f"User '{username}' can log into the AWS console but has no MFA device configured.",
                        resource=f"iam::user/{username}",
                        recommendation="Enforce MFA for all IAM users with console access. Use an IAM policy to require MFA.",
                    )
            except ClientError as e:
                if e.response["Error"]["Code"] == "NoSuchEntity":
                    pass  # No console access — OK
