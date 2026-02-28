#!/usr/bin/env python3
"""
Cloud Audit Tool - Main Entry Point
Performs security audits against AWS and CrowdStrike environments.
"""

import argparse
import sys
import logging
from datetime import datetime

from aws_auditor import AWSAuditor
from crowdstrike_auditor import CrowdStrikeAuditor
from report_generator import ReportGenerator

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
    handlers=[
        logging.StreamHandler(sys.stdout),
        logging.FileHandler("audit.log"),
    ],
)
logger = logging.getLogger(__name__)


def parse_args():
    parser = argparse.ArgumentParser(
        description="Cloud Security Audit Tool — AWS & CrowdStrike",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python audit.py --all
  python audit.py --aws --profile my-profile
  python audit.py --crowdstrike
  python audit.py --aws --checks iam s3 ec2
        """,
    )
    parser.add_argument("--all", action="store_true", help="Run all audits")
    parser.add_argument("--aws", action="store_true", help="Run AWS audit checks")
    parser.add_argument("--crowdstrike", action="store_true", help="Run CrowdStrike audit checks")
    parser.add_argument("--profile", default="default", help="AWS CLI profile to use (default: 'default')")
    parser.add_argument("--region", default="us-east-1", help="AWS region (default: us-east-1)")
    parser.add_argument(
        "--checks",
        nargs="+",
        choices=["iam", "s3", "ec2", "cloudtrail", "security_groups", "mfa"],
        help="Specific AWS checks to run",
    )
    parser.add_argument("--output", choices=["json", "html", "both"], default="both", help="Report output format")
    parser.add_argument("--output-dir", default="reports", help="Directory to save reports")
    parser.add_argument("--verbose", action="store_true", help="Enable verbose output")
    return parser.parse_args()


def main():
    args = parse_args()

    if args.verbose:
        logging.getLogger().setLevel(logging.DEBUG)

    if not any([args.all, args.aws, args.crowdstrike]):
        logger.error("No audit target specified. Use --all, --aws, or --crowdstrike.")
        sys.exit(1)

    timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    all_findings = []

    logger.info("=" * 60)
    logger.info("  Cloud Security Audit Tool")
    logger.info(f"  Started: {datetime.utcnow().isoformat()} UTC")
    logger.info("=" * 60)

    # AWS Audit
    if args.all or args.aws:
        logger.info("\n[*] Starting AWS Audit...")
        try:
            aws = AWSAuditor(profile=args.profile, region=args.region)
            checks = args.checks or ["iam", "s3", "ec2", "cloudtrail", "security_groups", "mfa"]
            aws_findings = aws.run(checks=checks)
            all_findings.extend(aws_findings)
            logger.info(f"[+] AWS Audit complete. {len(aws_findings)} findings.")
        except Exception as e:
            logger.error(f"[-] AWS Audit failed: {e}")

    # CrowdStrike Audit
    if args.all or args.crowdstrike:
        logger.info("\n[*] Starting CrowdStrike Audit...")
        try:
            cs = CrowdStrikeAuditor()
            cs_findings = cs.run()
            all_findings.extend(cs_findings)
            logger.info(f"[+] CrowdStrike Audit complete. {len(cs_findings)} findings.")
        except Exception as e:
            logger.error(f"[-] CrowdStrike Audit failed: {e}")

    # Generate Report
    logger.info("\n[*] Generating report...")
    reporter = ReportGenerator(findings=all_findings, output_dir=args.output_dir, timestamp=timestamp)

    if args.output in ("json", "both"):
        json_path = reporter.to_json()
        logger.info(f"[+] JSON report saved: {json_path}")

    if args.output in ("html", "both"):
        html_path = reporter.to_html()
        logger.info(f"[+] HTML report saved: {html_path}")

    # Summary
    critical = sum(1 for f in all_findings if f.get("severity") == "CRITICAL")
    high = sum(1 for f in all_findings if f.get("severity") == "HIGH")
    medium = sum(1 for f in all_findings if f.get("severity") == "MEDIUM")
    low = sum(1 for f in all_findings if f.get("severity") == "LOW")

    logger.info("\n" + "=" * 60)
    logger.info("  AUDIT SUMMARY")
    logger.info("=" * 60)
    logger.info(f"  Total Findings : {len(all_findings)}")
    logger.info(f"  Critical       : {critical}")
    logger.info(f"  High           : {high}")
    logger.info(f"  Medium         : {medium}")
    logger.info(f"  Low            : {low}")
    logger.info("=" * 60)

    if critical > 0 or high > 0:
        sys.exit(2)  # Non-zero exit for CI/CD pipeline integration


if __name__ == "__main__":
    main()
