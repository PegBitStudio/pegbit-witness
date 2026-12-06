# Witness marketing site deployment

The Witness marketing site and demo console at `witness.pegbitstudio.com` are served from the private `witness-site` S3 bucket through CloudFront. S3 public access stays blocked; CloudFront uses Origin Access Control to read the files.

## Continuous deployment

`.github/workflows/deploy-witness-site.yml` builds the static output and syncs it to S3 when site content changes on `main`, then invalidates CloudFront. It uses GitHub's OIDC identity to assume a narrowly scoped AWS role; there are no long-lived AWS keys in GitHub. The workflow intentionally does not delete S3 objects that are absent from the build output.

One-time AWS setup, from the repository root:

```sh
aws cloudformation deploy \
  --template-file deploy/aws/witness-site-ops.yaml \
  --stack-name witness-site-ops \
  --capabilities CAPABILITY_NAMED_IAM
```

Copy the `GitHubSiteDeployRoleArn` stack output into the GitHub repository variable `WITNESS_SITE_DEPLOY_ROLE_ARN` (Settings → Secrets and variables → Actions → Variables). The role trust is limited to this repository's `main` branch.

CloudTrail data events for the site bucket are added to the existing `PegBitVaultAudit` trail with:

```sh
aws cloudtrail put-event-selectors \
  --trail-name PegBitVaultAudit \
  --region us-east-1 \
  --event-selectors file://deploy/aws/witness-site-event-selectors.json
```

The selector file preserves the trail's current management-event selector and adds object-level read/write events only for the Witness site bucket. CloudTrail data events and S3 log storage are metered services; the selected scope limits data events to this site bucket and the access-log lifecycle limits retention.

## Observability

- CloudFront access logs go to a separate private, encrypted S3 bucket and expire after 90 days. The selected fields omit client IP addresses, cookies, referrers, user agents, and query strings.
- The CloudWatch alarm `witness-site-cloudfront-5xx-rate` changes to `ALARM` when the 5xx rate exceeds 1% in two consecutive 5-minute periods. CloudFront's standard distribution metrics are available in CloudWatch.
- The existing `PegBitVaultAudit` CloudTrail trail also records S3 object-level events for the `witness-site` bucket.

The CloudFront alarm has no notification destination configured. Add an approved SNS email or other endpoint to the alarm before relying on push alerts.
