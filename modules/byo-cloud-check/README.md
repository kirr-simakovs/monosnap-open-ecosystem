# `byo-cloud-check` — Least-Privilege BYO-Cloud IAM & TLS Linter

Validate your **AWS S3**, **Cloudflare R2**, **Backblaze B2**, **Wasabi S3**, or **DigitalOcean Spaces** bucket policy before connecting Monosnap Commercial. Fails closed on wildcard `s3:*` or `Resource: "*"` misconfigurations and checks explicit HTTPS-only `aws:SecureTransport` enforcement.

## Usage
```bash
python3 modules/byo-cloud-check/byo_cloud_check.py --self-test
python3 modules/byo-cloud-check/byo_cloud_check.py --policy ./iam-policy.json --endpoint https://nyc3.digitaloceanspaces.com
```

- Full BYO-Cloud guides: https://monosnap.ai/byo-storage/
