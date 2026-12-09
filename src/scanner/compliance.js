// Compliance & remediation knowledge base. Maps detector id -> { cwe, owasp, steps }.
// Used to enrich findings and power the Compliance and Hooks tabs.

const DEFAULT = { cwe: 'CWE-798', owasp: 'A07:2021 Identification and Authentication Failures', steps: [
  'Revoke the leaked credential at the provider.',
  'Rotate to a new credential and update consumers.',
  'Remove from source and git history (git filter-repo).',
  'Add to baseline / secret manager; add pre-commit hook.',
] };

const MAP = {
  'aws-access-key': { cwe: 'CWE-798', owasp: 'A05:2021 Security Misconfiguration', steps: ['Deactivate key in IAM', 'Create new key with least privilege', 'Update runtime env / secret manager', 'Purge from git history', 'Review CloudTrail for misuse'] },
  'aws-secret-key': { cwe: 'CWE-798', owasp: 'A05:2021 Security Misconfiguration', steps: ['Deactivate key', 'Rotate', 'Audit usage'] },
  'github-pat': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke token at github.com/settings/tokens', 'Rotate', 'Check audit log', 'Scrub history'] },
  'github-fine-grained': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke fine-grained PAT', 'Recreate with minimal scopes', 'Scrub history'] },
  'gitlab-pat': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke in GitLab', 'Rotate'] },
  'slack-token': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke in Slack app mgmt', 'Rotate', 'Review message scopes'] },
  'slack-webhook': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke webhook', 'Rotate'] },
  'stripe-secret': { cwe: 'CWE-798', owasp: 'A02:2021 Cryptographic Failures', steps: ['Roll key in Stripe dashboard', 'Audit charges/refunds', 'Update server env'] },
  'google-api-key': { cwe: 'CWE-798', owasp: 'A05:2021', steps: ['Restrict/regenerate in GCP console', 'Apply API restrictions', 'Update clients'] },
  'twilio-api-key': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke in Twilio console', 'Rotate'] },
  'sendgrid-api-key': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke in SendGrid', 'Rotate', 'Review email send logs'] },
  'npm-token': { cwe: 'CWE-798', owasp: 'A08:2021 Software and Data Integrity', steps: ['Revoke at npmjs.com', 'Rotate', 'Check published packages'] },
  'pypi-token': { cwe: 'CWE-798', owasp: 'A08:2021', steps: ['Revoke in PyPI', 'Rotate'] },
  'openai-api-key': { cwe: 'CWE-798', owasp: 'A02:2021', steps: ['Revoke at platform.openai.com', 'Rotate', 'Review usage/billing'] },
  'anthropic-api-key': { cwe: 'CWE-798', owasp: 'A02:2021', steps: ['Revoke in Anthropic console', 'Rotate'] },
  'huggingface-token': { cwe: 'CWE-798', owasp: 'A02:2021', steps: ['Revoke in HF settings', 'Rotate'] },
  'discord-token': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Regenerate bot token', 'Update bot', 'Review gateway intents'] },
  'telegram-bot-token': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Revoke via BotFather', 'Rotate'] },
  'private-key': { cwe: 'CWE-321', owasp: 'A02:2021', steps: ['Rotate keypair', 'Revoke old cert', 'Update TLS/SSH consumers', 'Scrub history', 'Consider git-crypt/sops'] },
  'jwt': { cwe: 'CWE-312', owasp: 'A02:2021', steps: ['Revoke session/token', 'Rotate signing key if needed', 'Review claims'] },
  'db-connection-uri': { cwe: 'CWE-798', owasp: 'A05:2021', steps: ['Rotate DB password', 'Move to env/secret manager', 'Audit DB access logs'] },
  'basic-auth-url': { cwe: 'CWE-598', owasp: 'A02:2021', steps: ['Remove creds from URL', 'Use Authorization header', 'Rotate'] },
  'azure-storage-key': { cwe: 'CWE-798', owasp: 'A05:2021', steps: ['Regenerate storage key', 'Update clients', 'Review access logs'] },
  'digitalocean-token': { cwe: 'CWE-798', owasp: 'A05:2021', steps: ['Revoke in DO panel', 'Rotate'] },
  'cloudflare-token': { cwe: 'CWE-798', owasp: 'A05:2021', steps: ['Revoke in Cloudflare', 'Rotate', 'Review zone settings'] },
  'vercel-token': { cwe: 'CWE-798', owasp: 'A05:2021', steps: ['Revoke in Vercel', 'Rotate'] },
  'generic-password': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Move to env/secret manager', 'Use strong unique password', 'Rotate'] },
  'generic-secret': { cwe: 'CWE-798', owasp: 'A07:2021', steps: ['Move to env/secret manager', 'Rotate'] },
  'generic-high-entropy': { cwe: 'CWE-312', owasp: 'A02:2021', steps: ['Review manually; if a secret, move to secret manager'] },
};

export function complianceFor(detectorId) {
  return MAP[detectorId] || DEFAULT;
}

export function allCompliance() {
  return MAP;
}
