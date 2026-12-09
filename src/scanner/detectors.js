// Detector registry. Each detector is self-contained: pattern, keyword routing,
// entropy floor, offline format verifier, severity, remediation hint.
// "verified" here means "format-invariant verification" (checksum/prefix/length/
// structure) performed locally — never a network call to a provider.

export const SEVERITY_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

const b64url = /^[A-Za-z0-9_-]+$/;

function mask(s) {
  if (!s) return '';
  if (s.length <= 8) return '*'.repeat(s.length);
  return s.slice(0, 4) + '*'.repeat(Math.max(4, s.length - 8)) + s.slice(-4);
}

function shannon(s) {
  const freq = Object.create(null);
  for (const c of s) freq[c] = (freq[c] || 0) + 1;
  let h = 0;
  const n = s.length;
  for (const k in freq) {
    const p = freq[k] / n;
    h -= p * Math.log2(p);
  }
  return h;
}

function isPlaceholder(v) {
  const low = v.toLowerCase();
  const placeholders = [
    'example', 'sample', 'dummy', 'changeme', 'your_', 'your-', '<', '>',
    'xxx', 'aaaa', '0000', '1111', 'test', 'fake', 'placeholder',
    'todo', 'fixme', 'redacted', 'secret_here', 'token_here', 'password',
    'insert', 'replace', 'xxxxxxxx', '********',
  ];
  return placeholders.some((p) => low.includes(p));
}

function inTestPath(file) {
  if (!file) return false;
  const f = file.toLowerCase();
  return /(\btest\b|spec|fixture|example|sample|mock|__tests__|\.test\.|\.spec\.)/.test(f);
}

function makeFinding(det, secret, ctx) {
  const reasons = [];
  let confidence = det.baseConfidence ?? 70;
  // keyword context boost
  if (det.keywords && det.keywords.length) {
    const low = (ctx.lineText || '').toLowerCase();
    if (det.keywords.some((k) => low.includes(k.toLowerCase()))) {
      confidence += 8;
      reasons.push('keyword context present on the same line');
    }
  }
  // entropy
  const ent = shannon(secret);
  if (det.minEntropy && ent >= det.minEntropy) {
    confidence += 6;
    reasons.push(`entropy ${ent.toFixed(2)} bits/char >= ${det.minEntropy}`);
  } else if (det.minEntropy) {
    confidence -= 12;
    reasons.push(`low entropy ${ent.toFixed(2)} bits/char`);
  }
  // format verification
  const v = det.verify ? det.verify(secret, ctx) : { status: 'unknown', reason: 'no verifier' };
  if (v.status === 'verified') { confidence += 12; reasons.push('offline format verification passed: ' + v.reason); }
  else if (v.status === 'failed') { confidence -= 25; reasons.push('offline format verification failed: ' + v.reason); }
  else { reasons.push('no offline format check: ' + v.reason); }

  const placeholder = isPlaceholder(secret) || isPlaceholder(ctx.lineText || '');
  if (placeholder) { confidence -= 30; reasons.push('looks like a placeholder/example value'); }

  if (inTestPath(ctx.file)) { confidence -= 18; reasons.push('located in a test/fixture/example path'); }

  // comment heuristic
  const lt = (ctx.lineText || '').trim();
  if (/^(#|\/\/|\/\*|\*|--|;)/.test(lt) || /\s#/.test(ctx.lineText || '')) {
    // only penalise if the secret is on a comment-only-ish line
  }

  confidence = Math.max(0, Math.min(100, confidence));
  return {
    detectorId: det.id,
    detectorName: det.name,
    category: det.category,
    severity: det.severity,
    secret: mask(secret),
    secretRaw: secret,
    secretHash: null, // filled by engine
    confidence,
    reasons,
    verified: v,
    placeholder,
    remediation: det.remediation,
  };
}

function V(status, reason) { return { status, reason }; }

export const DETECTORS = [
  {
    id: 'aws-access-key', name: 'AWS Access Key ID', category: 'cloud', severity: 'critical',
    baseConfidence: 88,
    keywords: ['aws', 'AKIA', 'ASIA', 'access_key', 'accesskey'],
    minEntropy: 2.5,
    pattern: /\b((?:AKIA|ASIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASCA)[0-9A-Z]{16})\b/g,
    verify: (s) => (s.length === 20 && /^[A-Z0-9]{20}$/.test(s))
      ? V('verified', '20-char uppercase alphanumeric with valid AWS prefix')
      : V('failed', 'invalid AWS access key shape'),
    remediation: 'Rotate in IAM; purge from git history with git filter-repo; check CloudTrail.',
  },
  {
    id: 'aws-secret-key', name: 'AWS Secret Access Key', category: 'cloud', severity: 'critical',
    baseConfidence: 60,
    keywords: ['aws_secret', 'secret_access', 'aws', 'secret'],
    minEntropy: 3.5,
    // 40-char base64-ish, only flagged when near aws context
    pattern: /(?:aws_secret_access_key|aws_secret|secret_access_key)\s*[:=]\s*['"]?([A-Za-z0-9/+=]{40})['"]?/gi,
    verify: (s) => (s.length === 40 && /^[A-Za-z0-9/+=]{40}$/.test(s))
      ? V('verified', '40-char base64 AWS secret shape')
      : V('failed', 'invalid shape'),
    remediation: 'Rotate the IAM user/role key; audit usage.',
  },
  {
    id: 'github-pat', name: 'GitHub Personal Access Token', category: 'scm', severity: 'critical',
    baseConfidence: 92,
    keywords: ['github', 'ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'],
    minEntropy: 3.0,
    pattern: /\b(gh[pousr]_[A-Za-z0-9]{36,255})\b/g,
    verify: (s) => (/^gh[pousr]_[A-Za-z0-9]{36,255}$/.test(s))
      ? V('verified', 'GitHub token prefix + 36+ char body')
      : V('failed', 'invalid GitHub token shape'),
    remediation: 'Revoke at github.com/settings/tokens; rotate; scan history.',
  },
  {
    id: 'github-fine-grained', name: 'GitHub Fine-Grained PAT', category: 'scm', severity: 'critical',
    baseConfidence: 92,
    keywords: ['github_pat'],
    minEntropy: 3.0,
    pattern: /\b(github_pat_[A-Za-z0-9_]{82})\b/g,
    verify: (s) => (/^github_pat_[A-Za-z0-9_]{82}$/.test(s))
      ? V('verified', 'fine-grained PAT shape (82-char body)')
      : V('failed', 'invalid shape'),
    remediation: 'Revoke and recreate with minimal scopes.',
  },
  {
    id: 'gitlab-pat', name: 'GitLab Personal Access Token', category: 'scm', severity: 'high',
    baseConfidence: 90,
    keywords: ['gitlab', 'glpat-'],
    minEntropy: 3.0,
    pattern: /\b(glpat-[A-Za-z0-9_-]{20})\b/g,
    verify: (s) => (/^glpat-[A-Za-z0-9_-]{20}$/.test(s))
      ? V('verified', 'GitLab PAT shape')
      : V('failed', 'invalid shape'),
    remediation: 'Revoke in GitLab user settings.',
  },
  {
    id: 'slack-token', name: 'Slack Token', category: 'chat', severity: 'high',
    baseConfidence: 90,
    keywords: ['slack', 'xoxb', 'xoxp', 'xoxa', 'xoxr', 'xoxs'],
    minEntropy: 3.0,
    pattern: /\b(xox[abprs]-[0-9A-Za-z-]{10,})\b/g,
    verify: (s) => (/^xox[abprs]-/.test(s))
      ? V('verified', 'Slack token prefix')
      : V('failed', 'invalid prefix'),
    remediation: 'Revoke in Slack app management.',
  },
  {
    id: 'slack-webhook', name: 'Slack Webhook URL', category: 'chat', severity: 'medium',
    baseConfidence: 85,
    keywords: ['hooks.slack.com'],
    minEntropy: 2.0,
    pattern: /(https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+)/g,
    verify: (s) => (/hooks\.slack\.com\/services\//.test(s))
      ? V('verified', 'Slack webhook URL shape')
      : V('failed', 'invalid'),
    remediation: 'Revoke the webhook in Slack.',
  },
  {
    id: 'stripe-secret', name: 'Stripe Secret/Restricted Key', category: 'payments', severity: 'critical',
    baseConfidence: 92,
    keywords: ['stripe', 'sk_live', 'sk_test', 'rk_live', 'rk_test'],
    minEntropy: 3.0,
    pattern: /\b(s[kr]_(?:live|test)_[A-Za-z0-9]{24,})\b/g,
    verify: (s) => (/^s[kr]_(live|test)_[A-Za-z0-9]{24,}$/.test(s))
      ? V('verified', 'Stripe key prefix + body')
      : V('failed', 'invalid'),
    remediation: 'Roll key in Stripe dashboard; audit charges.',
  },
  {
    id: 'google-api-key', name: 'Google API Key', category: 'cloud', severity: 'high',
    baseConfidence: 88,
    keywords: ['google', 'AIza', 'gcp'],
    minEntropy: 3.0,
    pattern: /\b(AIza[0-9A-Za-z_-]{35})\b/g,
    verify: (s) => (/^AIza[0-9A-Za-z_-]{35}$/.test(s))
      ? V('verified', 'Google API key shape (AIza + 35)')
      : V('failed', 'invalid'),
    remediation: 'Restrict/regenerate in Google Cloud console.',
  },
  {
    id: 'twilio-api-key', name: 'Twilio API Key', category: 'comms', severity: 'high',
    baseConfidence: 85,
    keywords: ['twilio', 'SK'],
    minEntropy: 3.0,
    pattern: /\b(SK[0-9a-fA-F]{32})\b/g,
    verify: (s) => (/^SK[0-9a-fA-F]{32}$/.test(s))
      ? V('verified', 'Twilio SK + 32 hex')
      : V('failed', 'invalid'),
    remediation: 'Revoke in Twilio console.',
  },
  {
    id: 'sendgrid-api-key', name: 'SendGrid API Key', category: 'email', severity: 'high',
    baseConfidence: 90,
    keywords: ['sendgrid', 'SG.'],
    minEntropy: 3.0,
    pattern: /\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b/g,
    verify: (s) => (/^SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}$/.test(s))
      ? V('verified', 'SendGrid key shape')
      : V('failed', 'invalid'),
    remediation: 'Revoke in SendGrid.',
  },
  {
    id: 'npm-token', name: 'npm Access Token', category: 'registry', severity: 'high',
    baseConfidence: 90,
    keywords: ['npm', 'npm_'],
    minEntropy: 3.0,
    pattern: /\b(npm_[A-Za-z0-9]{36})\b/g,
    verify: (s) => (/^npm_[A-Za-z0-9]{36}$/.test(s))
      ? V('verified', 'npm token shape')
      : V('failed', 'invalid'),
    remediation: 'Revoke at npmjs.com.',
  },
  {
    id: 'pypi-token', name: 'PyPI API Token', category: 'registry', severity: 'high',
    baseConfidence: 90,
    keywords: ['pypi', 'pypi-'],
    minEntropy: 3.0,
    pattern: /\b(pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]{50,})\b/g,
    verify: (s) => (s.startsWith('pypi-'))
      ? V('verified', 'PyPI token prefix')
      : V('failed', 'invalid'),
    remediation: 'Revoke in PyPI account.',
  },
  {
    id: 'openai-api-key', name: 'OpenAI API Key', category: 'ai', severity: 'critical',
    baseConfidence: 88,
    keywords: ['openai', 'sk-'],
    minEntropy: 3.0,
    pattern: /\b(sk-(?:proj-)?[A-Za-z0-9_-]{20,})\b/g,
    verify: (s) => (/^sk-(proj-)?[A-Za-z0-9_-]{20,}$/.test(s))
      ? V('verified', 'OpenAI key prefix')
      : V('failed', 'invalid'),
    remediation: 'Revoke at platform.openai.com.',
  },
  {
    id: 'anthropic-api-key', name: 'Anthropic API Key', category: 'ai', severity: 'critical',
    baseConfidence: 92,
    keywords: ['anthropic', 'sk-ant-'],
    minEntropy: 3.0,
    pattern: /\b(sk-ant-[A-Za-z0-9_-]{20,})\b/g,
    verify: (s) => (/^sk-ant-[A-Za-z0-9_-]{20,}$/.test(s))
      ? V('verified', 'Anthropic key prefix')
      : V('failed', 'invalid'),
    remediation: 'Revoke in Anthropic console.',
  },
  {
    id: 'huggingface-token', name: 'Hugging Face Token', category: 'ai', severity: 'high',
    baseConfidence: 88,
    keywords: ['huggingface', 'hf_'],
    minEntropy: 3.0,
    pattern: /\b(hf_[A-Za-z0-9]{34,})\b/g,
    verify: (s) => (/^hf_[A-Za-z0-9]{34,}$/.test(s))
      ? V('verified', 'HF token prefix')
      : V('failed', 'invalid'),
    remediation: 'Revoke in HF settings.',
  },
  {
    id: 'discord-token', name: 'Discord Bot Token', category: 'chat', severity: 'high',
    baseConfidence: 80,
    keywords: ['discord'],
    keywordGated: false,
    minEntropy: 3.0,
    // Discord tokens: base64-ish three parts
    pattern: /\b([MN][A-Za-z0-9_-]{23,25}\.[A-Za-z0-9_-]{6}\.[A-Za-z0-9_-]{27,})\b/g,
    verify: (s) => (s.split('.').length === 3)
      ? V('verified', 'Discord token 3-part shape')
      : V('failed', 'invalid'),
    remediation: 'Regenerate bot token in Discord developer portal.',
  },
  {
    id: 'telegram-bot-token', name: 'Telegram Bot Token', category: 'chat', severity: 'medium',
    baseConfidence: 85,
    keywords: ['telegram'],
    keywordGated: false,
    minEntropy: 3.0,
    pattern: /\b(\d{8,10}:[A-Za-z0-9_-]{35})\b/g,
    verify: (s) => (/^\d{8,10}:[A-Za-z0-9_-]{35}$/.test(s))
      ? V('verified', 'Telegram token shape')
      : V('failed', 'invalid'),
    remediation: 'Revoke via BotFather.',
  },
  {
    id: 'private-key', name: 'Private Key (PEM)', category: 'crypto', severity: 'critical',
    baseConfidence: 95,
    keywords: ['private key', 'BEGIN', 'RSA', 'EC ', 'OPENSSH'],
    keywordGated: false,
    minEntropy: 2.0,
    pattern: /(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----[\s\S]*?-----END (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----)/g,
    verify: (s) => (/-----BEGIN .*PRIVATE KEY-----/.test(s) && /-----END .*PRIVATE KEY-----/.test(s))
      ? V('verified', 'PEM private key block')
      : V('failed', 'invalid'),
    remediation: 'Rotate key; remove from history; consider git-crypt/sops.',
  },
  {
    id: 'jwt', name: 'JSON Web Token', category: 'auth', severity: 'medium',
    baseConfidence: 70,
    keywords: ['jwt', 'bearer', 'token', 'eyJ'],
    keywordGated: false,
    minEntropy: 3.0,
    pattern: /\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b/g,
    verify: (s) => {
      const parts = s.split('.');
      if (parts.length !== 3) return V('failed', 'not 3 parts');
      try {
        const mid = Buffer.from(parts[1].replace(/-/g,'+').replace(/_/g,'/'), 'base64').toString('utf8');
        JSON.parse(mid);
        return V('verified', 'JWT with decodable JSON payload');
      } catch {
        return V('failed', 'payload not JSON');
      }
    },
    remediation: 'Treat as leaked credential if it grants access; revoke session.',
  },
  {
    id: 'db-connection-uri', name: 'Database Connection URI with Password', category: 'database', severity: 'critical',
    baseConfidence: 85,
    keywords: ['postgres', 'mysql', 'mongodb', 'redis', '://'],
    keywordGated: false,
    minEntropy: 2.0,
    pattern: /\b((?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|amqp|mssql):\/\/[^:\s]+:([^@\s]+)@[^\s'"]+)/g,
    // capture group 2 is password; engine uses full match group 1 but we want password. Handle in engine special-case via captureIndex.
    captureIndex: 2,
    verify: (s) => (/@/.test(s) && /:/.test(s))
      ? V('verified', 'URI with embedded password')
      : V('failed', 'invalid'),
    remediation: 'Move credentials to env/secret manager; rotate DB password.',
  },
  {
    id: 'basic-auth-url', name: 'Basic Auth in URL', category: 'auth', severity: 'high',
    baseConfidence: 80,
    keywords: ['http', 'https', '@'],
    keywordGated: false,
    minEntropy: 2.0,
    pattern: /\b(https?:\/\/[^:\s]+:[^@\s]+@[^\s'"]+)/g,
    verify: (s) => (/:.+@/.test(s))
      ? V('verified', 'URL with embedded credentials')
      : V('failed', 'invalid'),
    remediation: 'Remove credentials from URL; use headers.',
  },
  {
    id: 'azure-storage-key', name: 'Azure Storage Account Key', category: 'cloud', severity: 'critical',
    baseConfidence: 75,
    keywords: ['azure', 'AccountKey', 'DefaultEndpointsProtocol'],
    minEntropy: 3.5,
    pattern: /AccountKey=([A-Za-z0-9+/=]{88})/g,
    verify: (s) => (s.length >= 88)
      ? V('verified', 'Azure storage key length')
      : V('failed', 'invalid'),
    remediation: 'Regenerate storage account key.',
  },
  {
    id: 'digitalocean-token', name: 'DigitalOcean Token', category: 'cloud', severity: 'high',
    baseConfidence: 90,
    keywords: ['digitalocean', 'dop_v1', 'doo_v1', 'dor_v1'],
    minEntropy: 3.0,
    pattern: /\b(dop_v1_[a-f0-9]{64}|doo_v1_[a-f0-9]{64}|dor_v1_[a-f0-9]{64})\b/g,
    verify: (s) => (/^do[pors]_v1_[a-f0-9]{64}$/.test(s))
      ? V('verified', 'DO token shape')
      : V('failed', 'invalid'),
    remediation: 'Revoke in DO control panel.',
  },
  {
    id: 'cloudflare-token', name: 'Cloudflare API Token', category: 'cloud', severity: 'high',
    baseConfidence: 70,
    keywords: ['cloudflare'],
    minEntropy: 3.0,
    pattern: /\b([A-Za-z0-9_-]{40})\b/g,
    // only when context keyword present; handled by confidence + keyword gating
    verify: (s) => (s.length === 40)
      ? V('unknown', '40-char token (context required)')
      : V('failed', 'invalid'),
    remediation: 'Revoke in Cloudflare dashboard.',
    // require keyword to avoid massive FPs
    requiresKeyword: true,
  },
  {
    id: 'vercel-token', name: 'Vercel Token', category: 'cloud', severity: 'high',
    baseConfidence: 75,
    keywords: ['vercel'],
    minEntropy: 3.0,
    pattern: /\b([A-Za-z0-9]{24})\b/g,
    verify: (s) => (s.length === 24)
      ? V('unknown', '24-char token (context required)')
      : V('failed', 'invalid'),
    remediation: 'Revoke in Vercel settings.',
    requiresKeyword: true,
  },
  {
    id: 'generic-password', name: 'Hardcoded Password Assignment', category: 'generic', severity: 'medium',
    baseConfidence: 55,
    keywords: ['password', 'passwd', 'pwd'],
    minEntropy: 2.0,
    pattern: /(?:password|passwd|pwd)\s*[:=]\s*['"]([^'"\s]{6,})['"]/gi,
    captureIndex: 1,
    verify: (s) => (s.length >= 6)
      ? V('unknown', 'password literal (manual review required)')
      : V('failed', 'too short'),
    remediation: 'Move to env/secret manager; use strong unique password.',
  },
  {
    id: 'generic-secret', name: 'Hardcoded Secret/Token Assignment', category: 'generic', severity: 'medium',
    baseConfidence: 50,
    keywords: ['secret', 'token', 'api_key', 'apikey', 'access_token', 'auth_token'],
    minEntropy: 2.5,
    pattern: /(?:secret|token|api[_-]?key|access[_-]?token|auth[_-]?token)\s*[:=]\s*['"]([^'"\s]{8,})['"]/gi,
    captureIndex: 1,
    verify: (s) => (s.length >= 8)
      ? V('unknown', 'secret literal (manual review required)')
      : V('failed', 'too short'),
    remediation: 'Move to env/secret manager.',
  },
  {
    id: 'generic-high-entropy', name: 'High-Entropy String (potential secret)', category: 'generic', severity: 'low',
    baseConfidence: 40,
    keywords: [],
    minEntropy: 4.0,
    // quoted strings of 20+ chars with high entropy
    pattern: /['"]([A-Za-z0-9+/=_-]{20,})['"]/g,
    captureIndex: 1,
    verify: (s) => (shannon(s) >= 4.0)
      ? V('unknown', 'high entropy string; verify manually')
      : V('failed', 'low entropy'),
    remediation: 'Review; if a secret, move to secret manager.',
  },
];

export function getDetector(id) { return DETECTORS.find((d) => d.id === id); }

export { mask, shannon, isPlaceholder };
