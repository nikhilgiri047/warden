'use strict';

// Advanced Security Scanning for Warden
// Shannon entropy secret detection, exposure graph, rotation impact

// Shannon entropy calculation
function calculateShannonEntropy(text) {
  if (!text || text.length === 0) return 0;
  
  // Count character frequencies
  const freq = {};
  for (let i = 0; i < text.length; i++) {
    const char = text[i];
    freq[char] = (freq[char] || 0) + 1;
  }
  
  // Calculate probability and entropy
  let entropy = 0;
  const textLength = text.length;
  
  for (const char in freq) {
    const p = freq[char] / textLength;
    if (p > 0) {
      entropy -= p * Math.log2(p);
    }
  }
  
  return Math.round(entropy * 100) / 100;
}

// Detect secrets using entropy and patterns
function detectSecrets(text) {
  const entropy = calculateShannonEntropy(text);
  const secrets = [];
  
  // High entropy strings could be keys/tokens
  if (entropy > 4.5 && entropy < 7.5) {
    // Check against known patterns
    const patterns = {
      AWS_ACCESS_KEY: /AKIA[0-9A-Z]{16}/,
      API_KEY: /[a-zA-Z0-9]{32,}/,
      AUTH_TOKEN: /[tT][oO][kK][eE][nN].{20,}/,
      DATABASE_URL: /mongodb://[^:]+:[^@]+@/
    };
    
    for (const [name, pattern] of Object.entries(patterns)) {
      if (pattern.test(text)) {
        secrets.push({
          type: name,
          entropy,
          confidence: 'high'
        });
        break;
      }
    }
  }
  
  // Low entropy could be passwords or keys
  if (entropy < 4 && /[a-zA-Z0-9]{8,}/.test(text)) {
    secrets.push({
      type: 'potential-password',
      entropy,
      confidence: 'medium'
    });
  }
  
  return secrets;
}

// Exposure graph (blast radius calculation)
function calculateBlastRadius(secret, context) {
  // Analyze where the secret could have been exposed
  const exposurePaths = [];
  
  // Check context for exposure points
  if (context.logs) {
    context.logs.forEach(log => {
      if (log.includes(secret.substring(0, 8))) {
        exposurePaths.push({
          source: 'log',
          line: log.lineNumber,
          severity: 'high'
        });
      }
    });
  }
  
  if (context.envFiles) {
    context.envFiles.forEach(file => {
      if (file.content.includes(secret)) {
        exposurePaths.push({
          source: 'environment-file',
          path: file.path,
          severity: 'critical'
        });
      }
    });
  }
  
  if (context.gitHistory) {
    context.gitHistory.forEach(commit => {
      if (commit.includes(secret.substring(0, 12))) {
        exposurePaths.push({
          source: 'git-commit',
          commit: commit.substring(0, 8),
          severity: 'critical'
        });
      }
    });
  }
  
  // Calculate unique exposure points
  const uniqueSources = [...new Set(exposurePaths.map(p => p.source))];
  
  return {
    exposureCount: exposurePaths.length,
    uniqueSources: uniqueSources.length,
    exposurePaths,
    blastRadius: exposurePaths.length * 0.25, // Scale factor
    severity: exposurePaths.some(p => p.severity === 'critical') ? 'critical' :
              exposurePaths.some(p => p.severity === 'high') ? 'high' : 'medium'
  };
}

// Rotation impact analysis
function analyzeRotationImpact(oldSecret, newSecret, context) {
  const impact = {
    filesAffected: 0,
    servicesRestarted: 0,
    downtimeMinutes: 0,
    riskLevel: 'low'
  };
  
  // Count references to old secret
  if (context.envFiles) {
    impact.filesAffected += context.envFiles.filter(f => f.content.includes(oldSecret)).length;
  }
  
  if (context.codeReferences) {
    impact.filesAffected += context.codeReferences.filter(c => c.includes(oldSecret)).length;
  }
  
  // Services that might need restart
  if (context.services) {
    context.services.forEach(service => {
      if (service.usesSecret(oldSecret)) {
        impact.servicesRestarted++;
      }
    });
  }
  
  // Estimate downtime
  if (impact.servicesRestarted > 0) {
    impact.downtimeMinutes = impact.servicesRestarted * 2;
  }
  
  // Risk level
  if (impact.filesAffected > 10) {
    impact.riskLevel = 'high';
  } else if (impact.filesAffected > 3) {
    impact.riskLevel = 'medium';
  }
  
  return impact;
}

// Scan file for secrets
function scanFileForSecrets(fileContent, filePath) {
  const findings = [];
  const lines = fileContent.split('\n');
  
  lines.forEach((line, index) => {
    const secrets = detectSecrets(line);
    secrets.forEach(secret => {
      findings.push({
        type: secret.type,
        line: index + 1,
        content: line.trim().substring(0, 50),
        entropy: secret.entropy,
        file: filePath,
        severity: secret.confidence === 'high' ? 'critical' : 'high'
      });
    });
  });
  
  return findings;
}

// Export all advanced functions
export { calculateShannonEntropy, detectSecrets, calculateBlastRadius, analyzeRotationImpact, scanFileForSecrets };