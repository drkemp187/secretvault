/**
 * SecretVault - Secret Detection Engine
 * Detects exposed secrets using pattern matching and entropy analysis
 */

const PATTERNS = {
  // API Keys & Tokens
  aws_access_key: /AKIA[0-9A-Z]{16}/,
  aws_secret_key: /aws_secret_access_key\s*=\s*[A-Za-z0-9/+=]{40}/,
  github_token: /ghp_[A-Za-z0-9_]{36}/,
  github_oauth: /gho_[A-Za-z0-9_]{36}/,
  github_app_token: /ghu_[A-Za-z0-9_]{36}/,
  gitlab_token: /glpat-[A-Za-z0-9_-]{20}/,
  
  // Database Credentials
  mongodb_uri: /mongodb\+srv:\/\/[^\s:]+:[^\s@]+@[^\s/]+/,
  postgres_uri: /postgres:\/\/[^\s:]+:[^\s@]+@[^\s/]+/,
  mysql_uri: /mysql:\/\/[^\s:]+:[^\s@]+@[^\s/]+/,
  
  // Private Keys
  rsa_private_key: /-----BEGIN RSA PRIVATE KEY-----/,
  openssh_private_key: /-----BEGIN OPENSSH PRIVATE KEY-----/,
  pgp_private_key: /-----BEGIN PGP PRIVATE KEY BLOCK-----/,
  
  // API Keys (Generic)
  stripe_key: /sk_live_[A-Za-z0-9]{24}/,
  stripe_restricted: /rk_live_[A-Za-z0-9]{24}/,
  twilio_api_key: /SK[a-z0-9]{32}/,
  sendgrid_api_key: /SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}/,
  slack_token: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}-[A-Za-z0-9_-]{24,34}/,
  slack_webhook: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9_-]{24}/,
  
  // JWT Tokens
  jwt_token: /eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+/,
  
  // Firebase
  firebase_key: /AIza[0-9A-Za-z_-]{35}/,
  
  // Generic Passwords
  password_assignment: /(?:password|passwd|pwd)\s*[:=]\s*['\"]?([^\s'\"]+)['\"]?/i,
  api_key_assignment: /(?:api_key|apikey|api-key)\s*[:=]\s*['\"]?([^\s'\"]+)['\"]?/i,
};

const SECRET_SEVERITY = {
  aws_access_key: 'CRITICAL',
  aws_secret_key: 'CRITICAL',
  github_token: 'CRITICAL',
  gitlab_token: 'CRITICAL',
  rsa_private_key: 'CRITICAL',
  openssh_private_key: 'CRITICAL',
  mongodb_uri: 'HIGH',
  postgres_uri: 'HIGH',
  mysql_uri: 'HIGH',
  stripe_key: 'HIGH',
  slack_token: 'HIGH',
  slack_webhook: 'HIGH',
  jwt_token: 'MEDIUM',
  password_assignment: 'MEDIUM',
  api_key_assignment: 'MEDIUM',
};

/**
 * Calculate Shannon entropy of a string
 * Higher entropy = more likely to be a secret
 */
function calculateEntropy(str) {
  if (!str || str.length < 8) return 0;
  
  const len = str.length;
  const frequencies = {};
  
  for (let char of str) {
    frequencies[char] = (frequencies[char] || 0) + 1;
  }
  
  let entropy = 0;
  for (let freq of Object.values(frequencies)) {
    const p = freq / len;
    entropy -= p * Math.log2(p);
  }
  
  return entropy;
}

/**
 * Check if a string looks like a secret based on entropy
 */
function isHighEntropy(str) {
  if (str.length < 20) return false;
  const entropy = calculateEntropy(str);
  return entropy > 4.5; // Threshold for high entropy
}

/**
 * Detect secrets in content
 */
function detectSecrets(content, filename = '') {
  const secrets = [];
  const lines = content.split('\n');
  
  lines.forEach((line, lineNum) => {
    // Skip comments and common false positives
    if (line.trim().startsWith('#') || line.trim().startsWith('//')) return;
    if (line.includes('example') || line.includes('EXAMPLE')) return;
    
    // Check pattern-based detection
    for (const [patternName, pattern] of Object.entries(PATTERNS)) {
      const matches = line.match(pattern);
      if (matches) {
        secrets.push({
          type: patternName,
          severity: SECRET_SEVERITY[patternName] || 'MEDIUM',
          line: lineNum + 1,
          content: matches[0].substring(0, 50) + (matches[0].length > 50 ? '...' : ''),
          file: filename,
        });
      }
    }
    
    // Check for high entropy strings (potential secrets)
    const tokens = line.split(/[\s=:,'"{}()\[\]]/);
    tokens.forEach(token => {
      if (token.length > 20 && isHighEntropy(token)) {
        // Avoid false positives from common high-entropy strings
        if (!token.includes('http') && !token.includes('www')) {
          secrets.push({
            type: 'high_entropy_string',
            severity: 'LOW',
            line: lineNum + 1,
            content: token.substring(0, 50),
            file: filename,
          });
        }
      }
    });
  });
  
  return secrets;
}

/**
 * Scan a GitHub repository for secrets
 */
async function scanGitHubRepo(owner, repo, githubToken) {
  const axios = require('axios');
  const secrets = [];
  
  try {
    // Get repository contents
    const response = await axios.get(
      `https://api.github.com/repos/${owner}/${repo}/contents`,
      {
        headers: {
          Authorization: `token ${githubToken}`,
          Accept: 'application/vnd.github.v3.raw',
        },
      }
    );
    
    // Scan files recursively
    async function scanDirectory(items, path = '') {
      for (const item of items) {
        if (item.type === 'file') {
          // Skip binary files and large files
          if (item.size > 1000000) continue;
          if (['.png', '.jpg', '.gif', '.zip', '.exe'].some(ext => item.name.endsWith(ext))) continue;
          
          try {
            const fileContent = await axios.get(item.download_url);
            const detected = detectSecrets(fileContent.data, item.path);
            secrets.push(...detected);
          } catch (err) {
            // Skip files that can't be downloaded
          }
        } else if (item.type === 'dir') {
          // Recursively scan subdirectories
          try {
            const subResponse = await axios.get(item.url, {
              headers: {
                Authorization: `token ${githubToken}`,
              },
            });
            await scanDirectory(subResponse.data, item.path);
          } catch (err) {
            // Skip directories that can't be accessed
          }
        }
      }
    }
    
    await scanDirectory(response.data);
  } catch (error) {
    console.error(`Error scanning repository: ${error.message}`);
  }
  
  return secrets;
}

module.exports = {
  detectSecrets,
  scanGitHubRepo,
  calculateEntropy,
  isHighEntropy,
};
